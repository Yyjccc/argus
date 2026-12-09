package api

import (
	"bytes"
	"context"
	"encoding/json"

	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"

	"strings"

	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	egresspkg "github.com/TokEat/argus/server/internal/egress"

	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type nodeEgressTestService struct {
	pb.UnimplementedAgentEgressServiceServer
	broker *egresspkg.Broker
}

func (s nodeEgressTestService) EgressTunnel(stream pb.AgentEgressService_EgressTunnelServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	return s.broker.AttachAgent(first.GetAgentId(), stream)
}

func nodeEgressBufDialer(listener *bufconn.Listener) func(context.Context, string) (net.Conn, error) {
	return func(context.Context, string) (net.Conn, error) { return listener.Dial() }
}

func ptrTime(v time.Time) *time.Time {
	return &v
}

func TestShouldAgentReloadRules(t *testing.T) {
	tests := []struct {
		name             string
		agentRuleVersion string
		ruleVersion      string
		want             bool
	}{
		{name: "unknown current version", agentRuleVersion: "v1", ruleVersion: "unknown", want: false},
		{name: "empty current version", agentRuleVersion: "v1", ruleVersion: "", want: false},
		{name: "up to date", agentRuleVersion: "v2", ruleVersion: "v2", want: false},
		{name: "agent missing version", agentRuleVersion: "", ruleVersion: "v2", want: true},
		{name: "agent outdated", agentRuleVersion: "v1", ruleVersion: "v2", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldAgentReloadRules(tt.agentRuleVersion, tt.ruleVersion); got != tt.want {
				t.Fatalf("expected %v, got %v", tt.want, got)
			}
		})
	}
}

func TestGetAgentCommandsDoesNotExposeAPIConfigSyncState(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Node{TenantID: "default", AgentID: "agent-api", Status: "Alive", RuleVersion: "v1"}).Error; err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if err := store.Create(&db.SystemConfig{Key: "rule_version", Value: "v1"}).Error; err != nil {
		t.Fatalf("seed rule version: %v", err)
	}
	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/agents/agent-api/commands?api_config_hash=hash-api", "admin", "agent-api")
	ctx.Params = gin.Params{{Key: "id", Value: "agent-api"}}
	getAgentCommands(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected commands 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp map[string]json.RawMessage
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode commands response: %v", err)
	}
	if _, ok := resp["sync_api_config"]; ok {
		t.Fatalf("commands response must not expose api config sync: %s", recorder.Body.String())
	}
	if _, ok := resp["api_config_hash"]; ok {
		t.Fatalf("commands response must not expose api config hash: %s", recorder.Body.String())
	}
}

func TestGetNodesReportsNativeEgressAvailabilityWithinTenant(t *testing.T) {
	store := setupAITestDB(t)
	for _, node := range []db.Node{
		{TenantID: "default", AgentID: "agent-egress", Status: "Alive"},
		{TenantID: "default", AgentID: "agent-scan-only", Status: "Alive"},
		{TenantID: "tenant-b", AgentID: "agent-foreign", Status: "Alive"},
	} {
		if err := store.Create(&node).Error; err != nil {
			t.Fatalf("seed node: %v", err)
		}
	}

	broker := egresspkg.NewBroker()
	oldBroker := routerRuntime().EgressBroker
	routerRuntime().EgressBroker = broker
	t.Cleanup(func() { routerRuntime().EgressBroker = oldBroker })

	listener := bufconn.Listen(1 << 20)
	grpcServer := grpc.NewServer()
	pb.RegisterAgentEgressServiceServer(grpcServer, nodeEgressTestService{broker: broker})
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	connection, err := grpc.NewClient("passthrough:///agent", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(nodeEgressBufDialer(listener)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	stream, err := pb.NewAgentEgressServiceClient(connection).EgressTunnel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&pb.EgressFrame{Kind: pb.EgressFrameKind_EGRESS_FRAME_HELLO, AgentId: "agent-egress"}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/nodes")
	getNodes(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response []NodeResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response) != 2 {
		t.Fatalf("tenant-scoped nodes=%d body=%s", len(response), recorder.Body.String())
	}
	availability := make(map[string]bool, len(response))
	for _, item := range response {
		availability[item.AgentID] = item.EgressOnline
	}
	if !availability["agent-egress"] || availability["agent-scan-only"] {
		t.Fatalf("unexpected egress availability: %#v", availability)
	}
}

func TestValidateUTF8TextBodyMiddlewareScopesToTextualBodies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(validateUTF8TextBodyMiddleware())
	router.POST("/echo", func(c *gin.Context) {
		body, err := io.ReadAll(c.Request.Body)
		if err != nil {
			c.String(http.StatusInternalServerError, err.Error())
			return
		}
		c.String(http.StatusOK, string(body))
	})

	req := httptest.NewRequest(http.MethodPost, "/echo", bytes.NewReader([]byte{0xe4}))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid JSON UTF-8 to be rejected, got %d (%s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/echo", bytes.NewReader([]byte{0xe4}))
	req.Header.Set("Content-Type", "application/octet-stream")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected binary body to bypass UTF-8 validation, got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Body.Bytes(); !bytes.Equal(got, []byte{0xe4}) {
		t.Fatalf("expected binary body to reach handler unchanged, got %v", got)
	}
}

func TestGetArsenalsLiteClearsLargeFieldsWithoutForcingPagination(t *testing.T) {
	store := setupAITestDB(t)
	arsenal := db.Arsenal{
		ID:              "default:poc:demo.yaml",
		TenantID:        "default",
		Type:            "poc",
		FileName:        "demo.yaml",
		Content:         "id: demo\ninfo:\n  name: demo\n",
		PreviousContent: "id: old\n",
		Hash:            "hash-demo",
		State:           "Approved",
	}
	if err := store.Create(&arsenal).Error; err != nil {
		t.Fatalf("seed arsenal: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/arsenals/poc?lite=1")
	ctx.Params = gin.Params{{Key: "type", Value: "poc"}}
	getArsenals(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected lite arsenals response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var items []db.Arsenal
	if err := json.Unmarshal(recorder.Body.Bytes(), &items); err != nil {
		t.Fatalf("expected lite response to remain an array: %v; body=%s", err, recorder.Body.String())
	}
	if len(items) != 1 || items[0].Content != "" || items[0].PreviousContent != "" {
		t.Fatalf("expected lite array to clear large fields, got %+v", items)
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/arsenals/poc?lite=1&page=1&page_size=1")
	ctx.Params = gin.Params{{Key: "type", Value: "poc"}}
	getArsenals(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected paged lite arsenals response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var paged struct {
		Items []db.Arsenal `json:"items"`
		Total int64        `json:"total"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &paged); err != nil {
		t.Fatalf("decode paged lite response: %v", err)
	}
	if paged.Total != 1 || len(paged.Items) != 1 || paged.Items[0].Content != "" || paged.Items[0].PreviousContent != "" {
		t.Fatalf("expected paged lite response to clear large fields, got %+v", paged)
	}
}

func TestGetTasksReturnsPagedResponse(t *testing.T) {
	store := setupAITestDB(t)
	project := db.Project{ID: "project-1", TenantID: "default", OwnerUserID: "1", Name: "默认项目", Status: "active"}
	if err := store.Create(&project).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	base := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 5; i++ {
		task := db.RootTask{
			ID:        fmt.Sprintf("task-%d", i),
			TenantID:  "default",
			ProjectID: project.ID,
			Name:      fmt.Sprintf("Task %d", i),
			Status:    "Queued",
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
		}
		if err := store.Create(&task).Error; err != nil {
			t.Fatalf("seed task %d: %v", i, err)
		}
	}
	if err := store.Create(&db.RootTask{
		ID:        "other-tenant-task",
		TenantID:  "tenant-b",
		ProjectID: project.ID,
		Name:      "Other tenant",
		Status:    "Queued",
		CreatedAt: base.Add(10 * time.Minute),
	}).Error; err != nil {
		t.Fatalf("seed other tenant task: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/tasks?project_id=project-1&page=2&page_size=2")
	getTasks(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected paged tasks response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Items    []db.RootTask `json:"items"`
		Total    int64         `json:"total"`
		Page     int           `json:"page"`
		PageSize int           `json:"page_size"`
		HasMore  bool          `json:"has_more"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode tasks response: %v; body=%s", err, recorder.Body.String())
	}
	if resp.Total != 5 || resp.Page != 2 || resp.PageSize != 2 || !resp.HasMore {
		t.Fatalf("unexpected pagination metadata: %+v", resp)
	}
	if len(resp.Items) != 2 || resp.Items[0].ID != "task-3" || resp.Items[1].ID != "task-2" {
		t.Fatalf("unexpected page items: %+v", resp.Items)
	}
}

func TestArchiveTaskPreservesResultsAndWritesAudit(t *testing.T) {
	store := setupAITestDB(t)
	project := db.Project{ID: "project-archive", TenantID: "default", OwnerUserID: "7", Name: "Archive project", Status: "active"}
	if err := store.Create(&project).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	root := db.RootTask{ID: "root-archive", TenantID: "default", ProjectID: project.ID, Name: "Archive me", Status: "FINISHED"}
	if err := store.Create(&root).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	sub := db.SubTask{ID: "sub-archive", TenantID: "default", ProjectID: project.ID, RootTaskID: root.ID, Status: "FINISHED"}
	if err := store.Create(&sub).Error; err != nil {
		t.Fatalf("seed sub task: %v", err)
	}
	if err := store.Create(&db.Asset{TenantID: "default", ProjectID: project.ID, TaskID: sub.ID, RootTaskID: root.ID, Target: "archive.test", Protocol: "https"}).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	if err := store.Create(&db.FingerprintHit{TenantID: "default", ProjectID: project.ID, TaskID: sub.ID, RootTaskID: root.ID, Target: "archive.test", ProductName: "nginx"}).Error; err != nil {
		t.Fatalf("seed fingerprint: %v", err)
	}
	if err := store.Create(&db.Vulnerability{TenantID: "default", ProjectID: project.ID, TaskID: sub.ID, RootTaskID: root.ID, Target: "archive.test", Plugin: "safe-check"}).Error; err != nil {
		t.Fatalf("seed vulnerability: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodDelete, "/tasks/root-archive", "operator", "7")
	ctx.Params = gin.Params{{Key: "id", Value: root.ID}}
	deleteTask(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected archive 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	var archived db.RootTask
	if err := store.First(&archived, "id = ?", root.ID).Error; err != nil {
		t.Fatalf("archived root task must remain queryable: %v", err)
	}
	if archived.ArchivedAt == nil || archived.Status != "FINISHED" {
		t.Fatalf("expected separate archive timestamp without status rewrite, got %+v", archived)
	}
	for name, model := range map[string]interface{}{
		"sub task":      &db.SubTask{},
		"asset":         &db.Asset{},
		"fingerprint":   &db.FingerprintHit{},
		"vulnerability": &db.Vulnerability{},
	} {
		var count int64
		if err := store.Model(model).Where("root_task_id = ? AND tenant_id = ?", root.ID, "default").Count(&count).Error; err != nil {
			t.Fatalf("count preserved %s: %v", name, err)
		}
		if count != 1 {
			t.Fatalf("expected preserved %s, got count %d", name, count)
		}
	}
	var audit db.TaskAudit
	if err := store.Where("root_task_id = ? AND action = ?", root.ID, "archive").First(&audit).Error; err != nil {
		t.Fatalf("load archive audit: %v", err)
	}
	if audit.TenantID != "default" || audit.ProjectID != project.ID || audit.OperatorID != "7" || audit.BeforeStatus != "FINISHED" || audit.AfterStatus != "FINISHED" {
		t.Fatalf("unexpected archive audit: %+v", audit)
	}

	activeCtx, activeRecorder := newTenantContextWithRole(http.MethodGet, "/tasks?project_id=project-archive", "viewer", "7")
	getTasks(activeCtx)
	if activeRecorder.Code != http.StatusOK || strings.Contains(activeRecorder.Body.String(), root.ID) {
		t.Fatalf("default task list must exclude archived task, got %d (%s)", activeRecorder.Code, activeRecorder.Body.String())
	}
	archivedCtx, archivedRecorder := newTenantContextWithRole(http.MethodGet, "/tasks?project_id=project-archive&archived=only", "viewer", "7")
	getTasks(archivedCtx)
	if archivedRecorder.Code != http.StatusOK || !strings.Contains(archivedRecorder.Body.String(), root.ID) {
		t.Fatalf("archived task list must include archived task, got %d (%s)", archivedRecorder.Code, archivedRecorder.Body.String())
	}
	detailCtx, detailRecorder := newTenantContextWithRole(http.MethodGet, "/tasks/root-archive", "viewer", "7")
	detailCtx.Params = gin.Params{{Key: "id", Value: root.ID}}
	getTaskDetail(detailCtx)
	if detailRecorder.Code != http.StatusOK || !strings.Contains(detailRecorder.Body.String(), `"action":"archive"`) || !strings.Contains(detailRecorder.Body.String(), `"assets":1`) {
		t.Fatalf("archived task detail must retain results and audits, got %d (%s)", detailRecorder.Code, detailRecorder.Body.String())
	}
}

func TestArchiveTaskRejectsActiveAndInaccessibleTasks(t *testing.T) {
	store := setupAITestDB(t)
	projects := []db.Project{
		{ID: "owned-project", TenantID: "default", OwnerUserID: "7", Name: "Owned", Status: "active"},
		{ID: "foreign-project", TenantID: "default", OwnerUserID: "8", Name: "Foreign", Status: "active"},
	}
	if err := store.Create(&projects).Error; err != nil {
		t.Fatalf("seed projects: %v", err)
	}
	tasks := []db.RootTask{
		{ID: "active-task-archive", TenantID: "default", ProjectID: "owned-project", Status: "Running"},
		{ID: "foreign-task-archive", TenantID: "default", ProjectID: "foreign-project", Status: "FINISHED"},
	}
	if err := store.Create(&tasks).Error; err != nil {
		t.Fatalf("seed tasks: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodDelete, "/tasks/active-task-archive", "operator", "7")
	ctx.Params = gin.Params{{Key: "id", Value: "active-task-archive"}}
	deleteTask(ctx)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("expected active archive conflict, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	ctx, recorder = newTenantContextWithRole(http.MethodDelete, "/tasks/foreign-task-archive", "operator", "7")
	ctx.Params = gin.Params{{Key: "id", Value: "foreign-task-archive"}}
	deleteTask(ctx)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected inaccessible project archive forbidden, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	var archiveCount int64
	store.Model(&db.RootTask{}).Where("archived_at IS NOT NULL").Count(&archiveCount)
	if archiveCount != 0 {
		t.Fatalf("rejected archives must not mutate tasks, got %d archived", archiveCount)
	}
	var auditCount int64
	store.Model(&db.TaskAudit{}).Count(&auditCount)
	if auditCount != 0 {
		t.Fatalf("rejected archives must not write audits, got %d", auditCount)
	}
}

func TestGetStatsExcludesArchivedTasks(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.Create(&db.Project{ID: "project-stats-archive", TenantID: "default", OwnerUserID: "7", Name: "Stats", Status: "active"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	archivedAt := time.Now()
	tasks := []db.RootTask{
		{ID: "stats-active", TenantID: "default", ProjectID: "project-stats-archive", Status: "FINISHED"},
		{ID: "stats-archived", TenantID: "default", ProjectID: "project-stats-archive", Status: "FINISHED", ArchivedAt: &archivedAt},
	}
	if err := store.Create(&tasks).Error; err != nil {
		t.Fatalf("seed tasks: %v", err)
	}
	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/stats?project_id=project-stats-archive", "viewer", "7")
	getStats(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected stats 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload struct {
		Tasks int64 `json:"tasks"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if payload.Tasks != 1 {
		t.Fatalf("expected only active task in stats, got %+v", payload)
	}
}

func TestAIPermissions(t *testing.T) {
	tests := []struct {
		method string
		path   string
		want   string
	}{
		{method: "POST", path: "/api/v1/ai/arsenal/analyze", want: "admin"},
		{method: "POST", path: "/api/v1/ai/arsenal/analyze/stream", want: "admin"},
		{method: "POST", path: "/api/v1/ai/chat", want: "operator"},
		{method: "POST", path: "/api/v1/ai/actions/confirm", want: "operator"},
		{method: "GET", path: "/api/v1/ai/copilot/prompts", want: "operator"},
		{method: "GET", path: "/api/v1/ai/config", want: "admin"},
		{method: "PUT", path: "/api/v1/ai/config", want: "admin"},
		{method: "GET", path: "/api/v1/ai/models", want: "admin"},
		{method: "POST", path: "/api/v1/ai/test", want: "admin"},
	}
	for _, tt := range tests {
		if got := matchPermission(tt.method, tt.path); got != tt.want {
			t.Fatalf("%s %s expected %s, got %s", tt.method, tt.path, tt.want, got)
		}
	}
}

func TestTenantRolePermissionMatrix(t *testing.T) {
	tests := []struct {
		method string
		path   string
		want   string
	}{
		{method: "GET", path: "/api/v1/projects", want: "viewer"},
		{method: "GET", path: "/api/v1/tasks/task-1", want: "viewer"},
		{method: "GET", path: "/api/v1/tasks/task-1/config-revisions", want: "viewer"},
		{method: "GET", path: "/api/v1/tasks/task-1/batches", want: "viewer"},
		{method: "GET", path: "/api/v1/reports/export/vulns", want: "viewer"},
		{method: "POST", path: "/api/v1/projects", want: "operator"},
		{method: "POST", path: "/api/v1/projects/proj-1/asset-discovery/fofa/query", want: "operator"},
		{method: "POST", path: "/api/v1/projects/proj-1/asset-discovery/hunter/query", want: "operator"},
		{method: "POST", path: "/api/v1/projects/proj-1/asset-discovery/quake/query", want: "operator"},
		{method: "GET", path: "/api/v1/projects/proj-1/members", want: "operator"},
		{method: "PUT", path: "/api/v1/projects/proj-1/members", want: "operator"},
		{method: "POST", path: "/api/v1/tasks", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/preview-selector", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/validate-targets", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/cancel", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/stop", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/pause", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/resume", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/retry", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/batches/batch-1/pause", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/batches/batch-1/resume", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/batches/batch-1/stop", want: "operator"},
		{method: "POST", path: "/api/v1/tasks/task-1/batches/batch-1/retry", want: "operator"},
		{method: "PUT", path: "/api/v1/tasks/task-1/config", want: "operator"},
		{method: "DELETE", path: "/api/v1/tasks/task-1", want: "operator"},
		{method: "DELETE", path: "/api/v1/tasks/task-1/batches/batch-1", want: "operator"},
		{method: "DELETE", path: "/api/v1/nodes/agent-1", want: "operator"},
		{method: "GET", path: "/api/v1/dictionaries/workflow", want: "admin"},
		{method: "POST", path: "/api/v1/dictionaries/workflow", want: "admin"},
		{method: "PUT", path: "/api/v1/dictionaries/workflow/product", want: "admin"},
		{method: "DELETE", path: "/api/v1/dictionaries/workflow/product", want: "admin"},
		{method: "GET", path: "/api/v1/arsenals/poc", want: "admin"},
		{method: "POST", path: "/api/v1/arsenals/poc/demo.yaml", want: "admin"},
		{method: "DELETE", path: "/api/v1/arsenals/poc/demo.yaml", want: "admin"},
		{method: "POST", path: "/api/v1/arsenals/poc/demo.yaml/approve", want: "admin"},
		{method: "POST", path: "/api/v1/arsenals/poc/demo.yaml/rollback", want: "admin"},
		{method: "GET", path: "/api/v1/arsenals/seed-db", want: "admin"},
		{method: "POST", path: "/api/v1/arsenals/ai/analyze", want: "admin"},
		{method: "POST", path: "/api/v1/ai/arsenal/analyze", want: "admin"},
		{method: "POST", path: "/api/v1/ai/arsenal/analyze/stream", want: "admin"},
		{method: "GET", path: "/api/v1/reports/export/assets", want: "viewer"},
		{method: "GET", path: "/api/v1/reports/export/fingerprints", want: "viewer"},
		{method: "GET", path: "/api/v1/reports/export/scan-workbook", want: "viewer"},
		{method: "GET", path: "/api/v1/fingerprints/targets", want: "viewer"},
		{method: "GET", path: "/api/v1/fingerprints/12/evidence", want: "viewer"},
		{method: "POST", path: "/api/v1/mcp/tools/rule/context", want: "operator"},
		{method: "POST", path: "/api/v1/mcp/tools/rule/debug", want: "operator"},
		{method: "POST", path: "/api/v1/mcp/tools/rule/save", want: "operator"},
		{method: "POST", path: "/api/v1/mcp/tools/rule/apply", want: "admin"},
		{method: "GET", path: "/api/v1/mcp/admin/status", want: "admin"},
		{method: "PUT", path: "/api/v1/mcp/admin/status", want: "admin"},
		{method: "GET", path: "/api/v1/mcp/admin/clients", want: "admin"},
		{method: "POST", path: "/api/v1/mcp/admin/clients/cursor/revoke", want: "admin"},
		{method: "POST", path: "/api/v1/mcp/admin/clients/cursor/disable", want: "admin"},
		{method: "DELETE", path: "/api/v1/mcp/admin/clients/other", want: "admin"},
		{method: "GET", path: "/api/v1/mcp/admin/sessions", want: "admin"},
		{method: "POST", path: "/api/v1/mcp/admin/sessions/revoke", want: "admin"},
		{method: "GET", path: "/api/v1/mcp/admin/invocations", want: "admin"},
		{method: "GET", path: "/api/v1/mcp/admin/events", want: "admin"},
		{method: "GET", path: "/api/v1/mcp/admin/tools", want: "admin"},
		{method: "GET", path: "/api/v1/users", want: "operator"},
		{method: "GET", path: "/api/v1/roles", want: "admin"},
		{method: "POST", path: "/api/v1/roles", want: "admin"},
		{method: "PUT", path: "/api/v1/roles/security-reviewer", want: "admin"},
		{method: "DELETE", path: "/api/v1/roles/security-reviewer", want: "admin"},
		{method: "GET", path: "/api/v1/cloud/accounts", want: "operator"},
		{method: "POST", path: "/api/v1/cloud/instances/cleanup", want: "operator"},
		{method: "POST", path: "/api/v1/cloud/accounts/ca-1/oss/upload", want: "operator"},
		{method: "POST", path: "/api/v1/build/client", want: "admin"},
		{method: "POST", path: "/api/v1/build/jobs/1/cancel", want: "admin"},
		{method: "POST", path: "/api/v1/build/jobs/1/retry", want: "admin"},
		{method: "GET", path: "/api/v1/undocumented", want: "admin"},
	}
	for _, tt := range tests {
		if got := matchPermission(tt.method, tt.path); got != tt.want {
			t.Fatalf("%s %s expected %s, got %s", tt.method, tt.path, tt.want, got)
		}
	}
}

func TestRBACRestrictsArsenalManagementToAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	requests := []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: "/api/v1/arsenals/poc"},
		{method: http.MethodPost, path: "/api/v1/arsenals/poc/demo.yaml"},
		{method: http.MethodGet, path: "/api/v1/dictionaries/workflow"},
		{method: http.MethodPut, path: "/api/v1/dictionaries/workflow/demo"},
		{method: http.MethodPost, path: "/api/v1/ai/arsenal/analyze"},
	}
	for _, request := range requests {
		for _, role := range []string{"viewer", "operator", "admin"} {
			name := role + "_" + request.method + "_" + request.path
			t.Run(name, func(t *testing.T) {
				router := gin.New()
				router.Use(func(c *gin.Context) {
					c.Set("tenant", "tenant-a")
					c.Set("role", role)
					c.Next()
				})
				router.Use(RBACMiddleware())
				router.Handle(request.method, request.path, func(c *gin.Context) {
					c.JSON(http.StatusOK, gin.H{"status": "ok"})
				})

				recorder := httptest.NewRecorder()
				router.ServeHTTP(recorder, httptest.NewRequest(request.method, request.path, nil))
				want := http.StatusForbidden
				if role == "admin" {
					want = http.StatusOK
				}
				if recorder.Code != want {
					t.Fatalf("expected %d, got %d body=%s", want, recorder.Code, recorder.Body.String())
				}
			})
		}
	}
}

func TestRBACKeepsMCPRuleAuthoringPermissions(t *testing.T) {
	tests := []struct {
		method string
		path   string
		want   string
	}{
		{method: http.MethodPost, path: "/api/v1/mcp/tools/rule/context", want: "operator"},
		{method: http.MethodPost, path: "/api/v1/mcp/tools/rule/debug", want: "operator"},
		{method: http.MethodPost, path: "/api/v1/mcp/tools/rule/save", want: "operator"},
		{method: http.MethodPost, path: "/api/v1/mcp/tools/rule/apply", want: "admin"},
	}
	for _, tt := range tests {
		if got := matchPermission(tt.method, tt.path); got != tt.want {
			t.Fatalf("%s %s expected %s, got %s", tt.method, tt.path, tt.want, got)
		}
	}
}

func TestExportVulnsRecordsReportObject(t *testing.T) {
	store := setupAITestDB(t)
	oldRoot := routerRuntime().ObjectStorageRoot
	routerRuntime().ObjectStorageRoot = t.TempDir()
	t.Cleanup(func() {
		routerRuntime().ObjectStorageRoot = oldRoot
	})
	if err := store.Create(&db.Vulnerability{
		TenantID:  "default",
		ProjectID: "p1",
		TaskID:    "task-1",
		Target:    "https://example.com",
		Plugin:    "poc-demo",
		Severity:  "high",
	}).Error; err != nil {
		t.Fatalf("seed vulnerability: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/reports/export/vulns", "admin", "7")
	ctx.Request = httptest.NewRequest(http.MethodGet, "/reports/export/vulns", nil)
	exportVulns(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected export 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "poc-demo") {
		t.Fatalf("expected CSV body to contain vulnerability row, got %s", recorder.Body.String())
	}
	var report db.Report
	if err := store.Where("type = ? AND format = ?", "vulnerabilities", "csv").First(&report).Error; err != nil {
		t.Fatalf("expected report metadata: %v", err)
	}
	key := strings.TrimPrefix(report.FileURL, "local://")
	if key == report.FileURL || key == "" {
		t.Fatalf("unexpected report file url: %s", report.FileURL)
	}
	if _, err := os.Stat(filepath.Join(routerRuntime().ObjectStorageRoot, filepath.FromSlash(key))); err != nil {
		t.Fatalf("expected report object file: %v", err)
	}
}

func TestExportAssetsScopesByRootTaskAndRecordsReportObject(t *testing.T) {
	store := setupAITestDB(t)
	oldRoot := routerRuntime().ObjectStorageRoot
	routerRuntime().ObjectStorageRoot = t.TempDir()
	t.Cleanup(func() {
		routerRuntime().ObjectStorageRoot = oldRoot
	})
	if err := store.Create(&db.Project{ID: "p1", TenantID: "default", OwnerUserID: "7", Name: "p1"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-1", TenantID: "default", ProjectID: "p1", Status: "Finished"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "sub-1", TenantID: "default", ProjectID: "p1", RootTaskID: "root-1", Status: "Finished"}).Error; err != nil {
		t.Fatalf("seed sub task: %v", err)
	}
	assets := []db.Asset{
		{TenantID: "default", ProjectID: "p1", TaskID: "sub-1", RootTaskID: "root-1", Target: "https://in-scope.example", Protocol: "https", Port: 443, URL: "https://in-scope.example", Title: "in-scope"},
		{TenantID: "default", ProjectID: "p1", TaskID: "other-task", RootTaskID: "other-root", Target: "https://out-of-scope.example", Protocol: "https", Port: 443, URL: "https://out-of-scope.example", Title: "out-of-scope"},
	}
	if err := store.Create(&assets).Error; err != nil {
		t.Fatalf("seed assets: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/reports/export/assets?task_id=root-1", "admin", "7")
	ctx.Request = httptest.NewRequest(http.MethodGet, "/reports/export/assets?task_id=root-1", nil)
	exportAssets(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected export 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	if !strings.Contains(body, "in-scope.example") || strings.Contains(body, "out-of-scope.example") {
		t.Fatalf("expected CSV body to only contain root task assets, got %s", body)
	}
	var report db.Report
	if err := store.Where("type = ? AND format = ?", "assets", "csv").First(&report).Error; err != nil {
		t.Fatalf("expected asset report metadata: %v", err)
	}
	key := strings.TrimPrefix(report.FileURL, "local://")
	if key == report.FileURL || key == "" {
		t.Fatalf("unexpected asset report file url: %s", report.FileURL)
	}
	if _, err := os.Stat(filepath.Join(routerRuntime().ObjectStorageRoot, filepath.FromSlash(key))); err != nil {
		t.Fatalf("expected asset report object file: %v", err)
	}
}

func TestExportFingerprintsScopesByRootTaskAndRecordsReportObject(t *testing.T) {
	store := setupAITestDB(t)
	oldRoot := routerRuntime().ObjectStorageRoot
	routerRuntime().ObjectStorageRoot = t.TempDir()
	t.Cleanup(func() {
		routerRuntime().ObjectStorageRoot = oldRoot
	})
	if err := store.Create(&db.Project{ID: "p1", TenantID: "default", OwnerUserID: "7", Name: "p1"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-1", TenantID: "default", ProjectID: "p1", Status: "Finished"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "sub-1", TenantID: "default", ProjectID: "p1", RootTaskID: "root-1", Status: "Finished"}).Error; err != nil {
		t.Fatalf("seed sub task: %v", err)
	}
	fps := []db.FingerprintHit{
		{TenantID: "default", ProjectID: "p1", TaskID: "sub-1", RootTaskID: "root-1", Target: "https://in-scope.example", ProductName: "nginx", RuleName: "nginx-title"},
		{TenantID: "default", ProjectID: "p1", TaskID: "other-task", RootTaskID: "other-root", Target: "https://out-of-scope.example", ProductName: "apache", RuleName: "apache-title"},
	}
	if err := store.Create(&fps).Error; err != nil {
		t.Fatalf("seed fingerprints: %v", err)
	}

	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/reports/export/fingerprints?task_id=root-1", "admin", "7")
	ctx.Request = httptest.NewRequest(http.MethodGet, "/reports/export/fingerprints?task_id=root-1", nil)
	exportFingerprints(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected export 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	if !strings.Contains(body, "nginx") || strings.Contains(body, "apache") {
		t.Fatalf("expected CSV body to only contain root task fingerprints, got %s", body)
	}
	var report db.Report
	if err := store.Where("type = ? AND format = ?", "fingerprints", "csv").First(&report).Error; err != nil {
		t.Fatalf("expected fingerprint report metadata: %v", err)
	}
	key := strings.TrimPrefix(report.FileURL, "local://")
	if key == report.FileURL || key == "" {
		t.Fatalf("unexpected fingerprint report file url: %s", report.FileURL)
	}
	if _, err := os.Stat(filepath.Join(routerRuntime().ObjectStorageRoot, filepath.FromSlash(key))); err != nil {
		t.Fatalf("expected fingerprint report object file: %v", err)
	}
}
