package sentinel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/ai"
	"github.com/TokEat/argus/server/internal/db"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func sentinelTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()))
	store, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := store.AutoMigrate(
		&db.SystemConfig{}, &db.RootTask{}, &db.SubTask{}, &db.TaskBatch{}, &db.TaskConfigRevision{},
		&db.Node{}, &db.Asset{}, &db.FingerprintHit{}, &db.Vulnerability{}, &db.EgressBanEvent{}, &db.NodeBan{}, &db.TaskAudit{},
	); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	return store
}

func seedSentinelAIConfig(t *testing.T, store *gorm.DB) {
	t.Helper()
	now := time.Now()
	for _, row := range []db.SystemConfig{
		{Key: "ai_base_url", Value: "http://llm.local/v1", UpdatedAt: now},
		{Key: "ai_api_key", Value: "secret", UpdatedAt: now},
		{Key: "ai_model", Value: "test-model", UpdatedAt: now},
	} {
		if err := store.Save(&row).Error; err != nil {
			t.Fatalf("seed ai config: %v", err)
		}
	}
}

// fakeSentinelChat implements ai.ChatClient, returning a canned raw payload.
type fakeSentinelChat struct {
	calls int
	raw   string
	err   error
}

func (f *fakeSentinelChat) CompleteJSON(ctx context.Context, cfg ai.Config, messages []ai.ChatMessage) (string, error) {
	f.calls++
	return f.raw, f.err
}
func (f *fakeSentinelChat) CompleteWithTools(ctx context.Context, cfg ai.Config, messages []ai.ChatMessage, tools []ai.ToolDefinition) (string, []ai.ToolCall, error) {
	f.calls++
	return f.raw, nil, f.err
}
func (f *fakeSentinelChat) StreamWithTools(ctx context.Context, cfg ai.Config, messages []ai.ChatMessage, tools []ai.ToolDefinition, onToken func(string), onToolCall func(ai.ToolCall)) (string, []ai.ToolCall, error) {
	f.calls++
	return f.raw, nil, f.err
}

// fakePusher records PushSubTaskToAgent deliveries.
type fakePusher struct {
	pushes []pushRecord
	err    error
}

type pushRecord struct {
	agentID string
	subID   string
}

func (p *fakePusher) PushSubTaskToAgent(ctx context.Context, agentID string, sub db.SubTask) error {
	p.pushes = append(p.pushes, pushRecord{agentID: agentID, subID: sub.ID})
	return p.err
}

// seedActiveRoot seeds a Running root + batch + one Running subtask so the
// homogeneity detector treats root-1 as actively scanning.
func seedActiveRoot(t *testing.T, store *gorm.DB, rootID string) {
	t.Helper()
	root := db.RootTask{ID: rootID, TenantID: "default", ProjectID: "p1", Status: "Running"}
	sub := db.SubTask{ID: rootID + "-sub", TenantID: "default", ProjectID: "p1", RootTaskID: rootID, Status: "Running", ChunkTargets: `["10.0.0.1"]`}
	for _, row := range []interface{}{&root, &sub} {
		if err := store.Create(row).Error; err != nil {
			t.Fatalf("seed active root: %v", err)
		}
	}
}

func seedVulnAt(t *testing.T, store *gorm.DB, rootID, target, plugin, response string) {
	t.Helper()
	v := db.Vulnerability{
		TenantID: "default", ProjectID: "p1", RootTaskID: rootID,
		Target: target, Plugin: plugin, Severity: "high", Status: "open", Response: response,
	}
	if err := store.Create(&v).Error; err != nil {
		t.Fatalf("seed vuln %s: %v", target, err)
	}
}

func seedWebAssetAt(t *testing.T, store *gorm.DB, tenantID, projectID, rootID, target, bodySHA256 string) {
	t.Helper()
	asset := db.Asset{
		TenantID: tenantID, ProjectID: projectID, RootTaskID: rootID, TaskID: rootID + "-sub", Target: target, Protocol: "Web",
		Service: "http/400", Title: "400 Bad Request", Status: "alive",
		Tags: fmt.Sprintf(`{"type":"Web","uri":%q,"web":{"status":"400","title":"400 Bad Request","body_sha256":%q}}`, target, bodySHA256),
	}
	if err := store.Create(&asset).Error; err != nil {
		t.Fatalf("seed web asset %s: %v", target, err)
	}
}

func reloadEvent(t *testing.T, store *gorm.DB, id uint) db.EgressBanEvent {
	t.Helper()
	var ev db.EgressBanEvent
	if err := store.First(&ev, id).Error; err != nil {
		t.Fatalf("reload event %d: %v", id, err)
	}
	return ev
}

// --- detect: homogeneity ---

func TestDetectHomogeneityEmitsAndDedupes(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	body := "HTTP/1.1 403 Forbidden\r\n\r\n<h1>WAF blocked</h1>"
	for _, port := range []string{"80", "81", "443", "8080", "9090"} {
		seedVulnAt(t, store, "root-1", "10.0.0.1:"+port, "nacos-version", body)
	}

	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatalf("detect tick: %v", err)
	}
	var events []db.EgressBanEvent
	if err := store.Where("signal_type = ?", SignalHomogeneity).Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 homogeneity event, got %d", len(events))
	}
	ev := events[0]
	if ev.Target != "10.0.0.1" || ev.Host != "10.0.0.1" || ev.Classification != ClassPending {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if ev.Status != EventOpen {
		t.Fatalf("event status=%s want open", ev.Status)
	}

	// Second tick must dedupe — still exactly one open event for the host.
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatalf("second detect tick: %v", err)
	}
	var count int64
	store.Model(&db.EgressBanEvent{}).Where("signal_type = ? AND target = ?", SignalHomogeneity, "10.0.0.1").Count(&count)
	if count != 1 {
		t.Fatalf("dedupe failed, want 1 event, got %d", count)
	}
}

func TestDetectHomogeneityIgnoresDiverseBodies(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	for i, port := range []string{"80", "81", "443", "8080", "9090"} {
		seedVulnAt(t, store, "root-1", "10.0.0.1:"+port, "p", fmt.Sprintf("unique body %d", i))
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatalf("detect tick: %v", err)
	}
	var count int64
	store.Model(&db.EgressBanEvent{}).Where("signal_type = ?", SignalHomogeneity).Count(&count)
	if count != 0 {
		t.Fatalf("diverse bodies must not trigger homogeneity, got %d events", count)
	}
}

func TestDetectHomogeneityFromWebAssetsWithoutFindings(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	for _, port := range []string{"8400", "8443", "8500", "8600", "8800"} {
		seedWebAssetAt(t, store, "default", "p1", "root-1", "https://mobile.example.test:"+port, "same-400-body")
	}

	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatalf("detect tick: %v", err)
	}
	var events []db.EgressBanEvent
	if err := store.Where("signal_type = ?", SignalHomogeneity).Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("web assets without vulnerabilities must produce one event, got %d", len(events))
	}
	if events[0].Target != "mobile.example.test" || events[0].TenantID != "default" {
		t.Fatalf("unexpected web evidence event: %+v", events[0])
	}
	if !strings.Contains(events[0].Evidence, `"evidence_source":"web_assets"`) || !strings.Contains(events[0].Evidence, `"400"`) {
		t.Fatalf("event should contain web status evidence: %s", events[0].Evidence)
	}
}

func TestDetectHomogeneityParsesURLPortsAndPreservesTenant(t *testing.T) {
	store := sentinelTestDB(t)
	root := db.RootTask{ID: "root-tenant", TenantID: "tenant-a", ProjectID: "pa", Status: "Running"}
	sub := db.SubTask{ID: "sub-tenant", TenantID: "tenant-a", ProjectID: "pa", RootTaskID: root.ID, Status: "Running", ChunkTargets: `["example.test"]`}
	for _, row := range []interface{}{&root, &sub} {
		if err := store.Create(row).Error; err != nil {
			t.Fatalf("seed tenant root: %v", err)
		}
	}
	for _, port := range []string{"400", "401", "403", "404"} {
		seedVulnAt(t, store, root.ID, "https://example.test:"+port+"/login", "p", "same response")
	}
	if err := store.Model(&db.Vulnerability{}).Where("root_task_id = ?", root.ID).Updates(map[string]interface{}{"tenant_id": "tenant-a", "project_id": "pa"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatalf("detect tick: %v", err)
	}
	var event db.EgressBanEvent
	if err := store.Where("signal_type = ?", SignalHomogeneity).First(&event).Error; err != nil {
		t.Fatalf("URL targets with explicit ports should be detected: %v", err)
	}
	if event.TenantID != "tenant-a" || event.ProjectID != "pa" || event.Target != "example.test" {
		t.Fatalf("tenant/target scope lost: %+v", event)
	}
}

func TestSplitTarget(t *testing.T) {
	for _, tc := range []struct{ target, host, port string }{
		{"https://example.test:8443/login", "example.test", "8443"},
		{"http://example.test/", "example.test", "80"},
		{"https://example.test", "example.test", "443"},
		{"10.0.0.1:8080", "10.0.0.1", "8080"},
		{"10.0.0.1", "10.0.0.1", ""},
	} {
		host, port := splitTarget(tc.target)
		if host != tc.host || port != tc.port {
			t.Errorf("splitTarget(%q)=(%q,%q), want (%q,%q)", tc.target, host, port, tc.host, tc.port)
		}
	}
}

func TestDetectHomogeneityNormalizesDynamicErrorPagesWithoutAI(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	for i, port := range []string{"8400", "8443", "8500", "8600"} {
		target := "https://mobile.example.test:" + port
		seedWebAssetAt(t, store, "default", "p1", "root-1", target, fmt.Sprintf("different-body-%d", i))
		if err := store.Model(&db.Asset{}).Where("target = ?", target).
			Update("tags", fmt.Sprintf(`{"type":"Web","web":{"status":"403","title":"Request blocked","body_sha256":"different-body-%d","body_preview":"request blocked request id <num>"}}`, i)).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatal(err)
	}
	var ev db.EgressBanEvent
	if err := store.Where("signal_type = ?", SignalHomogeneity).First(&ev).Error; err != nil {
		t.Fatal(err)
	}
	if ev.Classification != ClassSharedFrontend || ev.RecommendedAction != ActionQuarantineAssets || ev.Confidence < 0.95 {
		t.Fatalf("deterministic normalized review missing: %+v", ev)
	}
	if !strings.Contains(ev.Evidence, `"match_kind":"normalized"`) {
		t.Fatalf("expected normalized evidence: %s", ev.Evidence)
	}
	// No AI config: the deterministic event is still executed and all original
	// assets remain available as tainted observations.
	if err := RunExecuteTick(context.Background(), store, nil, false); err != nil {
		t.Fatal(err)
	}
	var assets []db.Asset
	if err := store.Where("root_task_id = ?", "root-1").Find(&assets).Error; err != nil {
		t.Fatal(err)
	}
	if len(assets) != 4 {
		t.Fatalf("assets must be retained, got %d", len(assets))
	}
	for _, asset := range assets {
		if asset.TaintStatus != TaintSuspectCatchall || asset.TaintReason == "" {
			t.Fatalf("asset was not quarantined: %+v", asset)
		}
	}
}

func TestDetectHomogeneityNormalizesDynamic200Pages(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	for i, port := range []string{"8000", "8001", "8002", "8003"} {
		target := "http://cloud.example.test:" + port
		seedWebAssetAt(t, store, "default", "p1", "root-1", target, fmt.Sprintf("raw-body-%d", i))
		tags := fmt.Sprintf(`{"type":"Web","web":{"status":"200","title":"Cloud frontend","body_sha256":"raw-body-%d","body_preview":"welcome request id <num> token <token>"}}`, i)
		if err := store.Model(&db.Asset{}).Where("target = ?", target).Update("tags", tags).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatal(err)
	}
	var ev db.EgressBanEvent
	if err := store.Where("signal_type = ?", SignalHomogeneity).First(&ev).Error; err != nil {
		t.Fatal(err)
	}
	if ev.Classification != ClassPending || ev.RecommendedAction == ActionQuarantineAssets {
		t.Fatalf("normalized HTTP 200 alone is insufficient to quarantine applications: %+v", ev)
	}
}

func TestDetectHomogeneityNearPagesRequireReview(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	for i, port := range []string{"8400", "8443", "8500", "8600"} {
		target := "https://mobile.example.test:" + port
		seedWebAssetAt(t, store, "default", "p1", "root-1", target, fmt.Sprintf("different-body-%d", i))
		tags := fmt.Sprintf(`{"type":"Web","web":{"status":"200","title":"Cloud frontend","body_sha256":"different-body-%d","body_simhash":"%d","body_preview":"different preview %d"}}`, i, 1000+i, i)
		if err := store.Model(&db.Asset{}).Where("target = ?", target).Update("tags", tags).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatal(err)
	}
	var ev db.EgressBanEvent
	if err := store.Where("signal_type = ?", SignalHomogeneity).First(&ev).Error; err != nil {
		t.Fatal(err)
	}
	if ev.Classification != ClassPending || !strings.Contains(ev.Evidence, `"match_kind":"near"`) {
		t.Fatalf("SimHash-only evidence must stay pending: %+v", ev)
	}
}

func TestDetectHomogeneityAcrossDomainsDeduplicatesWithCanonical(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	for _, host := range []string{"b.example.test", "a.example.test"} {
		target := "https://" + host
		seedWebAssetAt(t, store, "default", "p1", "root-1", target, "same-full-body")
		tags := `{"type":"Web","web":{"status":"200","title":"Same application","body_sha256":"same-full-body","cert_sha256":"same-cert","body_preview":"same application"}}`
		if err := store.Model(&db.Asset{}).Where("target = ?", target).Updates(map[string]interface{}{"tags": tags, "source": "192.0.2.10:443"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatal(err)
	}
	var ev db.EgressBanEvent
	if err := store.Where("signal_type = ?", SignalHomogeneity).First(&ev).Error; err != nil {
		t.Fatal(err)
	}
	if ev.Classification != ClassDuplicateWeb || !strings.Contains(ev.Evidence, `"canonical_target":"https://a.example.test"`) {
		t.Fatalf("duplicate review/canonical missing: %+v evidence=%s", ev, ev.Evidence)
	}
	if err := RunExecuteTick(context.Background(), store, nil, false); err != nil {
		t.Fatal(err)
	}
	var canonical, duplicate db.Asset
	if err := store.Where("target = ?", "https://a.example.test").First(&canonical).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Where("target = ?", "https://b.example.test").First(&duplicate).Error; err != nil {
		t.Fatal(err)
	}
	if canonical.TaintStatus != "" || duplicate.TaintStatus != TaintDuplicateWeb {
		t.Fatalf("canonical=%+v duplicate=%+v", canonical, duplicate)
	}
}

// --- detect: success drop ---

func TestDetectSuccessDropEmitsEvent(t *testing.T) {
	store := sentinelTestDB(t)
	root := db.RootTask{ID: "root-sd", TenantID: "default", ProjectID: "p1", Status: "Running"}
	if err := store.Create(&root).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// 10 finished attempts with explicit rate-limit evidence, 8 failed.
	statuses := []string{"Failed", "Failed", "Failed", "Timeout", "Failed", "Failed", "Failed", "Timeout", "Succeeded", "Succeeded"}
	for i, st := range statuses {
		sub := db.SubTask{
			ID: fmt.Sprintf("sd-sub-%d", i), TenantID: "default", ProjectID: "p1", RootTaskID: "root-sd",
			Status: st, FailureReason: "HTTP 429 Too Many Requests", AgentID: "agent-bad", ChunkTargets: `["10.0.0.9"]`, MaxRetry: 3, FinishedAt: &now,
		}
		if err := store.Create(&sub).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatalf("detect success drop: %v", err)
	}
	var events []db.EgressBanEvent
	if err := store.Where("signal_type = ?", SignalSuccessDrop).Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 success_drop event, got %d", len(events))
	}
	ev := events[0]
	if ev.RootTaskID != "root-sd" || ev.AgentID != "agent-bad" || ev.Target != "" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if ev.Classification != ClassPending || ev.Status != EventOpen {
		t.Fatalf("event should be pending/open: %+v", ev)
	}
}

// Regression: once an event is handled (executed/dismissed), the same evidence
// must not re-fire on every tick — dedup is time-windowed, not status=open-only.
func TestDetectDoesNotRefireAfterExecuted(t *testing.T) {
	store := sentinelTestDB(t)

	// success_drop scope
	root := db.RootTask{ID: "root-sd", TenantID: "default", ProjectID: "p1", Status: "Running"}
	if err := store.Create(&root).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	statuses := []string{"Failed", "Failed", "Failed", "Timeout", "Failed", "Failed", "Failed", "Timeout", "Succeeded", "Succeeded"}
	for i, st := range statuses {
		sub := db.SubTask{
			ID: fmt.Sprintf("sd-sub-%d", i), TenantID: "default", ProjectID: "p1", RootTaskID: "root-sd",
			Status: st, FailureReason: "HTTP 429 Too Many Requests", AgentID: "agent-bad", ChunkTargets: `["10.0.0.9"]`, MaxRetry: 3, FinishedAt: &now,
		}
		if err := store.Create(&sub).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatalf("detect success drop: %v", err)
	}

	// Simulate the executor handling the event: it is no longer open.
	res := store.Model(&db.EgressBanEvent{}).Where("signal_type = ?", SignalSuccessDrop).
		Updates(map[string]interface{}{"status": EventExecuted, "executed_by": "sentinel-auto"})
	if res.RowsAffected != 1 {
		t.Fatalf("mark executed rows=%d want 1", res.RowsAffected)
	}

	// Next tick sees the same still-failing subtasks but must NOT insert a dup.
	if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatalf("second detect tick: %v", err)
	}
	var count int64
	store.Model(&db.EgressBanEvent{}).Where("signal_type = ?", SignalSuccessDrop).Count(&count)
	if count != 1 {
		t.Fatalf("executed event re-fired: want 1 success_drop event, got %d", count)
	}

	// homogeneity scope: same guarantee for host-scoped events.
	seedActiveRoot(t, store, "root-hom")
	body := "HTTP/1.1 403 Forbidden\r\n\r\n<h1>WAF blocked</h1>"
	for _, port := range []string{"80", "81", "443", "8080", "9090"} {
		seedVulnAt(t, store, "root-hom", "10.0.0.1:"+port, "nacos-version", body)
	}
	if err := detectHomogeneity(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatalf("detect homogeneity: %v", err)
	}
	store.Model(&db.EgressBanEvent{}).Where("signal_type = ?", SignalHomogeneity).
		Updates(map[string]interface{}{"status": EventExecuted})
	if err := detectHomogeneity(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatalf("second homogeneity tick: %v", err)
	}
	store.Model(&db.EgressBanEvent{}).Where("signal_type = ?", SignalHomogeneity).Count(&count)
	if count != 1 {
		t.Fatalf("executed homogeneity event re-fired: want 1, got %d", count)
	}
}

// --- decide ---

func TestDecideClassifiesAndPersists(t *testing.T) {
	store := sentinelTestDB(t)
	seedSentinelAIConfig(t, store)
	ev := db.EgressBanEvent{
		TenantID: "default", RootTaskID: "root-1", Target: "10.0.0.1", Host: "10.0.0.1",
		AgentID: "agent-bad", SignalType: SignalHomogeneity, Classification: ClassPending,
		Evidence: `{"sample":"x"}`, Status: EventOpen,
	}
	if err := store.Create(&ev).Error; err != nil {
		t.Fatal(err)
	}
	client := &fakeSentinelChat{raw: `{"classification":"waf_challenge","action":"flag_findings","confidence":0.88,"reason":"所有端口返回同一拦截页"}`}
	n, err := Decide(context.Background(), store, client, 10)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if n != 1 || client.calls != 1 {
		t.Fatalf("decided=%d calls=%d, want 1/1", n, client.calls)
	}
	updated := reloadEvent(t, store, ev.ID)
	if updated.Classification != ClassWAFChallenge || updated.RecommendedAction != ActionFlagFindings {
		t.Fatalf("decision not persisted: %+v", updated)
	}
	if updated.Confidence != 0.88 || updated.ActionReason == "" {
		t.Fatalf("confidence/reason not persisted: %+v", updated)
	}
}

func TestDecideSkipsWithoutAIConfig(t *testing.T) {
	store := sentinelTestDB(t) // no ai config
	ev := db.EgressBanEvent{
		TenantID: "default", RootTaskID: "root-1", Target: "10.0.0.1", SignalType: SignalHomogeneity,
		Classification: ClassPending, Status: EventOpen,
	}
	if err := store.Create(&ev).Error; err != nil {
		t.Fatal(err)
	}
	client := &fakeSentinelChat{raw: `{"classification":"banned","action":"backoff"}`}
	n, err := Decide(context.Background(), store, client, 10)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if n != 0 || client.calls != 0 {
		t.Fatalf("without config decide must be a no-op, n=%d calls=%d", n, client.calls)
	}
	if got := reloadEvent(t, store, ev.ID).Classification; got != ClassPending {
		t.Fatalf("event should stay pending, got %s", got)
	}
}

func TestDecideLeavesEventPendingOnLLMError(t *testing.T) {
	store := sentinelTestDB(t)
	seedSentinelAIConfig(t, store)
	ev := db.EgressBanEvent{
		TenantID: "default", RootTaskID: "root-1", Target: "10.0.0.1", SignalType: SignalSuccessDrop,
		Classification: ClassPending, Status: EventOpen,
	}
	if err := store.Create(&ev).Error; err != nil {
		t.Fatal(err)
	}
	client := &fakeSentinelChat{err: errors.New("llm down")}
	if _, err := Decide(context.Background(), store, client, 10); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if got := reloadEvent(t, store, ev.ID).Classification; got != ClassPending {
		t.Fatalf("LLM failure must leave event pending for retry, got %s", got)
	}
}

// --- execute ---

func seedRescanFixture(t *testing.T, store *gorm.DB) (db.SubTask, db.EgressBanEvent) {
	t.Helper()
	root := db.RootTask{ID: "root-1", TenantID: "default", ProjectID: "p1", Status: "Running", CurrentConfigVersion: 0}
	batch := db.TaskBatch{
		ID: "b1", TenantID: "default", ProjectID: "p1", RootTaskID: "root-1",
		LatestAttemptID: "b1-attempt-1", CurrentAttemptNo: 1, AttemptCount: 1, ControlState: string(db.BatchControlActive),
	}
	now := time.Now()
	sub := db.SubTask{
		ID: "b1-attempt-1", TenantID: "default", ProjectID: "p1", RootTaskID: "root-1", BatchID: "b1",
		AttemptNo: 1, Status: "Failed", AgentID: "agent-bad", ChunkTargets: `["10.0.0.1"]`, MaxRetry: 3, FinishedAt: &now,
	}
	for _, row := range []interface{}{&root, &batch, &sub} {
		if err := store.Create(row).Error; err != nil {
			t.Fatalf("seed rescan fixture: %v", err)
		}
	}
	ev := db.EgressBanEvent{
		TenantID: "default", RootTaskID: "root-1", SubTaskID: sub.ID, ProjectID: "p1",
		Target: "10.0.0.1", Host: "10.0.0.1", AgentID: "agent-bad",
		SignalType: SignalHomogeneity, Classification: ClassBanned,
		RecommendedAction: ActionRescanOtherNode, Status: EventOpen,
	}
	if err := store.Create(&ev).Error; err != nil {
		t.Fatalf("seed event: %v", err)
	}
	return sub, ev
}

func TestExecuteBackoffRecordsBanAndCloses(t *testing.T) {
	store := sentinelTestDB(t)
	ev := db.EgressBanEvent{
		TenantID: "default", RootTaskID: "root-1", Target: "10.0.0.1", Host: "10.0.0.1",
		AgentID: "agent-bad", SignalType: SignalSuccessDrop, Classification: ClassBanned,
		RecommendedAction: ActionBackoff, Status: EventOpen,
	}
	if err := store.Create(&ev).Error; err != nil {
		t.Fatal(err)
	}
	if err := RunExecuteTick(context.Background(), store, nil, false); err != nil {
		t.Fatalf("execute tick: %v", err)
	}
	var ban db.NodeBan
	err := store.Where("tenant_id = ? AND target = ? AND agent_id = ?", "default", "10.0.0.1", "agent-bad").First(&ban).Error
	if err != nil {
		t.Fatalf("backoff must record ban memory: %v", err)
	}
	if ban.CooldownUntil == nil || !ban.CooldownUntil.After(time.Now()) {
		t.Fatalf("ban cooldown_until should be in the future: %+v", ban)
	}
	if got := reloadEvent(t, store, ev.ID).Status; got != EventExecuted {
		t.Fatalf("backoff event should be executed, got %s", got)
	}
}

func TestExecuteRescanGatedWithoutAutoExecute(t *testing.T) {
	store := sentinelTestDB(t)
	seedRescanFixture(t, store)
	pusher := &fakePusher{}
	if err := RunExecuteTick(context.Background(), store, pusher, false); err != nil {
		t.Fatalf("execute tick: %v", err)
	}
	var open int64
	store.Model(&db.EgressBanEvent{}).Where("status = ?", EventOpen).Count(&open)
	if open != 1 {
		t.Fatalf("rescan must stay open when auto_execute is off, open=%d", open)
	}
	if len(pusher.pushes) != 0 {
		t.Fatalf("no push should happen while gated, got %d", len(pusher.pushes))
	}
	var newAttempts int64
	store.Model(&db.SubTask{}).Where("root_task_id = ? AND trigger = ?", "root-1", TriggerEgressBanRecovery).Count(&newAttempts)
	if newAttempts != 0 {
		t.Fatalf("no rescan attempt should be created while gated, got %d", newAttempts)
	}
}

func TestExecuteRescanOtherNodeRoutesToCleanAgent(t *testing.T) {
	store := sentinelTestDB(t)
	sub, ev := seedRescanFixture(t, store)
	// Two agents: the banned one and a clean one.
	for _, n := range []db.Node{
		{AgentID: "agent-bad", TenantID: "default", Status: "Alive", RunningTasks: 1},
		{AgentID: "agent-good", TenantID: "default", Status: "Alive", RunningTasks: 0},
	} {
		if err := store.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
	}
	pusher := &fakePusher{}
	ex := &Executor{DB: store, Pusher: pusher, Opts: ExecutorOptions{AutoExecute: true}}
	updated, err := ex.ExecuteByID(context.Background(), ev.ID, "admin-1", "")
	if err != nil {
		t.Fatalf("execute by id: %v", err)
	}
	if updated.Status != EventExecuted {
		t.Fatalf("event should be executed, got %s", updated.Status)
	}
	// A fresh recovery attempt was appended and hard-routed to the clean agent.
	var attempts []db.SubTask
	if err := store.Where("root_task_id = ? AND trigger = ?", "root-1", TriggerEgressBanRecovery).Find(&attempts).Error; err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 {
		t.Fatalf("want 1 recovery attempt, got %d", len(attempts))
	}
	got := attempts[0]
	if got.RoutedAgentID != "agent-good" {
		t.Fatalf("rescan routed to %s, want agent-good", got.RoutedAgentID)
	}
	if got.AgentID != "" {
		t.Fatalf("fresh attempt must be unrouted-bound, agent_id=%q", got.AgentID)
	}
	if got.Status != "Pending" {
		t.Fatalf("prepared status=%s want Pending", got.Status)
	}
	if len(pusher.pushes) != 1 || pusher.pushes[0].agentID != "agent-good" {
		t.Fatalf("expected 1 push to agent-good, got %+v", pusher.pushes)
	}
	// The originating failed attempt is untouched and terminal.
	reloaded := db.SubTask{}
	if err := store.First(&reloaded, "id = ?", sub.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Status != "Failed" {
		t.Fatalf("original attempt status=%s want Failed", reloaded.Status)
	}
	// Ban memory recorded for the banned egress.
	var ban db.NodeBan
	if err := store.Where("tenant_id = ? AND target = ? AND agent_id = ?", "default", "10.0.0.1", "agent-bad").First(&ban).Error; err != nil {
		t.Fatalf("rescan must record ban memory: %v", err)
	}
}
