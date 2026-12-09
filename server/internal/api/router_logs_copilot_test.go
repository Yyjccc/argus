package api

import (
	"encoding/json"

	"net/http"
	"net/http/httptest"

	"strconv"
	"strings"

	"testing"
	"time"

	aipkg "github.com/TokEat/argus/server/internal/ai"
	"github.com/TokEat/argus/server/internal/db"

	"github.com/gin-gonic/gin"
)

func TestAgentLogSummaryAndRetentionCleanup(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.AutoMigrate(&db.AgentLog{}); err != nil {
		t.Fatalf("migrate agent logs: %v", err)
	}
	if err := store.Create(&db.Node{TenantID: "default", AgentID: "agent-1", Status: "Alive"}).Error; err != nil {
		t.Fatalf("seed tenant node: %v", err)
	}
	if err := store.Create(&db.Node{TenantID: "other", AgentID: "agent-2", Status: "Alive"}).Error; err != nil {
		t.Fatalf("seed other tenant node: %v", err)
	}
	oldTime := time.Now().AddDate(0, 0, -30)
	nowMs := time.Now().UnixMilli()
	logs := []db.AgentLog{
		{AgentID: "agent-1", Level: "ERROR", Message: "expired", Timestamp: oldTime.UnixMilli(), CreatedAt: oldTime},
		{AgentID: "agent-1", Level: "ERROR", Message: "recent", Timestamp: nowMs, CreatedAt: time.Now()},
		{AgentID: "agent-2", Level: "ERROR", Message: "other tenant", Timestamp: nowMs, CreatedAt: time.Now()},
	}
	if err := store.Create(&logs).Error; err != nil {
		t.Fatalf("seed logs: %v", err)
	}

	deleted, err := cleanupAgentLogsOnce(7)
	if err != nil {
		t.Fatalf("cleanup logs: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("expected one expired log to be deleted, got %d", deleted)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/agent-logs/summary?agent_id=agent-1")
	getAgentLogSummary(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected summary response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		LevelCounts []agentLogLevelCount `json:"level_counts"`
		RecentErrs  []db.AgentLog        `json:"recent_errors"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if len(resp.LevelCounts) != 1 || resp.LevelCounts[0].Level != "ERROR" || resp.LevelCounts[0].Count != 1 {
		t.Fatalf("expected tenant scoped ERROR count, got %+v", resp.LevelCounts)
	}
	if len(resp.RecentErrs) != 1 || resp.RecentErrs[0].AgentID != "agent-1" {
		t.Fatalf("expected tenant scoped recent errors, got %+v", resp.RecentErrs)
	}
}

func TestGetAgentLogsUsesAgentIDPrimaryKeyAndTenantScope(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.AutoMigrate(&db.AgentLog{}); err != nil {
		t.Fatalf("migrate agent logs: %v", err)
	}
	if err := store.Create(&db.Node{TenantID: "default", AgentID: "agent-1", Status: "Alive"}).Error; err != nil {
		t.Fatalf("seed default node: %v", err)
	}
	if err := store.Create(&db.Node{TenantID: "other", AgentID: "agent-2", Status: "Alive"}).Error; err != nil {
		t.Fatalf("seed other tenant node: %v", err)
	}
	nowMs := time.Now().UnixMilli()
	if err := store.Create(&[]db.AgentLog{
		{AgentID: "agent-1", Level: "INFO", Message: "default tenant log", Timestamp: nowMs, CreatedAt: time.Now()},
		{AgentID: "agent-2", Level: "INFO", Message: "other tenant log", Timestamp: nowMs, CreatedAt: time.Now()},
	}).Error; err != nil {
		t.Fatalf("seed logs: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/agents/agent-1/logs?limit=10")
	ctx.Params = gin.Params{{Key: "id", Value: "agent-1"}}
	getAgentLogs(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected logs response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var logs []db.AgentLog
	if err := json.Unmarshal(recorder.Body.Bytes(), &logs); err != nil {
		t.Fatalf("decode logs: %v", err)
	}
	if len(logs) != 1 || logs[0].AgentID != "agent-1" || logs[0].Message != "default tenant log" {
		t.Fatalf("expected default tenant agent log, got %+v", logs)
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/agents/missing/logs")
	ctx.Params = gin.Params{{Key: "id", Value: "missing"}}
	getAgentLogs(ctx)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("expected missing agent 404, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/agents/agent-2/logs")
	ctx.Params = gin.Params{{Key: "id", Value: "agent-2"}}
	getAgentLogs(ctx)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("expected cross-tenant agent 404, got %d (%s)", recorder.Code, recorder.Body.String())
	}
}

func TestGetAgentLogsReturnsHistoricalLogsWithoutNode(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.AutoMigrate(&db.AgentLog{}); err != nil {
		t.Fatalf("migrate agent logs: %v", err)
	}
	nowMs := time.Now().UnixMilli()
	if err := store.Create(&db.AgentLog{
		AgentID:   "agent-history",
		Level:     "INFO",
		Message:   "historical log without node",
		Timestamp: nowMs,
		CreatedAt: time.Now(),
	}).Error; err != nil {
		t.Fatalf("seed historical log: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/agents/agent-history/logs?limit=10")
	ctx.Params = gin.Params{{Key: "id", Value: "agent-history"}}
	getAgentLogs(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected historical logs response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var logs []db.AgentLog
	if err := json.Unmarshal(recorder.Body.Bytes(), &logs); err != nil {
		t.Fatalf("decode logs: %v", err)
	}
	if len(logs) != 1 || logs[0].Message != "historical log without node" {
		t.Fatalf("expected historical log without node, got %+v", logs)
	}
}

func TestAgentLogSummaryIncludesHistoricalLogAgents(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.AutoMigrate(&db.AgentLog{}); err != nil {
		t.Fatalf("migrate agent logs: %v", err)
	}
	if err := store.Create(&db.AgentLog{
		AgentID:   "agent-history",
		Level:     "INFO",
		Message:   "historical summary log",
		Timestamp: time.Now().UnixMilli(),
		CreatedAt: time.Now(),
	}).Error; err != nil {
		t.Fatalf("seed historical log: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/agent-logs/summary?agent_id=agent-history")
	getAgentLogSummary(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected summary response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		LevelCounts []agentLogLevelCount `json:"level_counts"`
		Agents      []string             `json:"agents"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if len(resp.LevelCounts) != 1 || resp.LevelCounts[0].Level != "INFO" || resp.LevelCounts[0].Count != 1 {
		t.Fatalf("expected historical INFO count, got %+v", resp.LevelCounts)
	}
	if len(resp.Agents) != 1 || resp.Agents[0] != "agent-history" {
		t.Fatalf("expected historical agent in summary, got %+v", resp.Agents)
	}
}

func TestAgentLogSummaryReturnsEmptyArraysForNodeWithoutLogs(t *testing.T) {
	store := setupAITestDB(t)
	if err := store.AutoMigrate(&db.AgentLog{}); err != nil {
		t.Fatalf("migrate agent logs: %v", err)
	}
	if err := store.Create(&db.Node{TenantID: "default", AgentID: "agent-empty", Status: "Alive"}).Error; err != nil {
		t.Fatalf("seed node: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/agent-logs/summary?agent_id=agent-empty")
	getAgentLogSummary(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected summary response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	if strings.Contains(body, `"level_counts":null`) || strings.Contains(body, `"recent_errors":null`) {
		t.Fatalf("expected empty arrays instead of null arrays, got %s", body)
	}
	var resp struct {
		LevelCounts []agentLogLevelCount `json:"level_counts"`
		RecentErrs  []db.AgentLog        `json:"recent_errors"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if len(resp.LevelCounts) != 0 || len(resp.RecentErrs) != 0 {
		t.Fatalf("expected empty summary arrays, got %+v", resp)
	}
}

func TestResultEndpointsPaginateAndRespectTaskProjectTenantScope(t *testing.T) {
	store := setupAITestDB(t)
	now := time.Now()
	if err := store.Create(&[]db.Project{
		{ID: "project-1", TenantID: "default", Name: "Project 1", Status: "active"},
		{ID: "project-2", TenantID: "default", Name: "Project 2", Status: "active"},
		{ID: "project-other", TenantID: "other", Name: "Other", Status: "active"},
	}).Error; err != nil {
		t.Fatalf("seed projects: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-1", TenantID: "default", ProjectID: "project-1", Name: "root", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "sub-1", TenantID: "default", ProjectID: "project-1", RootTaskID: "root-1", Status: "Done"}).Error; err != nil {
		t.Fatalf("seed sub task: %v", err)
	}
	for i := 0; i < 3; i++ {
		createdAt := now.Add(time.Duration(i) * time.Minute)
		if err := store.Create(&db.Vulnerability{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://target-" + strconv.Itoa(i) + ".example", Plugin: "poc-" + strconv.Itoa(i),
			Severity: "high", CreatedAt: createdAt, UpdatedAt: createdAt,
		}).Error; err != nil {
			t.Fatalf("seed vuln %d: %v", i, err)
		}
		if err := store.Create(&db.Asset{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "10.0.0." + strconv.Itoa(i+1), Protocol: "Web", Port: 80 + i,
			CreatedAt: createdAt, UpdatedAt: createdAt,
		}).Error; err != nil {
			t.Fatalf("seed asset %d: %v", i, err)
		}
		if err := store.Create(&db.FingerprintHit{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://fp-" + strconv.Itoa(i) + ".example", ProductName: "product-" + strconv.Itoa(i),
			RuleName: "rule-" + strconv.Itoa(i), CreatedAt: createdAt, UpdatedAt: createdAt,
		}).Error; err != nil {
			t.Fatalf("seed fingerprint %d: %v", i, err)
		}
	}
	if err := store.Create(&db.Vulnerability{
		TenantID: "default", ProjectID: "project-2", TaskID: "other-default",
		Target: "https://project-2.example", Plugin: "poc-project-2", CreatedAt: now,
	}).Error; err != nil {
		t.Fatalf("seed other project vuln: %v", err)
	}
	if err := store.Create(&db.Vulnerability{
		TenantID: "other", ProjectID: "project-other", TaskID: "other-tenant",
		Target: "https://other-tenant.example", Plugin: "poc-other", CreatedAt: now,
	}).Error; err != nil {
		t.Fatalf("seed other tenant vuln: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/vulns?project_id=project-1&task_id=root-1&page=2&page_size=2")
	getVulns(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected paged vulns, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var vulnResp struct {
		Items    []db.Vulnerability `json:"items"`
		Total    int64              `json:"total"`
		Page     int                `json:"page"`
		PageSize int                `json:"page_size"`
		HasMore  bool               `json:"has_more"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &vulnResp); err != nil {
		t.Fatalf("decode vuln response: %v", err)
	}
	if vulnResp.Total != 3 || vulnResp.Page != 2 || vulnResp.PageSize != 2 || vulnResp.HasMore || len(vulnResp.Items) != 1 {
		t.Fatalf("unexpected vuln pagination: %+v", vulnResp)
	}
	if vulnResp.Items[0].ProjectID != "project-1" || vulnResp.Items[0].TaskID != "sub-1" || vulnResp.Items[0].TenantID != "default" {
		t.Fatalf("unexpected scoped vuln item: %+v", vulnResp.Items[0])
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/assets?project_id=project-1&task_id=root-1&page=1&page_size=2")
	getAssets(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected paged assets, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var assetResp struct {
		Items    []db.Asset `json:"items"`
		Total    int64      `json:"total"`
		Page     int        `json:"page"`
		PageSize int        `json:"page_size"`
		HasMore  bool       `json:"has_more"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &assetResp); err != nil {
		t.Fatalf("decode asset response: %v", err)
	}
	if assetResp.Total != 3 || assetResp.Page != 1 || assetResp.PageSize != 2 || !assetResp.HasMore || len(assetResp.Items) != 2 {
		t.Fatalf("unexpected asset pagination: %+v", assetResp)
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/fingerprints?project_id=project-1&task_id=root-1&page=1&page_size=2000")
	getFingerprints(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected paged fingerprints, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var fpResp struct {
		Items    []db.FingerprintHit `json:"items"`
		Total    int64               `json:"total"`
		Page     int                 `json:"page"`
		PageSize int                 `json:"page_size"`
		HasMore  bool                `json:"has_more"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &fpResp); err != nil {
		t.Fatalf("decode fingerprint response: %v", err)
	}
	if fpResp.Total != 3 || fpResp.Page != 1 || fpResp.PageSize != 200 || fpResp.HasMore || len(fpResp.Items) != 3 {
		t.Fatalf("unexpected fingerprint pagination: %+v", fpResp)
	}
}

func TestGetFingerprintsCanGroupByProductWithAllTargets(t *testing.T) {
	store := setupAITestDB(t)
	now := time.Now()
	if err := store.Create(&db.Project{ID: "project-1", TenantID: "default", Name: "Project 1", Status: "active"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-1", TenantID: "default", ProjectID: "project-1", Name: "root", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "sub-1", TenantID: "default", ProjectID: "project-1", RootTaskID: "root-1", Status: "Done"}).Error; err != nil {
		t.Fatalf("seed sub task: %v", err)
	}
	rows := []db.FingerprintHit{
		{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://a.example", ProductName: "nginx", RuleName: "rule-a",
			Evidence: `{"title":"A"}`, CreatedAt: now, UpdatedAt: now.Add(time.Minute),
		},
		{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://b.example", ProductName: "nginx", RuleName: "rule-b",
			Evidence: `{"title":"B"}`, CreatedAt: now.Add(2 * time.Minute), UpdatedAt: now.Add(3 * time.Minute),
		},
		{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://tomcat.example", ProductName: "tomcat", RuleName: "rule-c",
			CreatedAt: now, UpdatedAt: now,
		},
	}
	if err := store.Create(&rows).Error; err != nil {
		t.Fatalf("seed fingerprint hits: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/fingerprints?project_id=project-1&task_id=root-1&group_by=product&page=1&page_size=1")
	getFingerprints(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected grouped fingerprints response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Items []struct {
			ProductName string `json:"ProductName"`
			TargetCount int64  `json:"TargetCount"`
			Targets     []struct {
				Target   string `json:"Target"`
				RuleName string `json:"RuleName"`
			} `json:"Targets"`
		} `json:"items"`
		Total    int64 `json:"total"`
		Page     int   `json:"page"`
		PageSize int   `json:"page_size"`
		HasMore  bool  `json:"has_more"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode grouped fingerprints response: %v; body=%s", err, recorder.Body.String())
	}
	if resp.Total != 2 || resp.Page != 1 || resp.PageSize != 1 || !resp.HasMore || len(resp.Items) != 1 {
		t.Fatalf("unexpected grouped pagination metadata: %+v", resp)
	}
	if resp.Items[0].ProductName != "nginx" || resp.Items[0].TargetCount != 2 || len(resp.Items[0].Targets) != 0 {
		t.Fatalf("expected nginx group metadata without embedded targets, got %+v", resp.Items[0])
	}
}

func TestGetFingerprintsGroupsSearchAndMarkDirectorySource(t *testing.T) {
	store := setupAITestDB(t)
	now := time.Now()
	if err := store.Create(&db.Project{ID: "project-1", TenantID: "default", Name: "Project 1", Status: "active"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := store.Create(&db.RootTask{ID: "root-1", TenantID: "default", ProjectID: "project-1", Name: "root", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := store.Create(&db.SubTask{ID: "sub-1", TenantID: "default", ProjectID: "project-1", RootTaskID: "root-1", Status: "Done"}).Error; err != nil {
		t.Fatalf("seed sub task: %v", err)
	}
	rows := []db.FingerprintHit{
		{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://jenkins.example:443", ProductName: "Jenkins", RuleName: "Active-Finger",
			Evidence:  `{"type":"Active-Finger","uri":"https://jenkins.example/jenkins/login","finger":["Jenkins"]}`,
			CreatedAt: now, UpdatedAt: now,
		},
		{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://nginx.example:443", ProductName: "nginx", RuleName: "Finger",
			Evidence:  `{"type":"Finger","uri":"https://nginx.example/","finger":["nginx"]}`,
			CreatedAt: now, UpdatedAt: now,
		},
		{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://shiro.example:8080", ProductName: "APACHE-Shiro", RuleName: "behavior-probe",
			Evidence:  `{"type":"Active-Finger","uri":"https://shiro.example:8080","am":"[behavior-probe:shiro-detect]"}`,
			CreatedAt: now, UpdatedAt: now,
		},
	}
	if err := store.Create(&rows).Error; err != nil {
		t.Fatalf("seed fingerprint hits: %v", err)
	}

	ctx, recorder := newTenantContext(http.MethodGet, "/fingerprints?project_id=project-1&task_id=root-1&group_by=product&search=jenkins")
	getFingerprints(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected search response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var searchResp struct {
		Items []struct {
			ProductName  string   `json:"ProductName"`
			Sources      []string `json:"Sources"`
			SourceLabels []string `json:"SourceLabels"`
			Targets      []struct {
				Target      string `json:"Target"`
				MatchedURL  string `json:"MatchedURL"`
				Source      string `json:"Source"`
				SourceLabel string `json:"SourceLabel"`
			} `json:"Targets"`
		} `json:"items"`
		Total int64 `json:"total"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &searchResp); err != nil {
		t.Fatalf("decode search response: %v; body=%s", err, recorder.Body.String())
	}
	if searchResp.Total != 1 || len(searchResp.Items) != 1 || searchResp.Items[0].ProductName != "Jenkins" {
		t.Fatalf("expected Jenkins search hit, got %+v", searchResp)
	}
	if len(searchResp.Items[0].Sources) != 1 || searchResp.Items[0].Sources[0] != db.FingerprintSourceDirectory {
		t.Fatalf("expected directory source on Jenkins group, got %+v", searchResp.Items[0])
	}
	if searchResp.Items[0].SourceLabels[0] != "主动路径" {
		t.Fatalf("expected directory source label, got %+v", searchResp.Items[0].SourceLabels)
	}
	if len(searchResp.Items[0].Targets) != 0 {
		t.Fatalf("expected group list to omit targets, got %+v", searchResp.Items[0].Targets)
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/fingerprints?project_id=project-1&task_id=root-1&group_by=product&source=directory")
	getFingerprints(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected source filter response, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &searchResp); err != nil {
		t.Fatalf("decode source filter response: %v; body=%s", err, recorder.Body.String())
	}
	if searchResp.Total != 1 || len(searchResp.Items) != 1 || searchResp.Items[0].ProductName != "Jenkins" {
		t.Fatalf("expected only directory fingerprints, got %+v", searchResp)
	}
}

func TestCopilotProfileAndContextCompaction(t *testing.T) {
	profile := resolveCopilotProfile("poc_inline")
	if profile.MaxTurns <= 4 || len(profile.Tools) != 4 {
		t.Fatalf("expected poc profile to enable 4 focused tools (incl node_capacity), got %+v", profile)
	}
	if !strings.Contains(profile.SystemPrompt, "POC 编辑模式") {
		t.Fatalf("expected poc profile to load prompt section from registry, got %s", profile.SystemPrompt)
	}
	expBuilderProfile := resolveCopilotProfile("exp_builder")
	if expBuilderProfile.MaxTurns <= 4 {
		t.Fatalf("expected exp_builder profile to allow extended turns, got %+v", expBuilderProfile)
	}
	if !strings.Contains(expBuilderProfile.SystemPrompt, "Yaksha EXP 生成模式") || !strings.Contains(expBuilderProfile.SystemPrompt, "fenced yak") || !strings.Contains(expBuilderProfile.SystemPrompt, "main.yak") || !strings.Contains(expBuilderProfile.SystemPrompt, "cli.String") || !strings.Contains(expBuilderProfile.SystemPrompt, "cli.check()") {
		t.Fatalf("expected exp_builder prompt to enforce complete Yaklang output, got %s", expBuilderProfile.SystemPrompt)
	}
	if strings.Contains(expBuilderProfile.SystemPrompt, "cli.App") || strings.Contains(expBuilderProfile.SystemPrompt, "cli.Get") {
		t.Fatalf("exp_builder prompt contains unsupported Yaksha CLI APIs: %s", expBuilderProfile.SystemPrompt)
	}

	compact := compactPageContext(map[string]interface{}{
		"module":    "poc_inline",
		"api_key":   "secret",
		"raw_data":  map[string]interface{}{"authorization": "Bearer token"},
		"long_text": strings.Repeat("x", 7000),
	})
	if compact["api_key"] != "[redacted]" {
		t.Fatalf("expected api_key redaction, got %+v", compact["api_key"])
	}
	raw, ok := compact["raw_data"].(map[string]interface{})
	if !ok || raw["authorization"] != "[redacted]" {
		t.Fatalf("expected nested authorization redaction, got %+v", compact["raw_data"])
	}
	if got, ok := compact["long_text"].(string); !ok || len(got) >= 7000 {
		t.Fatalf("expected long text truncation")
	}
}

func TestCopilotPromptRegistryEndpoint(t *testing.T) {
	registry, err := loadCopilotPromptRegistry()
	if err != nil {
		t.Fatalf("load copilot prompt registry: %v", err)
	}
	if registry.Version == 0 || registry.Base == "" {
		t.Fatalf("expected embedded copilot prompt registry to include version and base prompt")
	}
	if registry.aliasByID["poc_inline"] != "poc_list" {
		t.Fatalf("expected poc_inline alias to resolve to poc_list, got %q", registry.aliasByID["poc_inline"])
	}

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/ai/copilot/prompts", nil)

	getCopilotPromptProfiles(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d body=%s", w.Code, w.Body.String())
	}

	var resp copilotPromptRegistryResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode copilot prompt registry response: %v", err)
	}
	if resp.Source != "server/internal/api/prompts/copilot_profiles.yaml" {
		t.Fatalf("expected registry source to be exposed, got %q", resp.Source)
	}
	if len(resp.Profiles) == 0 || resp.Default.SystemPrompt == "" {
		t.Fatalf("expected prompt registry response to include profiles and default prompt: %+v", resp)
	}
	foundExpBuilder := false
	for _, profile := range resp.Profiles {
		if profile.Module == "exp_builder" {
			foundExpBuilder = true
			break
		}
	}
	if !foundExpBuilder {
		t.Fatalf("expected prompt registry response to include exp_builder profile: %+v", resp.Profiles)
	}
	foundExpAction := false
	for _, action := range resp.Actions {
		if action.ActionType == "create_exp_draft" {
			foundExpAction = action.RiskLevel == "low" && action.RequiredRole == "operator" && len(action.Params) == 3
			break
		}
	}
	if !foundExpAction {
		t.Fatalf("expected prompt registry response to include create_exp_draft action, got %+v", resp.Actions)
	}
}

func TestCopilotLayeredContextCompactionAndInjection(t *testing.T) {
	pageContext := map[string]interface{}{
		"_identity": map[string]interface{}{
			"tenant_id": "t1",
			"username":  "alice",
			"api_key":   "should-not-leak",
		},
		"_focus": map[string]interface{}{
			"module":         "task_results",
			"route":          "/tasks/t1/results",
			"entity_type":    "vuln",
			"entity_summary": "high nuclei hit",
		},
		"data": map[string]interface{}{
			"selected_vuln": map[string]interface{}{
				"plugin":   "test-poc",
				"response": strings.Repeat("x", 7000),
			},
			"authorization": "Bearer should-not-leak",
		},
		"_ambient": map[string]interface{}{
			"queue": map[string]interface{}{"total_depth": 3},
		},
	}

	compact := compactPageContext(pageContext)
	if got := resolveCopilotModule(compact); got != "task_results" {
		t.Fatalf("expected layered _focus module, got %q", got)
	}
	identity, ok := compact["_identity"].(map[string]interface{})
	if !ok || identity["api_key"] != "[redacted]" {
		t.Fatalf("expected identity secrets to be redacted, got %+v", compact["_identity"])
	}
	data, ok := compact["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected compacted data layer, got %+v", compact["data"])
	}
	if data["authorization"] != "[redacted]" {
		t.Fatalf("expected data authorization to be redacted, got %+v", data["authorization"])
	}
	selected, ok := data["selected_vuln"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected selected_vuln map, got %+v", data["selected_vuln"])
	}
	if got, ok := selected["response"].(string); !ok || len(got) >= 7000 {
		t.Fatalf("expected nested response truncation, got len=%d", len(got))
	}

	messages := []aipkg.ChatMessage{}
	injectCopilotContext(&messages, compact)
	if len(messages) != 4 {
		t.Fatalf("expected identity/focus/data/ambient system messages, got %d", len(messages))
	}
	joined := messages[0].Content + messages[1].Content + messages[2].Content + messages[3].Content
	for _, want := range []string{"【用户身份】", "【页面焦点】", "【页面数据】", "【全局态势】", "test-poc"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected injected context to contain %q, got %s", want, joined)
		}
	}
	if strings.Contains(joined, "should-not-leak") {
		t.Fatalf("sensitive context leaked into injected messages: %s", joined)
	}
}

func TestCopilotProfileNodeCapacityGlobal(t *testing.T) {
	// node_capacity should be available in ALL profiles
	modules := []string{"global", "poc_list", "poc_inline", "exp_list", "exploit_list", "exp_builder", "task_list", "task_results", "node_list", "asset_list", "workflow_list", "fingerprint_list", "dir_list", "dict_list", "dashboard", "unknown_module"}
	for _, mod := range modules {
		profile := resolveCopilotProfile(mod)
		found := false
		for _, tool := range profile.Tools {
			if tool == "node_capacity" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("module %q should include node_capacity tool, got tools: %v", mod, profile.Tools)
		}
	}
}

func TestIsAgentInternalEndpoint(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		want   bool
	}{
		{name: "agent commands is internal", method: "GET", path: "/api/v1/agents/a1/commands", want: true},
		{name: "manifest is internal", method: "GET", path: "/api/v1/arsenals/manifest", want: true},
		{name: "arsenal db is internal", method: "GET", path: "/api/v1/arsenals/db", want: true},
		{name: "arsenal db hash is internal", method: "GET", path: "/api/v1/arsenals/db/hash", want: true},
		{name: "arsenal db stats is internal", method: "GET", path: "/api/v1/arsenals/db/stats", want: true},
		{name: "workflow page arsenal list is NOT internal", method: "GET", path: "/api/v1/arsenals/poc", want: false},
		{name: "non GET should not be internal", method: "POST", path: "/api/v1/arsenals/db", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(tt.method, tt.path, nil)
			if got := isAgentInternalEndpoint(c); got != tt.want {
				t.Fatalf("%s %s expected %v, got %v", tt.method, tt.path, tt.want, got)
			}
		})
	}
}
