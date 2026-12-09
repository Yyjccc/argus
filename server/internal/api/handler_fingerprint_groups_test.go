package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
)

type fingerprintGroupListForTest struct {
	Items []struct {
		ProductName         string                   `json:"ProductName"`
		TargetCount         int64                    `json:"TargetCount"`
		DistinctTargetCount int64                    `json:"DistinctTargetCount"`
		Targets             []fingerprintGroupTarget `json:"Targets"`
		Sources             []string                 `json:"Sources"`
		SourceLabels        []string                 `json:"SourceLabels"`
	} `json:"items"`
	Total    int64 `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
	HasMore  bool  `json:"has_more"`
}

type fingerprintTargetPageForTest struct {
	Items []struct {
		ID          uint   `json:"ID"`
		Target      string `json:"Target"`
		MatchedURL  string `json:"MatchedURL"`
		RuleName    string `json:"RuleName"`
		Source      string `json:"Source"`
		Evidence    string `json:"Evidence"`
		HasEvidence bool   `json:"HasEvidence"`
	} `json:"items"`
	Total    int64 `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
	HasMore  bool  `json:"has_more"`
}

func seedFingerprintGroupFixtures(t *testing.T, now time.Time) {
	t.Helper()
	if err := db.DB.Create(&db.Project{ID: "project-1", TenantID: "default", Name: "Project 1", Status: "active"}).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := db.DB.Create(&db.Project{ID: "project-2", TenantID: "default", Name: "Project 2", Status: "active"}).Error; err != nil {
		t.Fatalf("seed other project: %v", err)
	}
	if err := db.DB.Create(&db.RootTask{ID: "root-1", TenantID: "default", ProjectID: "project-1", Name: "root", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed root task: %v", err)
	}
	if err := db.DB.Create(&db.RootTask{ID: "root-2", TenantID: "default", ProjectID: "project-2", Name: "other-root", Status: "Running"}).Error; err != nil {
		t.Fatalf("seed other root task: %v", err)
	}
	if err := db.DB.Create(&db.SubTask{ID: "sub-1", TenantID: "default", ProjectID: "project-1", RootTaskID: "root-1", Status: "Done"}).Error; err != nil {
		t.Fatalf("seed sub task: %v", err)
	}
	if err := db.DB.Create(&db.SubTask{ID: "sub-2", TenantID: "default", ProjectID: "project-2", RootTaskID: "root-2", Status: "Done"}).Error; err != nil {
		t.Fatalf("seed other sub task: %v", err)
	}

	hits := make([]db.FingerprintHit, 0, 27)
	for i := 0; i < 25; i++ {
		hits = append(hits, db.FingerprintHit{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: fmt.Sprintf("https://nginx-%02d.example", i+1), ProductName: "nginx", RuleName: "Finger",
			Evidence:  fmt.Sprintf(`{"title":"nginx-%02d","uri":"https://nginx-%02d.example/"}`, i+1, i+1),
			CreatedAt: now.Add(time.Duration(i) * time.Minute), UpdatedAt: now.Add(time.Duration(i) * time.Minute),
		})
	}
	hits = append(hits,
		db.FingerprintHit{
			TenantID: "default", ProjectID: "project-1", TaskID: "sub-1", RootTaskID: "root-1",
			Target: "https://jenkins.example:443", ProductName: "Jenkins", RuleName: "Active-Finger",
			Evidence:  `{"type":"Active-Finger","uri":"https://jenkins.example/jenkins/login","finger":["Jenkins"]}`,
			CreatedAt: now, UpdatedAt: now,
		},
		db.FingerprintHit{
			TenantID: "default", ProjectID: "project-2", TaskID: "sub-2", RootTaskID: "root-2",
			Target: "https://other.example", ProductName: "nginx", RuleName: "Finger",
			Evidence:  `{"title":"other-tenant-or-project","uri":"https://other.example/secret"}`,
			CreatedAt: now, UpdatedAt: now,
		},
	)
	if err := db.DB.Create(&hits).Error; err != nil {
		t.Fatalf("seed fingerprint hits: %v", err)
	}
}

func TestFingerprintGroupListOmitsTargets(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupAITestDB(t)
	now := time.Now()
	seedFingerprintGroupFixtures(t, now)

	ctx, recorder := newTenantContext(http.MethodGet, "/fingerprints?project_id=project-1&task_id=root-1&group_by=product&page=1&page_size=20")
	getFingerprints(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected group list 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	var resp fingerprintGroupListForTest
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode group list: %v; body=%s", err, recorder.Body.String())
	}
	if resp.Total != 2 || resp.Page != 1 || len(resp.Items) != 2 {
		t.Fatalf("unexpected group pagination: %+v", resp)
	}
	nginx := resp.Items[0]
	if nginx.ProductName != "nginx" || nginx.TargetCount != 25 || nginx.DistinctTargetCount != 25 {
		t.Fatalf("expected nginx metadata for 25 hits, got %+v", nginx)
	}
	if len(nginx.Targets) != 0 {
		t.Fatalf("group list must not embed targets, got %d", len(nginx.Targets))
	}
	if resp.Items[1].ProductName != "Jenkins" || resp.Items[1].TargetCount != 1 {
		t.Fatalf("expected Jenkins as second group, got %+v", resp.Items[1])
	}
	if len(resp.Items[1].Sources) != 1 || resp.Items[1].Sources[0] != db.FingerprintSourceDirectory {
		t.Fatalf("expected Jenkins directory source on group metadata, got %+v", resp.Items[1])
	}
}

func TestFingerprintGroupTargetsPaginateAndHideEvidence(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupAITestDB(t)
	now := time.Now()
	seedFingerprintGroupFixtures(t, now)

	ctx, recorder := newTenantContext(http.MethodGet, "/fingerprints/targets?project_id=project-1&task_id=root-1&product_name=nginx&page=1&page_size=20")
	getFingerprintGroupTargets(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected target page 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	var page fingerprintTargetPageForTest
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode target page: %v; body=%s", err, recorder.Body.String())
	}
	if page.Total != 25 || page.Page != 1 || page.PageSize != 20 || !page.HasMore || len(page.Items) != 20 {
		t.Fatalf("unexpected nginx target pagination: %+v", page)
	}
	for _, item := range page.Items {
		if item.Evidence != "" {
			t.Fatalf("default target page must omit evidence, got id=%d evidence_len=%d", item.ID, len(item.Evidence))
		}
		if !item.HasEvidence {
			t.Fatalf("expected HasEvidence=true for nginx hit %d", item.ID)
		}
		if item.Target == "https://other.example" || item.MatchedURL == "https://other.example/secret" {
			t.Fatalf("target page leaked a hit from another project: %+v", item)
		}
	}
	if page.Items[0].Target != "https://nginx-01.example" || page.Items[0].MatchedURL != "https://nginx-01.example/" {
		t.Fatalf("expected first target in name order with matched URL, got %+v", page.Items[0])
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/fingerprints/targets?project_id=project-1&task_id=root-1&product_name=nginx&page=2&page_size=20")
	getFingerprintGroupTargets(ctx)
	page = fingerprintTargetPageForTest{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode target page 2: %v", err)
	}
	if recorder.Code != http.StatusOK || page.Total != 25 || page.Page != 2 || page.HasMore || len(page.Items) != 5 {
		t.Fatalf("unexpected nginx target page 2: %+v", page)
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/fingerprints/targets?project_id=project-1&task_id=root-1&product_name=nginx&page=1&page_size=1&include_evidence=1")
	getFingerprintGroupTargets(ctx)
	page = fingerprintTargetPageForTest{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode include_evidence page: %v", err)
	}
	if recorder.Code != http.StatusOK || len(page.Items) != 1 || page.Items[0].Evidence == "" {
		t.Fatalf("include_evidence=1 should return evidence for the page, got %+v", page)
	}
}

func TestFingerprintGroupTargetsRequireProductAndHonorScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupAITestDB(t)
	now := time.Now()
	seedFingerprintGroupFixtures(t, now)

	ctx, recorder := newTenantContext(http.MethodGet, "/fingerprints/targets?project_id=project-1&task_id=root-1")
	getFingerprintGroupTargets(ctx)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("missing product_name should be 400, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/fingerprints/targets?project_id=project-1&task_id=root-1&product_name=nginx")
	getFingerprintGroupTargets(ctx)
	var page fingerprintTargetPageForTest
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode scoped target page: %v", err)
	}
	if recorder.Code != http.StatusOK || page.Total != 25 {
		t.Fatalf("project-1/root-1 should only see 25 nginx hits, got status=%d total=%d", recorder.Code, page.Total)
	}

	ctx, recorder = newTenantContext(http.MethodGet, "/fingerprints/targets?project_id=project-2&task_id=root-2&product_name=nginx")
	getFingerprintGroupTargets(ctx)
	page = fingerprintTargetPageForTest{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode project-2 target page: %v", err)
	}
	if recorder.Code != http.StatusOK || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Target != "https://other.example" {
		t.Fatalf("project-2 should only see its own nginx hit, got %+v", page)
	}

	var other db.FingerprintHit
	if err := db.DB.Where("project_id = ? AND target = ?", "project-2", "https://other.example").First(&other).Error; err != nil {
		t.Fatalf("load other project hit: %v", err)
	}
	ctx, recorder = newTenantContext(http.MethodGet, fmt.Sprintf("/fingerprints/%d/evidence?project_id=project-1&task_id=root-1", other.ID))
	ctx.Params = append(ctx.Params, gin.Param{Key: "id", Value: fmt.Sprintf("%d", other.ID)})
	getFingerprintTargetEvidence(ctx)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("evidence must not leak across project/task scope, got %d (%s)", recorder.Code, recorder.Body.String())
	}

	var jenkins db.FingerprintHit
	if err := db.DB.Where("project_id = ? AND product_name = ?", "project-1", "Jenkins").First(&jenkins).Error; err != nil {
		t.Fatalf("load jenkins hit: %v", err)
	}
	ctx, recorder = newTenantContext(http.MethodGet, fmt.Sprintf("/fingerprints/%d/evidence?project_id=project-1&task_id=root-1", jenkins.ID))
	ctx.Params = append(ctx.Params, gin.Param{Key: "id", Value: fmt.Sprintf("%d", jenkins.ID)})
	getFingerprintTargetEvidence(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected evidence 200, got %d (%s)", recorder.Code, recorder.Body.String())
	}
	var evidence struct {
		ID       uint   `json:"ID"`
		Evidence string `json:"Evidence"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &evidence); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	if evidence.ID != jenkins.ID || evidence.Evidence == "" || evidence.Evidence != jenkins.Evidence {
		t.Fatalf("unexpected evidence payload for in-scope hit: %+v", evidence)
	}
}
