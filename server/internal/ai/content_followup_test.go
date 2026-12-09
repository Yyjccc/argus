package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/TokEat/argus/server/internal/db"
	"gorm.io/gorm"
)

func seedCrawlFollowupScope(t *testing.T, store *gorm.DB, state string) {
	t.Helper()
	for _, row := range []interface{}{
		&db.Project{ID: "proj-1", TenantID: "default", Status: "active", Scope: `["*.example.com"]`},
		&db.RootTask{ID: "root-1", TenantID: "default", ProjectID: "proj-1", Status: state, Config: `{"WebTimeout":7,"BehaviorProbeRequestBudget":12,"Subdomain":true,"WebCrawl":true,"GolangPoc":true}`, OriginalTargets: `["http://example.com:8080"]`, TotalChunks: 1, TotalTargets: 1, TimeoutSec: 90, DispatchStrategy: "controller_push"},
		&db.SubTask{ID: "task-1", TenantID: "default", ProjectID: "proj-1", RootTaskID: "root-1", Status: "DONE"},
	} {
		if err := store.Save(row).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func countCrawlRows(t *testing.T, store *gorm.DB, model interface{}, want int64) {
	t.Helper()
	var n int64
	if err := store.Model(model).Count(&n).Error; err != nil || n != want {
		t.Fatalf("%T count=%d want=%d err=%v", model, n, want, err)
	}
}

func TestStoredHostAdmissionAndTenantScope(t *testing.T) {
	store := contentTestDB(t)
	for _, target := range []string{"HTTPS://ADMIN.Example.COM.:443/path", "http://[2001:db8::1]:80"} {
		if err := store.Create(&db.Asset{TenantID: "default", ProjectID: "proj-1", Target: target, Protocol: "web"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"http://admin.example.com:9090/a", "https://[2001:0db8::1]:8443/"} {
		n, err := db.SaveCrawlSiteCandidates(store, []db.CrawlSiteCandidate{{TenantID: "default", ProjectID: "proj-1", URL: raw}})
		if err != nil || n != 0 {
			t.Fatalf("stored host inserted n=%d err=%v", n, err)
		}
	}
	// Neither another project nor another tenant suppresses a new discovery.
	for _, scope := range [][2]string{{"default", "proj-2"}, {"other", "proj-1"}} {
		n, err := db.SaveCrawlSiteCandidates(store, []db.CrawlSiteCandidate{{TenantID: scope[0], ProjectID: scope[1], URL: "https://admin.example.com:9090/"}})
		if err != nil || n != 1 {
			t.Fatalf("scope leaked n=%d err=%v", n, err)
		}
	}
	countCrawlRows(t, store, &db.CrawlSiteCandidate{}, 2)
}

func TestStoredHostNeverReviewed(t *testing.T) {
	store := contentTestDB(t)
	seedTriageAIConfig(t, store)
	c := seedCrawlCandidate(t, store, nil)
	if err := store.Create(&db.Asset{TenantID: c.TenantID, ProjectID: c.ProjectID, Target: "https://ADMIN.example.com.:443", Protocol: "web"}).Error; err != nil {
		t.Fatal(err)
	}
	client := &fakeErrChatClient{raw: `{"decision":"confirmed","confidence":1}`}
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{Client: client})
	got := reloadCrawl(t, store, c.ID)
	if client.calls != 0 || got.AIStatus != "duplicate" || got.AssetPromoted {
		t.Fatalf("reviewed existing host: calls=%d row=%+v", client.calls, got)
	}
	countCrawlRows(t, store, &db.Asset{}, 1)
}

func TestConfirmedPromotionQueuesWithLineageWithoutAIConfigAndReplaysOnce(t *testing.T) {
	store := contentTestDB(t)
	seedCrawlFollowupScope(t, store, "Running")
	c := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) { c.AIControl = false; c.AIStatus = "confirmed" })
	for i := 0; i < 2; i++ {
		RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	}
	got := reloadCrawl(t, store, c.ID)
	if !got.AssetPromoted || got.ScanStatus != "queued" || got.ScanTaskID == "" {
		t.Fatalf("promotion not queued: %+v", got)
	}
	var sub db.SubTask
	if err := store.First(&sub, "id = ?", got.ScanTaskID).Error; err != nil {
		t.Fatal(err)
	}
	if sub.ParentAttemptID != c.TaskID || sub.RootTaskID != c.RootTaskID || sub.Status != "Dispatching" || sub.DispatchStrategy != "controller_push" {
		t.Fatalf("bad durable append: %+v", sub)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(sub.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["WebCrawl"] != false || cfg["NoPoc"] != true || cfg["Subdomain"] != false || cfg["BehaviorProbeRequestBudget"] != float64(12) {
		t.Fatalf("unsafe followup config: %+v", cfg)
	}
	var a db.Asset
	if err := store.First(&a, "protocol = ?", "crawl").Error; err != nil {
		t.Fatal(err)
	}
	if a.Source != "http://example.com:8080" || cfg["InputLineageParents"].(map[string]interface{})["http://admin.example.com:9090"] != a.Target {
		t.Fatalf("broken continuation: asset=%+v cfg=%+v", a, cfg)
	}
	countCrawlRows(t, store, &db.TaskBatch{}, 1)
	countCrawlRows(t, store, &db.SubTask{}, 2)
	countCrawlRows(t, store, &db.Asset{}, 1)
	// Another URL on the now-stored host does not create another asset/batch.
	duplicate := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) { c.URL = "https://admin.example.com:9443/"; c.AIStatus = "confirmed" })
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	if reloadCrawl(t, store, duplicate.ID).AIStatus != "duplicate" {
		t.Fatal("same host replay not suppressed")
	}
	countCrawlRows(t, store, &db.TaskBatch{}, 1)
}

func TestPromotedLegacyAssetMissingEnqueueIsReconciled(t *testing.T) {
	store := contentTestDB(t)
	seedCrawlFollowupScope(t, store, "Running")
	c := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) { c.AIStatus = "confirmed"; c.AssetPromoted = true })
	tags := fmt.Sprintf(`{"origin":"web_crawl","candidate_id":%d}`, c.ID)
	if err := store.Create(&db.Asset{TenantID: c.TenantID, ProjectID: c.ProjectID, Target: "admin.example.com:9090", Protocol: "crawl", Tags: tags}).Error; err != nil {
		t.Fatal(err)
	}
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	if got := reloadCrawl(t, store, c.ID); got.ScanStatus != "queued" {
		t.Fatalf("legacy promotion stranded: %+v", got)
	}
	var a db.Asset
	store.First(&a)
	if a.Source != "http://example.com:8080" {
		t.Fatalf("legacy lineage not repaired: %+v", a)
	}
	countCrawlRows(t, store, &db.Asset{}, 1)
	countCrawlRows(t, store, &db.TaskBatch{}, 1)
}

func TestPromotionNeverRevivesInactiveRootsAndHoldsPaused(t *testing.T) {
	for _, state := range []string{"Cancelled", "Failed", "Timeout", "Paused"} {
		t.Run(state, func(t *testing.T) {
			store := contentTestDB(t)
			seedCrawlFollowupScope(t, store, state)
			c := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) { c.AIStatus = "confirmed" })
			RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
			got := reloadCrawl(t, store, c.ID)
			want := "blocked"
			var batches int64
			if state == "Paused" {
				want = "held"
				batches = 1
			}
			if !got.AssetPromoted || got.ScanStatus != want {
				t.Fatalf("unsafe state: %+v", got)
			}
			countCrawlRows(t, store, &db.TaskBatch{}, batches)
			var root db.RootTask
			store.First(&root)
			if root.Status != state {
				t.Fatalf("root revived: %s", root.Status)
			}
		})
	}
}

func TestPromotionOutsideScopeDoesNotExpandAuthorization(t *testing.T) {
	store := contentTestDB(t)
	seedCrawlFollowupScope(t, store, "Running")
	c := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) {
		c.AIStatus = "confirmed"
		c.Host = "unrelated.invalid"
		c.URL = "https://unrelated.invalid:9090/"
	})
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	got := reloadCrawl(t, store, c.ID)
	if got.ScanReason != "outside_existing_scope" {
		t.Fatalf("scope not enforced: %+v", got)
	}
	countCrawlRows(t, store, &db.TaskBatch{}, 0)
	var project db.Project
	store.First(&project)
	if project.Scope != `["*.example.com"]` {
		t.Fatal("project scope expanded")
	}
}

func TestPromotionOutboxFailureRollsBackAssetAndMarker(t *testing.T) {
	store := contentTestDB(t)
	seedCrawlFollowupScope(t, store, "Running")
	c := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) { c.AIStatus = "confirmed" })
	hook := "test:crawl-outbox-fail"
	store.Callback().Create().Before("gorm:create").Register(hook, func(tx *gorm.DB) {
		if tx.Statement.Table == "task_batches" {
			tx.AddError(fmt.Errorf("injected outbox error"))
		}
	})
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	if reloadCrawl(t, store, c.ID).AssetPromoted {
		t.Fatal("partial promotion committed")
	}
	countCrawlRows(t, store, &db.Asset{}, 0)
	store.Callback().Create().Remove(hook)
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	if reloadCrawl(t, store, c.ID).ScanStatus != "queued" {
		t.Fatal("outbox retry failed")
	}
}

func TestPromotionFollowupBudgetIsNotRaised(t *testing.T) {
	store := contentTestDB(t)
	seedCrawlFollowupScope(t, store, "Running")
	for i := 1; i <= db.MaxCrawlFollowupBatches; i++ {
		if err := store.Create(&db.TaskBatch{ID: fmt.Sprintf("old-%d", i), TenantID: "default", ProjectID: "proj-1", RootTaskID: "root-1", Sequence: i, CreatedBy: "crawl-promotion"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	c := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) { c.AIStatus = "confirmed" })
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	if got := reloadCrawl(t, store, c.ID); got.ScanReason != "followup_limit_reached" {
		t.Fatalf("bound not enforced: %+v", got)
	}
	countCrawlRows(t, store, &db.TaskBatch{}, db.MaxCrawlFollowupBatches)
	countCrawlRows(t, store, &db.SubTask{}, 1)
}

func TestKnownPathParentPreservedOnlyInsideTenantProject(t *testing.T) {
	store := contentTestDB(t)
	if err := store.Create(&db.Asset{TenantID: "default", ProjectID: "proj-1", Target: "https://app.example.com:443/admin", Protocol: "crawl"}).Error; err != nil {
		t.Fatal(err)
	}
	raw := "https://app.example.com/admin"
	if got := db.ResultLineageSource(store, "default", "proj-1", raw); got != "https://app.example.com:443/admin" {
		t.Fatalf("path parent collapsed: %q", got)
	}
	if got := db.ResultLineageSource(store, "other", "proj-1", raw); got != "https://app.example.com:443" {
		t.Fatalf("parent crossed tenant: %q", got)
	}
}

func TestCompletedRootAppendsNewWorkWithoutRestartingHistoricalAttempt(t *testing.T) {
	store := contentTestDB(t)
	seedCrawlFollowupScope(t, store, "DONE")
	c := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) { c.AIStatus = "confirmed" })
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	if got := reloadCrawl(t, store, c.ID); got.ScanStatus != "queued" {
		t.Fatalf("post-analysis completion stranded asset: %+v", got)
	}
	var root db.RootTask
	store.First(&root)
	if root.Status != "Running" {
		t.Fatalf("root aggregate not updated: %+v", root)
	}
	var original db.SubTask
	store.First(&original, "id = ?", "task-1")
	if original.Status != "DONE" {
		t.Fatal("historical attempt restarted")
	}
	countCrawlRows(t, store, &db.SubTask{}, 2)
}

func TestOriginalSubdomainAuthorizationIsInheritedNotInvented(t *testing.T) {
	store := contentTestDB(t)
	seedCrawlFollowupScope(t, store, "Running")
	store.Model(&db.Project{}).Where("id = ?", "proj-1").Update("scope", "[]")
	store.Model(&db.RootTask{}).Where("id = ?", "root-1").Update("original_targets", `["example.com"]`)
	c := seedCrawlCandidate(t, store, func(c *db.CrawlSiteCandidate) { c.AIStatus = "confirmed" })
	RunContentAnalysisTick(context.Background(), store, ContentWorkerOptions{})
	if got := reloadCrawl(t, store, c.ID); got.ScanStatus != "queued" {
		t.Fatalf("existing subdomain authorization lost: %+v", got)
	}
}
