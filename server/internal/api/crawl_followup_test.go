package api

import (
	"encoding/json"
	"github.com/TokEat/argus/server/internal/db"
	"net/http"
	"testing"
)

func TestCrawlStoredHostHistoricalCandidateHiddenWithoutDeleting(t *testing.T) {
	store := setupContentFindingsTestDB(t)
	if err := store.Create(&db.Project{ID: "project-1", TenantID: "default", Name: "P1", Status: "active"}).Error; err != nil {
		t.Fatal(err)
	}
	rows := []db.CrawlSiteCandidate{
		{TenantID: "default", ProjectID: "project-1", URL: "https://old.invalid", AIStatus: "duplicate", AIReason: db.CrawlHostStoredReason, DedupeHash: "old"},
		{TenantID: "default", ProjectID: "project-1", URL: "https://new.invalid", AIStatus: "confirmed", AssetPromoted: true, ScanStatus: "queued", ScanTaskID: "crawl-candidate-2-attempt-1", DedupeHash: "new"},
	}
	if err := store.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
	c, w := newTenantContext(http.MethodGet, "/crawl-site-candidates?project_id=project-1")
	listCrawlSiteCandidates(c)
	if w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	var response struct {
		Items []db.CrawlSiteCandidate `json:"items"`
		Total int64                   `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Total != 1 || len(response.Items) != 1 || response.Items[0].ScanTaskID != "crawl-candidate-2-attempt-1" {
		t.Fatalf("bad candidate response: %+v", response)
	}
	var n int64
	store.Model(&db.CrawlSiteCandidate{}).Count(&n)
	if n != 2 {
		t.Fatal("historical candidate was deleted")
	}
}
