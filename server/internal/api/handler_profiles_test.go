package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TokEat/argus/server/internal/db"
)

type profileListForTest struct {
	Data     json.RawMessage `json:"data"`
	Total    int             `json:"total"`
	Page     int             `json:"page"`
	PageSize int             `json:"page_size"`
	GroupBy  string          `json:"group_by"`
}

type profileMembersForTest struct {
	Items    []map[string]any `json:"items"`
	Total    int64            `json:"total"`
	Page     int              `json:"page"`
	PageSize int              `json:"page_size"`
}

func invokeProfilesQuery(t *testing.T, rawQuery string) profileListForTest {
	t.Helper()
	if !strings.HasPrefix(rawQuery, "/") {
		rawQuery = "/profiles?" + rawQuery
	}
	ctx, recorder := newTenantContextWithRole(http.MethodGet, rawQuery, "operator", "user-1")
	getProfiles(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("getProfiles status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var resp profileListForTest
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode profiles: %v body=%s", err, recorder.Body.String())
	}
	return resp
}

func invokeProfileMembers(t *testing.T, rawQuery string) (profileMembersForTest, *http.Response) {
	t.Helper()
	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/profiles/members?"+rawQuery, "operator", "user-1")
	getProfileMembers(ctx)
	var resp profileMembersForTest
	if recorder.Code == http.StatusOK {
		if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode members: %v body=%s", err, recorder.Body.String())
		}
	}
	return resp, &http.Response{StatusCode: recorder.Code, Body: nil, Header: recorder.Header()}
}

func decodeProfileData[T any](t *testing.T, raw json.RawMessage) []T {
	t.Helper()
	var out []T
	if len(raw) == 0 || string(raw) == "null" {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode data: %v raw=%s", err, raw)
	}
	return out
}

func seedProfileProject(t *testing.T, projectID, owner string) {
	t.Helper()
	project := db.Project{ID: projectID, TenantID: "default", OwnerUserID: owner, Name: projectID, Status: "active"}
	if err := db.DB.Create(&project).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}
}

func TestGetProfilesSearchByTitleAndPort(t *testing.T) {
	store := setupAITestDB(t)
	seedProfileProject(t, "prof-search", "user-1")
	assets := []db.Asset{
		{TenantID: "default", ProjectID: "prof-search", TaskID: "t1", Target: "http://alpha.example:8080", Protocol: "Web", Port: 8080, Title: "Welcome to nginx!", URL: "http://alpha.example:8080", Service: "http/200"},
		{TenantID: "default", ProjectID: "prof-search", TaskID: "t1", Target: "http://beta.example:8443", Protocol: "Web", Port: 8443, Title: "Jenkins", URL: "http://beta.example:8443", Service: "https/200"},
	}
	for i := range assets {
		if err := store.Create(&assets[i]).Error; err != nil {
			t.Fatalf("seed asset: %v", err)
		}
	}

	byTitle := invokeProfilesQuery(t, "project_id=prof-search&search="+url.QueryEscape("Welcome to nginx"))
	hosts := decodeProfileData[HostProfile](t, byTitle.Data)
	if byTitle.Total != 1 || len(hosts) != 1 || hosts[0].Host != "alpha.example" {
		t.Fatalf("title search got total=%d hosts=%v", byTitle.Total, hosts)
	}

	byPort := invokeProfilesQuery(t, "project_id=prof-search&search=8443")
	hosts = decodeProfileData[HostProfile](t, byPort.Data)
	if byPort.Total != 1 || len(hosts) != 1 || hosts[0].Host != "beta.example" {
		t.Fatalf("port search got total=%d hosts=%v", byPort.Total, hosts)
	}

	byPortParam := invokeProfilesQuery(t, "project_id=prof-search&port=8080")
	hosts = decodeProfileData[HostProfile](t, byPortParam.Data)
	if byPortParam.Total != 1 || len(hosts) != 1 || hosts[0].Host != "alpha.example" {
		t.Fatalf("port param search got total=%d hosts=%v", byPortParam.Total, hosts)
	}
}

func TestGetProfilesGroupByVulnFingerprintWebAndPort(t *testing.T) {
	store := setupAITestDB(t)
	seedProfileProject(t, "prof-groups", "user-1")
	assets := []db.Asset{
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "http://web-a.example:80", Protocol: "Web", Port: 80, Title: "App A", URL: "http://web-a.example/", Service: "http/200"},
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "http://web-a.example:80/login", Protocol: "Web", Port: 80, Title: "App A Login", URL: "http://web-a.example/login", Service: "http/200"},
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "http://web-b.example:443", Protocol: "Web", Port: 443, Title: "App B", URL: "https://web-b.example/", Service: "https/200"},
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "web-a.example:22", Protocol: "PortScan", Port: 22, Service: "ssh"},
	}
	for i := range assets {
		if err := store.Create(&assets[i]).Error; err != nil {
			t.Fatalf("seed asset: %v", err)
		}
	}
	vulns := []db.Vulnerability{
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "http://web-a.example:80", Plugin: "CVE-2024-0001", Severity: "high", Host: "web-a.example", Port: 80, Description: "rce", Request: "GET /secret", Response: "secret-body", Payload: "payload"},
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "http://web-b.example:443", Plugin: "CVE-2024-0001", Severity: "critical", Host: "web-b.example", Port: 443, Description: "rce", Request: "GET /secret2", Response: "secret-body-2"},
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "web-a.example:22", Plugin: "ssh-weak", Severity: "low", Host: "web-a.example", Port: 22},
	}
	for i := range vulns {
		if err := store.Create(&vulns[i]).Error; err != nil {
			t.Fatalf("seed vuln: %v", err)
		}
	}
	fps := []db.FingerprintHit{
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "http://web-a.example:80", ProductName: "nginx", RuleName: "Finger", Evidence: `{"title":"should-not-leak"}`},
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "http://web-b.example:443", ProductName: "nginx", RuleName: "Finger", Evidence: "ev-2"},
		{TenantID: "default", ProjectID: "prof-groups", TaskID: "t1", Target: "http://web-b.example:443", ProductName: "Jenkins", RuleName: "Active-Finger", Evidence: "ev-3"},
	}
	for i := range fps {
		if err := store.Create(&fps[i]).Error; err != nil {
			t.Fatalf("seed fp: %v", err)
		}
	}

	vulnResp := invokeProfilesQuery(t, "project_id=prof-groups&group_by=vuln")
	vulnGroups := decodeProfileData[ProfileVulnGroup](t, vulnResp.Data)
	if vulnResp.GroupBy != "vuln" || vulnResp.Total != 2 || len(vulnGroups) != 2 {
		t.Fatalf("vuln groups=%+v total=%d", vulnGroups, vulnResp.Total)
	}
	if vulnGroups[0].Plugin != "CVE-2024-0001" || vulnGroups[0].Severity != "Critical" || vulnGroups[0].TargetCount != 2 || vulnGroups[0].HostCount != 2 {
		t.Fatalf("unexpected top vuln group: %+v", vulnGroups[0])
	}
	if strings.Contains(string(vulnResp.Data), "secret-body") || strings.Contains(string(vulnResp.Data), "GET /secret") {
		t.Fatalf("vuln group list leaked evidence: %s", vulnResp.Data)
	}

	fpResp := invokeProfilesQuery(t, "project_id=prof-groups&group_by=fingerprint")
	fpGroups := decodeProfileData[ProfileFingerprintGroup](t, fpResp.Data)
	if fpResp.Total != 2 || fpGroups[0].ProductName != "nginx" || fpGroups[0].HitCount != 2 || fpGroups[0].HostCount != 2 {
		t.Fatalf("unexpected fingerprint groups: %+v", fpGroups)
	}
	if strings.Contains(string(fpResp.Data), "should-not-leak") {
		t.Fatalf("fingerprint group list leaked evidence")
	}

	webResp := invokeProfilesQuery(t, "project_id=prof-groups&group_by=web")
	webGroups := decodeProfileData[ProfileWebGroup](t, webResp.Data)
	if webResp.Total != 2 || len(webGroups) != 2 {
		t.Fatalf("web groups=%+v total=%d", webGroups, webResp.Total)
	}
	var siteA *ProfileWebGroup
	for i := range webGroups {
		if webGroups[i].Host == "web-a.example" && webGroups[i].Port == 80 {
			siteA = &webGroups[i]
		}
	}
	if siteA == nil || siteA.AssetCount != 2 || siteA.Title == "" || siteA.VulnCount < 1 || siteA.FingerprintCount < 1 {
		t.Fatalf("web site A not merged: %+v", webGroups)
	}

	portResp := invokeProfilesQuery(t, "project_id=prof-groups&group_by=port")
	portGroups := decodeProfileData[ProfilePortGroup](t, portResp.Data)
	if portResp.Total != 3 {
		t.Fatalf("port groups total=%d want 3 data=%+v", portResp.Total, portGroups)
	}

	titleWeb := invokeProfilesQuery(t, "project_id=prof-groups&group_by=web&search="+url.QueryEscape("App B"))
	titleSites := decodeProfileData[ProfileWebGroup](t, titleWeb.Data)
	if titleWeb.Total != 1 || len(titleSites) != 1 || titleSites[0].Host != "web-b.example" {
		t.Fatalf("web title search=%+v total=%d", titleSites, titleWeb.Total)
	}

	// Searching a fingerprint product should also surface the related web site.
	fpSearchWeb := invokeProfilesQuery(t, "project_id=prof-groups&group_by=web&search=Jenkins")
	fpSites := decodeProfileData[ProfileWebGroup](t, fpSearchWeb.Data)
	if fpSearchWeb.Total != 1 || fpSites[0].Host != "web-b.example" {
		t.Fatalf("web search by fingerprint=%+v", fpSites)
	}
}

func TestGetProfileMembersPaginatesWithoutEvidence(t *testing.T) {
	store := setupAITestDB(t)
	seedProfileProject(t, "prof-members", "user-1")
	for i := 0; i < 3; i++ {
		asset := db.Asset{
			TenantID: "default", ProjectID: "prof-members", TaskID: "t1",
			Target: "http://mem.example:80/p" + string(rune('a'+i)), Protocol: "Web", Port: 80,
			Title: "Site", URL: "http://mem.example/p", Service: "http/200",
		}
		if err := store.Create(&asset).Error; err != nil {
			t.Fatalf("seed asset: %v", err)
		}
	}
	if err := store.Create(&db.Vulnerability{
		TenantID: "default", ProjectID: "prof-members", TaskID: "t1",
		Target: "http://mem.example:80/pa", Plugin: "CVE-MEM", Severity: "medium",
		Host: "mem.example", Port: 80, Request: "REQ-SECRET", Response: "RESP-SECRET",
	}).Error; err != nil {
		t.Fatalf("seed vuln: %v", err)
	}

	resp, httpResp := invokeProfileMembers(t, "project_id=prof-members&group_by=web&key="+url.QueryEscape("mem.example|80")+"&page=1&page_size=2")
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("members status=%d", httpResp.StatusCode)
	}
	if resp.Total != 3 || len(resp.Items) != 2 {
		t.Fatalf("web members total=%d items=%d", resp.Total, len(resp.Items))
	}
	raw, _ := json.Marshal(resp.Items)
	if strings.Contains(string(raw), "REQ-SECRET") || strings.Contains(string(raw), "RESP-SECRET") {
		t.Fatalf("members leaked evidence: %s", raw)
	}

	vulnMembers, httpResp := invokeProfileMembers(t, "project_id=prof-members&group_by=vuln&key=CVE-MEM")
	if httpResp.StatusCode != http.StatusOK || vulnMembers.Total != 1 || len(vulnMembers.Items) != 1 {
		t.Fatalf("vuln members=%+v status=%d", vulnMembers, httpResp.StatusCode)
	}
	raw, _ = json.Marshal(vulnMembers.Items)
	if strings.Contains(string(raw), "REQ-SECRET") || strings.Contains(string(raw), "RESP-SECRET") {
		t.Fatalf("vuln members leaked evidence: %s", raw)
	}
}

func TestGetProfilesRespectsProjectAndTenantScope(t *testing.T) {
	store := setupAITestDB(t)
	seedProfileProject(t, "prof-scope-a", "user-1")
	seedProfileProject(t, "prof-scope-b", "user-1")
	if err := store.Create(&db.Asset{TenantID: "default", ProjectID: "prof-scope-a", TaskID: "t1", Target: "http://scope-a.example", Protocol: "Web", Port: 80, Title: "ScopeA"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Create(&db.Asset{TenantID: "default", ProjectID: "prof-scope-b", TaskID: "t1", Target: "http://scope-b.example", Protocol: "Web", Port: 80, Title: "ScopeB"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Create(&db.Asset{TenantID: "other", ProjectID: "prof-scope-other", TaskID: "t1", Target: "http://scope-other.example", Protocol: "Web", Port: 80, Title: "ScopeA"}).Error; err != nil {
		t.Fatal(err)
	}

	resp := invokeProfilesQuery(t, "project_id=prof-scope-a&search=ScopeA")
	hosts := decodeProfileData[HostProfile](t, resp.Data)
	if resp.Total != 1 || hosts[0].Host != "scope-a.example" {
		t.Fatalf("project scope leaked or missed: %+v", hosts)
	}

	// Inaccessible project_id should yield an empty page, not cross-project data.
	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/profiles?project_id=missing-project&search=ScopeA", "operator", "user-1")
	getProfiles(ctx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("missing project status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var empty profileListForTest
	if err := json.Unmarshal(recorder.Body.Bytes(), &empty); err != nil {
		t.Fatal(err)
	}
	if empty.Total != 0 {
		t.Fatalf("inaccessible project total=%d want 0", empty.Total)
	}
}

func TestGetProfilesRejectsUnknownGroupBy(t *testing.T) {
	setupAITestDB(t)
	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/profiles?group_by=nope", "operator", "user-1")
	getProfiles(ctx)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want 400 body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestGetProfileMembersRequiresKey(t *testing.T) {
	setupAITestDB(t)
	ctx, recorder := newTenantContextWithRole(http.MethodGet, "/profiles/members?group_by=vuln", "operator", "user-1")
	getProfileMembers(ctx)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want 400 body=%s", recorder.Code, recorder.Body.String())
	}
}
