package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/server/internal/scanworkbook"
	"github.com/gin-gonic/gin"
)

func testScanWorkbookBytes(t *testing.T) []byte {
	t.Helper()
	exported := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	longBody := strings.Repeat("响应正文", 8000) // 远超 30,000 UTF-16 码元，验证分段还原
	doc := scanworkbook.Document{
		ProjectName: "演示扫描",
		SourceLine:  "来源：Argus 演示扫描（localhost:18085）",
		ExportedAt:  exported,
		Assets: []scanworkbook.AssetRow{{
			Title:        "登录页",
			Address:      "https://app.example.test:8443/login",
			Fingerprints: "Nginx\nShiro",
			Host:         "app.example.test",
			Port:         8443,
			ResultKind:   scanworkbook.ResultKindWeb,
			Service:      "200",
			Certificate:  "CN=app.example.test issuer=ExampleCA",
			Redirect:     "https://app.example.test:8443/",
			Source:       "原任务",
			UpdatedAt:    exported,
		}},
		Fingerprints: []scanworkbook.FingerprintRow{{
			Title:      "登录页",
			Target:     "app.example.test:8443",
			Product:    "Nginx",
			MatchedURL: "https://app.example.test:8443/login",
			HitMode:    scanworkbook.HitPassive,
			Rule:       "Finger",
			HTTPStatus: "200",
			Note:       "server header",
			Source:     "原任务",
			UpdatedAt:  exported,
		}, {
			Title:      "登录页",
			Target:     "app.example.test:8443",
			Product:    "Shiro",
			MatchedURL: "https://app.example.test:8443/login",
			HitMode:    scanworkbook.HitBehavior,
			Rule:       "behavior-probe",
			HTTPStatus: "200",
			Source:     "原任务",
			UpdatedAt:  exported,
		}},
		Findings: []scanworkbook.FindingRow{{
			ID:          "42",
			Title:       "登录页",
			Target:      "https://app.example.test:8443/login",
			Name:        "example-xss",
			Severity:    "严重",
			Description: "反射型脚本",
			MatchedAt:   "https://app.example.test:8443/login?q=1",
			Reference:   "https://example.test/ref",
			Review:      scanworkbook.ReviewPending,
			Source:      "原任务",
			FoundAt:     exported,
		}},
		Targets: []scanworkbook.TargetRow{{
			Target: "app.example.test",
			Type:   "URL",
		}},
	}
	doc.Evidence = append(doc.Evidence, expandWorkbookEvidence("42", "https://app.example.test:8443/login", scanworkbook.EvidenceHTTPRequest, "GET /login HTTP/1.1\r\nHost: app.example.test\r\n\r\n")...)
	doc.Evidence = append(doc.Evidence, expandWorkbookEvidence("42", "https://app.example.test:8443/login", scanworkbook.EvidenceHTTPResponse, "HTTP/1.1 200 OK\r\n\r\n"+longBody)...)
	doc.Evidence = append(doc.Evidence, expandWorkbookEvidence("42", "https://app.example.test:8443/login", scanworkbook.EvidenceRaw, `{"type":"web","payload":"x"}`)...)

	var buf bytes.Buffer
	if err := scanworkbook.Write(&buf, doc); err != nil {
		t.Fatalf("write workbook: %v", err)
	}
	return buf.Bytes()
}

func TestImportScanWorkbookNewModeAndExportRoundTrip(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupAITestDB(t)
	oldRoot := routerRuntime().ObjectStorageRoot
	routerRuntime().ObjectStorageRoot = t.TempDir()
	t.Cleanup(func() { routerRuntime().ObjectStorageRoot = oldRoot })

	payload := testScanWorkbookBytes(t)
	body, contentType := multipartFileBody(t, "file", "demo.xlsx", payload)
	c, recorder := newProjectDataContext("POST", "/projects/import?mode=new", body, contentType)
	importProjectData(c)
	if recorder.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var result projectDataImportResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode import result: %v", err)
	}
	if result.ProjectID == "" || result.TaskID == "" || result.Counts["assets"].Inserted != 1 || result.Counts["fingerprint_hits"].Inserted != 2 || result.Counts["vulnerabilities"].Inserted != 1 {
		t.Fatalf("unexpected import counts: %+v", result)
	}

	var root db.RootTask
	if err := db.DB.First(&root, "id = ? AND project_id = ?", result.TaskID, result.ProjectID).Error; err != nil {
		t.Fatalf("load import task: %v", err)
	}
	if root.Status != "Finished" || !strings.Contains(root.Name, "演示扫描") || !strings.Contains(root.Config, `"import_source":"scan_workbook"`) {
		t.Fatalf("import task fields: %+v", root)
	}
	if root.TotalTargets != 1 || root.CompletedTargets != 1 || root.TotalChunks != 1 || root.CompletedChunks != 1 {
		t.Fatalf("import task progress: %+v", root)
	}
	var attempt db.SubTask
	if err := db.DB.First(&attempt, "root_task_id = ?", root.ID).Error; err != nil {
		t.Fatalf("load import attempt: %v", err)
	}
	if attempt.Status != "Finished" {
		t.Fatalf("import attempt status: %s", attempt.Status)
	}

	var project db.Project
	if err := db.DB.First(&project, "id = ?", result.ProjectID).Error; err != nil {
		t.Fatalf("load project: %v", err)
	}
	if !strings.Contains(project.Name, "演示扫描") {
		t.Fatalf("project name: %q", project.Name)
	}
	var seeds []string
	if err := json.Unmarshal([]byte(project.SeedTargets), &seeds); err != nil || len(seeds) != 1 || seeds[0] != "app.example.test" {
		t.Fatalf("seed targets: %s", project.SeedTargets)
	}

	var asset db.Asset
	if err := db.DB.First(&asset, "project_id = ?", result.ProjectID).Error; err != nil {
		t.Fatalf("load asset: %v", err)
	}
	if asset.Title != "登录页" || asset.Protocol != "Web" || asset.Port != 8443 || asset.CertSubject == "" {
		t.Fatalf("asset fields: %+v", asset)
	}
	if asset.RootTaskID != root.ID || asset.TaskID != attempt.ID {
		t.Fatalf("asset task binding: task=%q root=%q", asset.TaskID, asset.RootTaskID)
	}
	tags := parseWorkbookTags(asset.Tags)
	if tags["workbook_source"] != "原任务" || tags["workbook_redirect"] != "https://app.example.test:8443/" {
		t.Fatalf("asset tags: %s", asset.Tags)
	}

	var vuln db.Vulnerability
	if err := db.DB.First(&vuln, "project_id = ?", result.ProjectID).Error; err != nil {
		t.Fatalf("load vuln: %v", err)
	}
	if vuln.Plugin != "example-xss" || vuln.Severity != "critical" || vuln.Status != "open" || vuln.Host != "app.example.test" || vuln.Port != 8443 {
		t.Fatalf("vuln fields: %+v", vuln)
	}
	if vuln.RootTaskID != root.ID || vuln.TaskID != attempt.ID {
		t.Fatalf("vuln task binding: task=%q root=%q", vuln.TaskID, vuln.RootTaskID)
	}
	var fps []db.FingerprintHit
	if err := db.DB.Where("project_id = ?", result.ProjectID).Find(&fps).Error; err != nil || len(fps) != 2 {
		t.Fatalf("load fingerprints: %v n=%d", err, len(fps))
	}
	for _, fp := range fps {
		if fp.RootTaskID != root.ID || fp.TaskID != attempt.ID {
			t.Fatalf("fingerprint task binding: %+v", fp)
		}
	}
	c, _ = newProjectDataContext("GET", "/assets?task_id="+root.ID, nil, "")
	scoped := resolveAccessibleTaskIDs(c, root.ID)
	if len(scoped) != 1 || scoped[0] != attempt.ID {
		t.Fatalf("scoped task ids: %v want [%s]", scoped, attempt.ID)
	}
	if !strings.Contains(vuln.Request, "GET /login") || !strings.Contains(vuln.Response, "响应正文") || !strings.Contains(vuln.Payload, `"type":"web"`) {
		t.Fatalf("vuln evidence not restored: req=%d resp=%d payload=%s", len(vuln.Request), len(vuln.Response), vuln.Payload)
	}
	if !strings.Contains(vuln.Reference, "https://example.test/ref") {
		t.Fatalf("reference: %s", vuln.Reference)
	}

	// 再导入一次应走更新而非重复插入。
	body, contentType = multipartFileBody(t, "file", "demo.xlsx", payload)
	c, recorder = newProjectDataContext("POST", "/projects/import?mode=merge&project_id="+result.ProjectID, body, contentType)
	importProjectData(c)
	if recorder.Code != http.StatusOK {
		t.Fatalf("merge import status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var merge projectDataImportResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &merge); err != nil {
		t.Fatalf("decode merge result: %v", err)
	}
	if merge.Counts["assets"].Updated != 1 || merge.Counts["assets"].Inserted != 0 || merge.Counts["vulnerabilities"].Updated != 1 || merge.Counts["fingerprint_hits"].Updated != 2 {
		t.Fatalf("merge should update existing rows: %+v", merge)
	}
	if merge.TaskID != result.TaskID {
		t.Fatalf("merge should reuse import task: got %q want %q", merge.TaskID, result.TaskID)
	}
	var rootCount int64
	if err := db.DB.Model(&db.RootTask{}).Where("project_id = ?", result.ProjectID).Count(&rootCount).Error; err != nil || rootCount != 1 {
		t.Fatalf("root task count after merge: %d err=%v", rootCount, err)
	}
	var assetCount int64
	if err := db.DB.Model(&db.Asset{}).Where("project_id = ?", result.ProjectID).Count(&assetCount).Error; err != nil || assetCount != 1 {
		t.Fatalf("asset count after merge: %d err=%v", assetCount, err)
	}

	// 导出后再读回，关键列应还在。
	c, recorder = newProjectDataContext("GET", "/reports/export/scan-workbook?project_id="+result.ProjectID, nil, "")
	exportScanWorkbook(c)
	if recorder.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !scanworkbook.LooksLikeXLSX(recorder.Body.Bytes()) {
		t.Fatal("export is not xlsx")
	}
	cd := recorder.Header().Get("Content-Disposition")
	if !strings.Contains(cd, ".xlsx") {
		t.Fatalf("content-disposition: %s", cd)
	}
	exported, err := scanworkbook.Read(bytes.NewReader(recorder.Body.Bytes()))
	if err != nil {
		t.Fatalf("read exported workbook: %v", err)
	}
	if len(exported.Assets) != 1 || exported.Assets[0].Title != "登录页" || exported.Assets[0].ResultKind != scanworkbook.ResultKindWeb {
		t.Fatalf("exported assets: %+v", exported.Assets)
	}
	if !strings.Contains(exported.Assets[0].Fingerprints, "Nginx") || !strings.Contains(exported.Assets[0].Fingerprints, "Shiro") {
		t.Fatalf("exported fingerprint column: %q", exported.Assets[0].Fingerprints)
	}
	if len(exported.Fingerprints) != 2 {
		t.Fatalf("exported fingerprints: %d", len(exported.Fingerprints))
	}
	if len(exported.Findings) != 1 || exported.Findings[0].Name != "example-xss" || exported.Findings[0].Severity != "严重" {
		t.Fatalf("exported findings: %+v", exported.Findings)
	}
	joined := scanworkbook.JoinEvidence(exported.Evidence)
	id := exported.Findings[0].ID
	if !strings.Contains(joined[id][scanworkbook.EvidenceHTTPResponse], "响应正文") {
		t.Fatalf("exported evidence not restored for %s", id)
	}
	if len(exported.Targets) != 1 || exported.Targets[0].Target != "app.example.test" {
		t.Fatalf("exported targets: %+v", exported.Targets)
	}
}

func TestImportScanWorkbookRejectsNonWorkbook(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupAITestDB(t)
	body, ct := multipartFileBody(t, "file", "notes.txt", []byte("plain text"))
	c, recorder := newProjectDataContext("POST", "/projects/import?mode=new", body, ct)
	importProjectData(c)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "xlsx") && !strings.Contains(recorder.Body.String(), "gzip") {
		t.Fatalf("error should mention accepted formats: %s", recorder.Body.String())
	}
}
