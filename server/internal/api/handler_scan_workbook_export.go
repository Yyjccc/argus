package api

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/server/internal/scanworkbook"
	"github.com/gin-gonic/gin"
)

func exportScanWorkbook(c *gin.Context) {
	tenantID := currentTenantID(c)
	projectName := "扫描结果"
	sourceName := projectName
	if projectID := strings.TrimSpace(c.Query("project_id")); projectID != "" {
		project, ok := requireProjectAccess(c, projectID)
		if !ok {
			return
		}
		if name := strings.TrimSpace(project.Name); name != "" {
			projectName, sourceName = name, name
		}
	}

	doc, err := buildScanWorkbook(c, tenantID, projectName, sourceName)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var buf bytes.Buffer
	if err := scanworkbook.Write(&buf, doc); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	filename := scanWorkbookFilename(projectName, time.Now())
	recordReportExport(c, tenantID, "scan-workbook", filename, buf.Bytes())
	c.Header("Content-Type", scanWorkbookContentType)
	c.Header("Content-Disposition", scanWorkbookDisposition(filename))
	c.Data(http.StatusOK, scanWorkbookContentType, buf.Bytes())
}

func buildScanWorkbook(c *gin.Context, tenantID, projectName, sourceName string) (scanworkbook.Document, error) {
	now := time.Now().UTC()
	doc := scanworkbook.Document{
		ProjectName: projectName,
		SourceLine:  "来源：Argus " + sourceName,
		ExportedAt:  now,
	}

	var assets []db.Asset
	assetQuery := applyReportResultScope(c, db.DB.Model(&db.Asset{}).Where("tenant_id = ?", tenantID), reportResultAsset)
	if err := assetQuery.Order("id ASC").Find(&assets).Error; err != nil {
		return doc, err
	}
	var fps []db.FingerprintHit
	fpQuery := applyReportResultScope(c, db.DB.Model(&db.FingerprintHit{}).Where("tenant_id = ?", tenantID), reportResultFingerprint)
	if err := fpQuery.Order("id ASC").Find(&fps).Error; err != nil {
		return doc, err
	}
	var vulns []db.Vulnerability
	vulnQuery := applyReportResultScope(c, db.DB.Model(&db.Vulnerability{}).Where("tenant_id = ?", tenantID), reportResultVulnerability)
	if err := vulnQuery.Order("id ASC").Find(&vulns).Error; err != nil {
		return doc, err
	}

	fpByKey := map[string][]db.FingerprintHit{}
	for _, fp := range fps {
		key := scanworkbook.NormalizeHostPort(fp.Target)
		fpByKey[key] = append(fpByKey[key], fp)
		doc.Fingerprints = append(doc.Fingerprints, exportFingerprintRow(fp, titleForTarget(assets, fp.Target)))
	}

	for _, asset := range assets {
		doc.Assets = append(doc.Assets, exportAssetRow(asset, fpByKey))
	}
	for _, vuln := range vulns {
		id := strconv.FormatUint(uint64(vuln.ID), 10)
		doc.Findings = append(doc.Findings, exportFindingRow(vuln, titleForTarget(assets, vuln.Target), id))
		doc.Evidence = append(doc.Evidence, exportEvidenceRows(vuln, id)...)
	}

	doc.Targets = exportTargetRows(c, assets)
	return doc, nil
}

func exportAssetRow(asset db.Asset, fpByKey map[string][]db.FingerprintHit) scanworkbook.AssetRow {
	address := strings.TrimSpace(asset.URL)
	if address == "" {
		address = strings.TrimSpace(asset.Target)
	}
	host := extractHost(asset.Target)
	if host == "" {
		host = extractHost(asset.URL)
	}
	port := asset.Port
	if port <= 0 {
		_, port, _ = scanworkbook.ParseHostPort(address, host, 0)
	}
	tags := parseWorkbookTags(asset.Tags)
	names := make([]string, 0)
	for _, key := range assetFingerprintKeys(asset) {
		for _, fp := range fpByKey[key] {
			names = append(names, fp.ProductName)
		}
	}
	updated := asset.UpdatedAt
	if updated.IsZero() {
		updated = asset.CreatedAt
	}
	return scanworkbook.AssetRow{
		Title:        asset.Title,
		Address:      address,
		Fingerprints: scanworkbook.JoinFingerprintNames(names),
		Host:         host,
		Port:         port,
		ResultKind:   scanworkbook.ResultKindFromProtocol(asset.Protocol),
		Service:      asset.Service,
		Certificate:  asset.CertSubject,
		Redirect:     tags["workbook_redirect"],
		Source:       tags["workbook_source"],
		UpdatedAt:    updated,
	}
}

func exportFingerprintRow(fp db.FingerprintHit, title string) scanworkbook.FingerprintRow {
	payload := decodeJSONMap(fp.Evidence)
	status := payloadString(payload, "http_status")
	source := payloadString(payload, "workbook_source")
	updated := fp.UpdatedAt
	if updated.IsZero() {
		updated = fp.CreatedAt
	}
	return scanworkbook.FingerprintRow{
		Title:      title,
		Target:     fp.Target,
		Product:    fp.ProductName,
		MatchedURL: db.FingerprintMatchedURL(fp.Target, fp.Evidence),
		HitMode:    db.FingerprintSourceLabel(db.ClassifyFingerprintSource(fp.RuleName, fp.Evidence)),
		Rule:       fp.RuleName,
		HTTPStatus: status,
		Note:       fingerprintExportNote(payload),
		Source:     source,
		UpdatedAt:  updated,
	}
}

func exportFindingRow(vuln db.Vulnerability, title, id string) scanworkbook.FindingRow {
	found := vuln.CreatedAt
	if !vuln.UpdatedAt.IsZero() && vuln.CreatedAt.IsZero() {
		found = vuln.UpdatedAt
	}
	return scanworkbook.FindingRow{
		ID:          id,
		Title:       title,
		Target:      vuln.Target,
		Name:        vuln.Plugin,
		Severity:    scanworkbook.SeverityLabel(vuln.Severity),
		Description: vuln.Description,
		MatchedAt:   vuln.MatchedAt,
		Reference:   scanworkbook.DecodeReference(vuln.Reference),
		Review:      scanworkbook.ReviewLabel(vuln.Status),
		Source:      "",
		FoundAt:     found,
	}
}

func exportEvidenceRows(vuln db.Vulnerability, id string) []scanworkbook.EvidenceRow {
	var rows []scanworkbook.EvidenceRow
	add := func(kind, content string) {
		if strings.TrimSpace(content) == "" {
			return
		}
		rows = append(rows, expandWorkbookEvidence(id, vuln.Target, kind, content)...)
	}
	add(scanworkbook.EvidenceHTTPRequest, vuln.Request)
	add(scanworkbook.EvidenceHTTPResponse, vuln.Response)
	add(scanworkbook.EvidenceRaw, vuln.Payload)
	return rows
}

func expandWorkbookEvidence(id, target, kind, content string) []scanworkbook.EvidenceRow {
	parts := scanworkbook.SplitUTF16(content, scanworkbook.EvidenceChunkUTF16)
	if len(parts) == 1 && parts[0] == "" {
		return nil
	}
	rows := make([]scanworkbook.EvidenceRow, 0, len(parts))
	for i, part := range parts {
		rows = append(rows, scanworkbook.EvidenceRow{
			FindingID: id,
			Target:    target,
			Kind:      kind,
			Seq:       i + 1,
			Total:     len(parts),
			Content:   part,
		})
	}
	return rows
}

func exportTargetRows(c *gin.Context, assets []db.Asset) []scanworkbook.TargetRow {
	projectID := strings.TrimSpace(c.Query("project_id"))
	if projectID == "" {
		return nil
	}
	var project db.Project
	if err := db.DB.Select("id", "seed_targets").Where("id = ? AND tenant_id = ?", projectID, currentTenantID(c)).First(&project).Error; err != nil {
		return nil
	}
	targets := decodeStringSlice(project.SeedTargets)
	if len(targets) == 0 {
		return nil
	}
	webCounts := map[string]int{}
	httpByKey := map[string]string{}
	for _, asset := range assets {
		if scanworkbook.ResultKindFromProtocol(asset.Protocol) != scanworkbook.ResultKindWeb {
			continue
		}
		for _, key := range assetFingerprintKeys(asset) {
			webCounts[key]++
			if asset.Service != "" && httpByKey[key] == "" {
				httpByKey[key] = asset.Service
			}
		}
	}
	rows := make([]scanworkbook.TargetRow, 0, len(targets))
	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		key := scanworkbook.NormalizeHostPort(target)
		rows = append(rows, scanworkbook.TargetRow{
			Target:     target,
			Type:       scanworkbook.GuessTargetType(target),
			HTTPResult: httpByKey[key],
			WebCount:   webCounts[key],
		})
	}
	return rows
}
