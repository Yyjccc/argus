package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/server/internal/scanworkbook"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	scanWorkbookContentType = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	scanWorkbookDateLayout  = "20060102"
)

func importScanWorkbook(c *gin.Context, payload []byte, tenantID string, targetProjectID *string, result *projectDataImportResult) error {
	doc, err := scanworkbook.Read(bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("parse workbook: %w", err)
	}
	if result.Mode == projectDataModeNew && strings.TrimSpace(*targetProjectID) == "" {
		seed, err := json.Marshal(uniqueTargets(doc.Targets))
		if err != nil {
			return fmt.Errorf("seed targets: %w", err)
		}
		project, err := createImportedProject(c, tenantID, projectDataImportMeta{
			Name:        stringsOrFallback(doc.ProjectName, "导入的扫描结果"),
			Description: strings.TrimSpace(doc.SourceLine),
			SeedTargets: string(seed),
		})
		if err != nil {
			return fmt.Errorf("create project: %w", err)
		}
		*targetProjectID = project.ID
		result.ProjectID = project.ID
	}
	if strings.TrimSpace(*targetProjectID) == "" {
		return errors.New("target project not resolved")
	}
	if result.ProjectID == "" {
		result.ProjectID = *targetProjectID
	}

	importTask, err := ensureWorkbookImportTask(c, *targetProjectID, tenantID, doc)
	if err != nil {
		return fmt.Errorf("import task: %w", err)
	}
	result.TaskID = importTask.RootTaskID

	assets := workbookAssets(doc)
	fps := workbookFingerprints(doc)
	vulns := workbookVulnerabilities(doc)
	stampWorkbookImportIDs(assets, fps, vulns, importTask)

	assetCounts, err := upsertWorkbookRows(*targetProjectID, tenantID, assets, workbookAssetPlan)
	if err != nil {
		return fmt.Errorf("assets: %w", err)
	}
	result.Counts["assets"] = assetCounts

	fpCounts, err := upsertWorkbookRows(*targetProjectID, tenantID, fps, workbookFingerprintPlan)
	if err != nil {
		return fmt.Errorf("fingerprint_hits: %w", err)
	}
	result.Counts["fingerprint_hits"] = fpCounts

	vulnCounts, err := upsertWorkbookRows(*targetProjectID, tenantID, vulns, workbookVulnPlan)
	if err != nil {
		return fmt.Errorf("vulnerabilities: %w", err)
	}
	result.Counts["vulnerabilities"] = vulnCounts
	if _, ok := result.Counts["domains"]; !ok {
		result.Counts["domains"] = projectDataEntityCounts{}
	}
	if err := backfillEmptyWorkbookTaskIDs(*targetProjectID, tenantID, importTask); err != nil {
		return fmt.Errorf("bind results: %w", err)
	}
	return nil
}

const (
	workbookImportSource     = "scan_workbook"
	workbookImportTaskStatus = "Finished"
)

type workbookImportTask struct {
	RootTaskID string
	AttemptID  string
}

func workbookImportConfigJSON() string {
	return `{"import_source":"` + workbookImportSource + `"}`
}

func ensureWorkbookImportTask(c *gin.Context, projectID, tenantID string, doc scanworkbook.Document) (workbookImportTask, error) {
	var existing db.RootTask
	err := db.DB.Where(
		"tenant_id = ? AND project_id = ? AND archived_at IS NULL AND config LIKE ?",
		tenantID, projectID, `%"import_source":"`+workbookImportSource+`"%`,
	).Order("created_at asc").First(&existing).Error
	if err == nil {
		attemptID, err := ensureWorkbookImportAttempt(c, existing)
		if err != nil {
			return workbookImportTask{}, err
		}
		return workbookImportTask{RootTaskID: existing.ID, AttemptID: attemptID}, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return workbookImportTask{}, err
	}
	return createWorkbookImportTask(c, projectID, tenantID, doc)
}

func workbookImportTargets(doc scanworkbook.Document) []string {
	targets := uniqueTargets(doc.Targets)
	if len(targets) > 0 {
		return targets
	}
	seen := map[string]struct{}{}
	for _, row := range doc.Assets {
		target := strings.TrimSpace(row.Address)
		if target == "" {
			continue
		}
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		targets = append(targets, target)
	}
	return targets
}

func workbookImportTaskName(doc scanworkbook.Document) string {
	name := strings.TrimSpace(doc.ProjectName)
	if name == "" {
		name = "扫描结果"
	}
	return name + "（导入）"
}

func createWorkbookImportTask(c *gin.Context, projectID, tenantID string, doc scanworkbook.Document) (workbookImportTask, error) {
	now := time.Now().UTC()
	targets := workbookImportTargets(doc)
	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		return workbookImportTask{}, fmt.Errorf("marshal targets: %w", err)
	}
	rootID := fmt.Sprintf("task-%d", now.UnixNano())
	batchID := fmt.Sprintf("%s-batch-0-import", rootID)
	attemptID := fmt.Sprintf("%s-attempt-1", batchID)
	finished := now
	operatorID := currentUserID(c)
	root := db.RootTask{
		ID:                   rootID,
		TenantID:             tenantID,
		ProjectID:            projectID,
		UserID:               operatorID,
		Name:                 workbookImportTaskName(doc),
		OriginalTargets:      string(targetsJSON),
		Status:               workbookImportTaskStatus,
		TotalChunks:          1,
		CompletedChunks:      1,
		TotalTargets:         len(targets),
		CompletedTargets:     len(targets),
		Config:               workbookImportConfigJSON(),
		Priority:             1,
		CurrentConfigVersion: 1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	batch := db.TaskBatch{
		ID:               batchID,
		TenantID:         tenantID,
		ProjectID:        projectID,
		RootTaskID:       rootID,
		Sequence:         0,
		Kind:             "asset_scan",
		TargetType:       "import",
		Targets:          string(targetsJSON),
		TargetCount:      len(targets),
		Status:           workbookImportTaskStatus,
		ControlState:     "active",
		ConfigVersion:    1,
		Priority:         1,
		CurrentAttemptNo: 1,
		AttemptCount:     1,
		LatestAttemptID:  attemptID,
		CreatedBy:        operatorID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	attempt := db.SubTask{
		ID:            attemptID,
		TenantID:      tenantID,
		ProjectID:     projectID,
		RootTaskID:    rootID,
		BatchID:       batchID,
		AttemptNo:     1,
		Trigger:       db.AttemptTriggerInitial,
		ChunkTargets:  string(targetsJSON),
		Status:        workbookImportTaskStatus,
		Config:        workbookImportConfigJSON(),
		Priority:      1,
		ConfigVersion: 1,
		StartedAt:     &finished,
		FinishedAt:    &finished,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := db.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&root).Error; err != nil {
			return err
		}
		if err := tx.Create(&batch).Error; err != nil {
			return err
		}
		return tx.Create(&attempt).Error
	}); err != nil {
		return workbookImportTask{}, err
	}
	return workbookImportTask{RootTaskID: rootID, AttemptID: attemptID}, nil
}

func ensureWorkbookImportAttempt(c *gin.Context, root db.RootTask) (string, error) {
	var attempt db.SubTask
	err := db.DB.Where("tenant_id = ? AND root_task_id = ?", root.TenantID, root.ID).
		Order("created_at asc").First(&attempt).Error
	if err == nil {
		return attempt.ID, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return "", err
	}

	now := time.Now().UTC()
	targets := strings.TrimSpace(root.OriginalTargets)
	if targets == "" {
		targets = "[]"
	}
	var targetList []string
	_ = json.Unmarshal([]byte(targets), &targetList)
	batchID := fmt.Sprintf("%s-batch-0-import", root.ID)
	attemptID := fmt.Sprintf("%s-attempt-1", batchID)
	finished := now
	batch := db.TaskBatch{
		ID:               batchID,
		TenantID:         root.TenantID,
		ProjectID:        root.ProjectID,
		RootTaskID:       root.ID,
		Sequence:         0,
		Kind:             "asset_scan",
		TargetType:       "import",
		Targets:          targets,
		TargetCount:      len(targetList),
		Status:           workbookImportTaskStatus,
		ControlState:     "active",
		ConfigVersion:    1,
		Priority:         1,
		CurrentAttemptNo: 1,
		AttemptCount:     1,
		LatestAttemptID:  attemptID,
		CreatedBy:        currentUserID(c),
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	sub := db.SubTask{
		ID:            attemptID,
		TenantID:      root.TenantID,
		ProjectID:     root.ProjectID,
		RootTaskID:    root.ID,
		BatchID:       batchID,
		AttemptNo:     1,
		Trigger:       db.AttemptTriggerInitial,
		ChunkTargets:  targets,
		Status:        workbookImportTaskStatus,
		Config:        workbookImportConfigJSON(),
		Priority:      1,
		ConfigVersion: 1,
		StartedAt:     &finished,
		FinishedAt:    &finished,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := db.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&batch).Error; err != nil {
			return err
		}
		return tx.Create(&sub).Error
	}); err != nil {
		return "", err
	}
	return attemptID, nil
}

func stampWorkbookImportIDs(assets []db.Asset, fps []db.FingerprintHit, vulns []db.Vulnerability, task workbookImportTask) {
	for i := range assets {
		assets[i].TaskID = task.AttemptID
		assets[i].RootTaskID = task.RootTaskID
	}
	for i := range fps {
		fps[i].TaskID = task.AttemptID
		fps[i].RootTaskID = task.RootTaskID
	}
	for i := range vulns {
		vulns[i].TaskID = task.AttemptID
		vulns[i].RootTaskID = task.RootTaskID
	}
}

func backfillEmptyWorkbookTaskIDs(projectID, tenantID string, task workbookImportTask) error {
	cond := "tenant_id = ? AND project_id = ? AND (task_id IS NULL OR task_id = '')"
	updates := map[string]interface{}{
		"task_id":      task.AttemptID,
		"root_task_id": task.RootTaskID,
	}
	if err := db.DB.Model(&db.Asset{}).Where(cond, tenantID, projectID).Updates(updates).Error; err != nil {
		return err
	}
	if err := db.DB.Model(&db.FingerprintHit{}).Where(cond, tenantID, projectID).Updates(updates).Error; err != nil {
		return err
	}
	return db.DB.Model(&db.Vulnerability{}).Where(cond, tenantID, projectID).Updates(updates).Error
}

func workbookAssets(doc scanworkbook.Document) []db.Asset {
	now := time.Now().UTC()
	out := make([]db.Asset, 0, len(doc.Assets))
	for _, row := range doc.Assets {
		host, port, assetURL := scanworkbook.ParseHostPort(row.Address, row.Host, row.Port)
		target := strings.TrimSpace(row.Address)
		if target == "" {
			if host != "" && port > 0 {
				target = host + ":" + strconv.Itoa(port)
			} else {
				target = host
			}
		}
		updated := row.UpdatedAt
		if updated.IsZero() {
			updated = now
		}
		out = append(out, db.Asset{
			Target:      target,
			Protocol:    scanworkbook.ProtocolFromResultKind(row.ResultKind),
			Port:        port,
			URL:         assetURL,
			Title:       row.Title,
			Service:     row.Service,
			CertSubject: row.Certificate,
			Tags:        mergeWorkbookTags("", row.Source, row.Redirect),
			Status:      "alive",
			CreatedAt:   updated,
			UpdatedAt:   updated,
		})
		_ = host
	}
	return out
}

func workbookFingerprints(doc scanworkbook.Document) []db.FingerprintHit {
	now := time.Now().UTC()
	out := make([]db.FingerprintHit, 0, len(doc.Fingerprints))
	for _, row := range doc.Fingerprints {
		target := strings.TrimSpace(row.Target)
		if target == "" {
			continue
		}
		updated := row.UpdatedAt
		if updated.IsZero() {
			updated = now
		}
		rule := strings.TrimSpace(row.Rule)
		if rule == "" {
			rule = ruleFromHitMode(row.HitMode)
		}
		out = append(out, db.FingerprintHit{
			Target:      target,
			ProductName: strings.TrimSpace(row.Product),
			RuleName:    rule,
			Evidence:    encodeFingerprintEvidence(row),
			CreatedAt:   updated,
			UpdatedAt:   updated,
		})
	}
	return out
}

func workbookVulnerabilities(doc scanworkbook.Document) []db.Vulnerability {
	now := time.Now().UTC()
	evidence := scanworkbook.JoinEvidence(doc.Evidence)
	out := make([]db.Vulnerability, 0, len(doc.Findings))
	for _, row := range doc.Findings {
		plugin := strings.TrimSpace(row.Name)
		target := strings.TrimSpace(row.Target)
		if plugin == "" && target == "" {
			continue
		}
		found := row.FoundAt
		if found.IsZero() {
			found = now
		}
		host, port, _ := scanworkbook.ParseHostPort(target, "", 0)
		ev := evidence[strings.TrimSpace(row.ID)]
		out = append(out, db.Vulnerability{
			Target:      target,
			Plugin:      plugin,
			Severity:    scanworkbook.SeverityValue(row.Severity),
			Host:        host,
			Port:        port,
			Status:      scanworkbook.ReviewStatus(row.Review),
			Payload:     ev[scanworkbook.EvidenceRaw],
			Request:     ev[scanworkbook.EvidenceHTTPRequest],
			Response:    ev[scanworkbook.EvidenceHTTPResponse],
			Description: row.Description,
			Reference:   scanworkbook.EncodeReference(row.Reference),
			MatchedAt:   row.MatchedAt,
			CreatedAt:   found,
			UpdatedAt:   found,
		})
	}
	return out
}

func upsertWorkbookRows[T any](projectID, tenantID string, rows []T, plan entityImportPlan[T]) (projectDataEntityCounts, error) {
	counts := projectDataEntityCounts{}
	if len(rows) == 0 {
		return counts, nil
	}
	base := db.DB.Model(new(T)).Where("tenant_id = ? AND project_id = ?", tenantID, projectID)
	for start := 0; start < len(rows); start += projectDataImportBatchSize {
		end := start + projectDataImportBatchSize
		if end > len(rows) {
			end = len(rows)
		}
		batch := make([]T, 0, end-start)
		for _, row := range rows[start:end] {
			batch = append(batch, plan.rescope(row, tenantID, projectID))
		}
		counts.Received += int64(len(batch))

		uniq := make(map[string]T, len(batch))
		var order []string
		for _, row := range batch {
			k := plan.keyOf(row)
			if _, seen := uniq[k]; !seen {
				order = append(order, k)
			}
			uniq[k] = row
		}
		deduped := make([]T, 0, len(uniq))
		for _, k := range order {
			deduped = append(deduped, uniq[k])
		}
		existing, err := countExistingEntityRows(base, deduped, plan)
		if err != nil {
			return counts, err
		}
		if err := db.DB.Transaction(func(tx *gorm.DB) error {
			return plan.upsert(tx, deduped)
		}); err != nil {
			return counts, err
		}
		counts.Inserted += int64(len(deduped)) - existing
		counts.Updated += existing
	}
	return counts, nil
}

func upsertWorkbookAssets(tx *gorm.DB, rows []db.Asset) error {
	if len(rows) == 0 {
		return nil
	}
	return tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "project_id"}, {Name: "target"}, {Name: "protocol"}},
		DoUpdates: clause.AssignmentColumns([]string{"port", "url", "title", "service", "cert_subject", "cert_expiry", "status", "tags", "updated_at"}),
	}).CreateInBatches(rows, projectDataImportBatchSize).Error
}

func upsertWorkbookVulnerabilities(tx *gorm.DB, rows []db.Vulnerability) error {
	if len(rows) == 0 {
		return nil
	}
	// The workbook supplies the status for inserts. Existing findings keep
	// their disposition from the project, including fixed and ignored states.
	return tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "project_id"}, {Name: "target"}, {Name: "plugin"}},
		DoUpdates: clause.AssignmentColumns([]string{"severity", "payload", "request", "response", "description", "reference", "matched_at", "updated_at", "host", "port"}),
	}).CreateInBatches(rows, projectDataImportBatchSize).Error
}

var workbookAssetPlan = entityImportPlan[db.Asset]{
	rescope: assetImportPlan.rescope,
	keyOf:   assetImportPlan.keyOf,
	columns: assetImportPlan.columns,
	valsOf:  assetImportPlan.valsOf,
	upsert:  upsertWorkbookAssets,
}

var workbookVulnPlan = entityImportPlan[db.Vulnerability]{
	rescope: vulnerabilityImportPlan.rescope,
	keyOf:   vulnerabilityImportPlan.keyOf,
	columns: vulnerabilityImportPlan.columns,
	valsOf:  vulnerabilityImportPlan.valsOf,
	upsert:  upsertWorkbookVulnerabilities,
}

func upsertWorkbookFingerprints(tx *gorm.DB, rows []db.FingerprintHit) error {
	if len(rows) == 0 {
		return nil
	}
	return tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "project_id"}, {Name: "target"}, {Name: "product_name"}},
		DoUpdates: clause.AssignmentColumns([]string{"rule_name", "evidence", "updated_at"}),
	}).CreateInBatches(rows, projectDataImportBatchSize).Error
}

var workbookFingerprintPlan = entityImportPlan[db.FingerprintHit]{
	rescope: fingerprintImportPlan.rescope,
	keyOf:   fingerprintImportPlan.keyOf,
	columns: fingerprintImportPlan.columns,
	valsOf:  fingerprintImportPlan.valsOf,
	upsert:  upsertWorkbookFingerprints,
}

func encodeFingerprintEvidence(row scanworkbook.FingerprintRow) string {
	payload := map[string]interface{}{}
	if uri := strings.TrimSpace(row.MatchedURL); uri != "" {
		payload["uri"] = uri
	}
	if note := strings.TrimSpace(row.Note); note != "" {
		payload["am"] = note
	}
	if status := strings.TrimSpace(row.HTTPStatus); status != "" {
		if n, err := strconv.Atoi(status); err == nil {
			payload["http_status"] = n
		} else {
			payload["http_status"] = status
		}
	}
	if src := strings.TrimSpace(row.Source); src != "" {
		payload["workbook_source"] = src
	}
	if len(payload) == 0 {
		return ""
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return string(b)
}

func ruleFromHitMode(mode string) string {
	switch strings.TrimSpace(mode) {
	case scanworkbook.HitDir:
		return "Active-Finger"
	case scanworkbook.HitBehavior:
		return "behavior-probe"
	case scanworkbook.HitFallback:
		return "dir-fallback"
	default:
		return "Finger"
	}
}

func mergeWorkbookTags(existing, source, redirect string) string {
	tags := map[string]interface{}{}
	if strings.TrimSpace(existing) != "" {
		_ = json.Unmarshal([]byte(existing), &tags)
	}
	if source = strings.TrimSpace(source); source != "" {
		tags["workbook_source"] = source
	}
	if redirect = strings.TrimSpace(redirect); redirect != "" {
		tags["workbook_redirect"] = redirect
	}
	if len(tags) == 0 {
		return "{}"
	}
	b, err := json.Marshal(tags)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func parseWorkbookTags(raw string) map[string]string {
	out := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return out
	}
	for _, key := range []string{"workbook_source", "workbook_redirect"} {
		if v := payloadString(payload, key); v != "" {
			out[key] = v
		}
	}
	return out
}

func decodeJSONMap(raw string) map[string]interface{} {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil
	}
	return payload
}

func fingerprintExportNote(payload map[string]interface{}) string {
	if payload == nil {
		return ""
	}
	if note := payloadString(payload, "am"); note != "" {
		return note
	}
	return payloadString(payload, "additional_msg")
}

func payloadString(payload map[string]interface{}, key string) string {
	if payload == nil {
		return ""
	}
	v, ok := payload[key]
	if !ok || v == nil {
		return ""
	}
	switch typed := v.(type) {
	case string:
		return strings.TrimSpace(typed)
	case float64:
		if typed == float64(int64(typed)) {
			return strconv.FormatInt(int64(typed), 10)
		}
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case json.Number:
		return typed.String()
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

func assetFingerprintKeys(asset db.Asset) []string {
	seen := map[string]struct{}{}
	var keys []string
	add := func(v string) {
		key := scanworkbook.NormalizeHostPort(v)
		if key == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	add(asset.Target)
	add(asset.URL)
	if asset.Port > 0 {
		if host := extractHost(asset.Target); host != "" {
			add(host + ":" + strconv.Itoa(asset.Port))
		}
		if host := extractHost(asset.URL); host != "" {
			add(host + ":" + strconv.Itoa(asset.Port))
		}
	}
	return keys
}

func titleForTarget(assets []db.Asset, target string) string {
	key := scanworkbook.NormalizeHostPort(target)
	if key == "" {
		return ""
	}
	for _, asset := range assets {
		if strings.TrimSpace(asset.Title) == "" {
			continue
		}
		for _, candidate := range assetFingerprintKeys(asset) {
			if candidate == key {
				return asset.Title
			}
		}
	}
	return ""
}

func uniqueTargets(rows []scanworkbook.TargetRow) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		target := strings.TrimSpace(row.Target)
		if target == "" {
			continue
		}
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		out = append(out, target)
	}
	return out
}

func decodeStringSlice(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var items []string
	if err := json.Unmarshal([]byte(raw), &items); err == nil {
		return items
	}
	return nil
}

func scanWorkbookFilename(projectName string, now time.Time) string {
	name := strings.TrimSpace(projectName)
	name = strings.NewReplacer("/", "_", "\\", "_", `"`, "", "\r", "", "\n", "", ":", "_").Replace(name)
	if name == "" {
		name = "扫描结果"
	}
	return fmt.Sprintf("%s-资产扫描全量结果-含应用名称与指纹-%s.xlsx", name, now.In(time.FixedZone("CST", 8*3600)).Format(scanWorkbookDateLayout))
}

func scanWorkbookDisposition(filename string) string {
	fallback := "scan-results.xlsx"
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, fallback, url.PathEscape(filename))
}

func stringsOrFallback(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}
