package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// This is a durable append to the existing TaskBatch/SubTask outbox, drained by
// TaskRecoveryService for BOTH dispatch strategies. It is not a new scheduler.
const MaxCrawlFollowupBatches = 25

func CrawlFollowupBatchID(id uint) string { return fmt.Sprintf("crawl-candidate-%d", id) }

// PromoteCrawlCandidate atomically persists the asset, lineage, scan outbox and
// candidate marker. Project/root locks serialize promotion against task control
// and sibling discoveries. Cancelled/failed roots and old attempts never restart.
func PromoteCrawlCandidate(store *gorm.DB, id uint, asset Asset) error {
	return store.Transaction(func(tx *gorm.DB) error {
		var c CrawlSiteCandidate
		if err := tx.First(&c, id).Error; err != nil {
			return err
		}
		// Match manual append/control lock order: root, project, candidate.
		var root RootTask
		rootErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("tenant_id = ? AND project_id = ? AND id = ?", c.TenantID, c.ProjectID, c.RootTaskID).First(&root).Error
		if rootErr != nil && !errors.Is(rootErr, gorm.ErrRecordNotFound) {
			return rootErr
		}
		var project Project
		projectErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("tenant_id = ? AND id = ?", c.TenantID, c.ProjectID).First(&project).Error
		if projectErr != nil && !errors.Is(projectErr, gorm.ErrRecordNotFound) {
			return projectErr
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&c, id).Error; err != nil {
			return err
		}
		if c.AIStatus != "confirmed" || c.ScanStatus != "" {
			return nil
		}
		if projectErr != nil {
			return tx.Model(&c).Updates(map[string]interface{}{"scan_status": "blocked", "scan_reason": "project_unavailable"}).Error
		}
		if asset.TenantID != c.TenantID || asset.ProjectID != c.ProjectID {
			return fmt.Errorf("candidate asset scope mismatch")
		}
		exists, err := CrawlHostAlreadyStored(tx, c)
		if err != nil {
			return err
		}
		if exists && !c.AssetPromoted {
			return tx.Model(&c).Updates(map[string]interface{}{"ai_status": "duplicate", "ai_reason": CrawlHostStoredReason, "scan_status": "skipped"}).Error
		}
		// Never rewrite an existing asset's discovery parent during replay.
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "project_id"}, {Name: "target"}, {Name: "protocol"}}, DoNothing: true}).Create(&asset).Error; err != nil {
			return err
		}
		// Old promoted rows predate lineage stamping. Repair only their own
		// empty parent; never overwrite a recorded discovery relationship.
		if c.AssetPromoted && asset.Source != "" {
			if err := tx.Model(&Asset{}).Where("tenant_id = ? AND project_id = ? AND target = ? AND protocol = ? AND (source = ? OR source IS NULL)", c.TenantID, c.ProjectID, asset.Target, "crawl", "").Update("source", asset.Source).Error; err != nil {
				return err
			}
		}
		c.ScanStatus, c.ScanReason = "blocked", "source_root_unavailable"
		if rootErr == nil && projectErr == nil {
			if err := appendCrawlFollowup(tx, &c, asset, root, project); err != nil {
				return err
			}
		}
		details, _ := json.Marshal(map[string]interface{}{"candidate_id": c.ID, "scan_status": c.ScanStatus, "scan_reason": c.ScanReason})
		if err := tx.Create(&TaskAudit{TenantID: c.TenantID, ProjectID: c.ProjectID, RootTaskID: c.RootTaskID, BatchID: c.ScanBatchID, AttemptID: c.ScanTaskID, OperatorID: "system", Action: "crawl_promotion", AfterStatus: c.ScanStatus, Details: string(details)}).Error; err != nil {
			return err
		}
		return tx.Model(&c).Updates(map[string]interface{}{"asset_promoted": true, "scan_status": c.ScanStatus, "scan_reason": c.ScanReason, "scan_batch_id": c.ScanBatchID, "scan_task_id": c.ScanTaskID}).Error
	})
}

func appendCrawlFollowup(tx *gorm.DB, c *CrawlSiteCandidate, asset Asset, root RootTask, project Project) error {
	state := CanonicalTaskState(root.Status)
	if root.ArchivedAt != nil || (state != TaskStateRunning && state != TaskStateQueued && state != TaskStatePartial && state != TaskStatePaused && state != TaskStateCompleted) {
		c.ScanReason = "source_root_inactive"
		return nil
	}
	if !strings.EqualFold(project.Status, "active") {
		c.ScanReason = "project_inactive"
		return nil
	}
	var source SubTask
	err := tx.Where("tenant_id = ? AND project_id = ? AND root_task_id = ? AND id = ?", c.TenantID, c.ProjectID, c.RootTaskID, c.TaskID).First(&source).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		c.ScanReason = "source_attempt_unavailable"
		return nil
	}
	if err != nil {
		return err
	}
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || CrawlHostKey(c.Host) != CrawlHostKey(c.URL) {
		c.ScanReason = "invalid_candidate_url"
		return nil
	}
	if asset.Source == "" || normalizeTarget(asset.Source) == normalizeTarget(c.URL) {
		c.ScanReason = "source_lineage_missing_or_cyclic"
		return nil
	}

	batchID := CrawlFollowupBatchID(c.ID)
	var old TaskBatch
	err = tx.Where("id = ? AND tenant_id = ? AND root_task_id = ?", batchID, c.TenantID, c.RootTaskID).First(&old).Error
	if err == nil {
		c.ScanStatus, c.ScanReason, c.ScanBatchID, c.ScanTaskID = "queued", "", old.ID, old.LatestAttemptID
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	var count int64
	if err := tx.Model(&TaskBatch{}).Where("tenant_id = ? AND root_task_id = ? AND created_by = ?", c.TenantID, c.RootTaskID, "crawl-promotion").Count(&count).Error; err != nil {
		return err
	}
	if count >= MaxCrawlFollowupBatches {
		c.ScanReason = "followup_limit_reached"
		return nil
	}
	revision, err := CurrentTaskConfigRevision(tx, root)
	if err != nil {
		return err
	}
	var config map[string]interface{}
	if err := json.Unmarshal([]byte(revision.Config), &config); err != nil {
		c.ScanReason = "invalid_source_config"
		return nil
	}
	if config == nil {
		c.ScanReason = "invalid_source_config"
		return nil
	}
	authorized := crawlTargetAuthorized(c.URL, project.Scope, root.OriginalTargets)
	// A bare-domain input with explicitly enabled subdomain enumeration already
	// authorizes descendants. A URL/host:port input does NOT gain that scope.
	if !authorized && config["Subdomain"] == true {
		var originals []string
		if json.Unmarshal([]byte(root.OriginalTargets), &originals) == nil {
			for _, original := range originals {
				if strings.ContainsAny(original, "/:") || net.ParseIP(original) != nil {
					continue
				}
				domain := CrawlHostKey(original)
				if domain != "" && strings.HasSuffix(CrawlCandidateHost(*c), "."+domain) {
					authorized = true
					break
				}
			}
		}
	}
	if !authorized {
		c.ScanReason = "outside_existing_scope"
		return nil
	}
	// Preserve pacing/timeouts/request budgets, narrow to a SINGLE approved URL.
	// No providers, recursive discovery, port sweep or intrusive validation.
	for _, k := range []string{"Hunter", "Fofa", "Quake", "Subdomain", "WebCrawl", "GolangPoc", "ProtocolCheckEnabled", "BehaviorProbe", "AllowHighRiskAutoExecution"} {
		config[k] = false
	}
	for _, k := range []string{"NoSubFinder", "NoSubdomainBruteForce", "NoPoc", "NoGoPoc", "NoBrute", "DisableGeneralPoc", "NoDirSearch", "NoResolvedIPScan"} {
		config[k] = true
	}
	config["ExecutionMode"], config["PocNameForSearch"] = "", ""
	config["InputLineageParents"] = map[string]string{normalizeTarget(c.URL): asset.Target}
	config["Targets"] = []string{c.URL}
	encoded, err := json.Marshal(config)
	if err != nil {
		return err
	}
	targets, _ := json.Marshal([]string{c.URL})
	var maxSequence int
	if err := tx.Model(&TaskBatch{}).Where("tenant_id = ? AND root_task_id = ?", c.TenantID, c.RootTaskID).Select("COALESCE(MAX(sequence),0)").Scan(&maxSequence).Error; err != nil {
		return err
	}
	status, control := "Dispatching", string(BatchControlActive)
	c.ScanStatus, c.ScanReason = "queued", ""
	if state == TaskStatePaused {
		status, control, c.ScanStatus, c.ScanReason = "Paused", string(BatchControlPaused), "held", "source_root_paused"
	}
	attemptID := batchID + "-attempt-1"
	batch := TaskBatch{ID: batchID, TenantID: c.TenantID, ProjectID: c.ProjectID, RootTaskID: c.RootTaskID, Sequence: maxSequence + 1, Kind: "asset_scan", TargetType: "url", Targets: string(targets), TargetCount: 1, Status: status, ControlState: control, ConfigVersion: revision.Version, RuleVersion: root.RuleVersion, Priority: revision.Priority, TimeoutSec: revision.TimeoutSec, AgentSelector: revision.AgentSelector, AgentSelectorRules: revision.AgentSelectorRules, CurrentAttemptNo: 1, AttemptCount: 1, LatestAttemptID: attemptID, DispatchStrategy: root.DispatchStrategy, CreatedBy: "crawl-promotion"}
	sub := SubTask{ID: attemptID, TenantID: c.TenantID, ProjectID: c.ProjectID, RootTaskID: c.RootTaskID, BatchID: batchID, AttemptNo: 1, ParentAttemptID: c.TaskID, Trigger: "crawl_promotion", ChunkTargets: string(targets), Status: status, Config: string(encoded), ConfigVersion: revision.Version, RuleVersion: root.RuleVersion, Priority: revision.Priority, TimeoutSec: revision.TimeoutSec, AgentSelector: revision.AgentSelector, AgentSelectorRules: revision.AgentSelectorRules, DispatchStrategy: root.DispatchStrategy, MaxRetry: 3}
	if err := tx.Create(&batch).Error; err != nil {
		return err
	}
	if err := tx.Create(&sub).Error; err != nil {
		return err
	}
	updates := map[string]interface{}{"total_chunks": gorm.Expr("total_chunks + 1"), "total_targets": gorm.Expr("total_targets + 1")}
	// Like manual append, adding new work to a completed (non-cancelled) root
	// changes only the root aggregate. Historical attempts remain DONE.
	if state == TaskStateCompleted {
		updates["status"] = "Running"
	}
	if err := tx.Model(&root).Updates(updates).Error; err != nil {
		return err
	}
	c.ScanBatchID, c.ScanTaskID = batchID, attemptID
	return nil
}

// Fail closed: AI confirmation is NOT target authorization. URL/host:port
// scope entries constrain ports; bare hosts permit that host; subdomains require
// an explicit wildcard, and CIDRs only authorize contained literal IPs.
func crawlTargetAuthorized(target string, scopes ...string) bool {
	host, port := extractHostAndPort(target)
	host = CrawlHostKey(host)
	for _, raw := range scopes {
		var entries []string
		if json.Unmarshal([]byte(raw), &entries) != nil {
			continue
		}
		for _, entry := range entries {
			entry = strings.TrimSpace(entry)
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(net.ParseIP(host)) {
				return true
			}
			if strings.HasPrefix(entry, "*.") && !strings.ContainsAny(entry, "/:") && strings.HasSuffix(host, "."+CrawlHostKey(entry[2:])) {
				return true
			}
			h, p := extractHostAndPort(entry)
			if CrawlHostKey(h) == host && host != "" && (p == 0 || p == port) {
				if strings.Contains(entry, "://") {
					scopeURL, e1 := url.Parse(entry)
					targetURL, e2 := url.Parse(target)
					if e1 != nil || e2 != nil {
						continue
					}
					prefix := strings.TrimRight(scopeURL.Path, "/")
					if prefix != "" && targetURL.Path != prefix && !strings.HasPrefix(targetURL.Path, prefix+"/") {
						continue
					}
				}
				return true
			}
		}
	}
	return false
}
