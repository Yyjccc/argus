package sentinel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"math/bits"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"errors"
	"github.com/TokEat/argus/server/internal/ai"
	"github.com/TokEat/argus/server/internal/db"
	"gorm.io/gorm"
)

const maxWebEvidenceRows = 5000

// webAssetEvidence is bounded homepage evidence. Raw headers/cookies are not
// needed for this detector and are deliberately not loaded.
type webAssetEvidence struct {
	ID          uint
	TenantID    string
	ProjectID   string
	RootTaskID  string
	TaskID      string
	BatchID     string
	AgentID     string
	Target      string
	Protocol    string
	Source      string
	Service     string
	Title       string
	Tags        string
	TaintStatus string
	UpdatedAt   time.Time

	host         string
	port         string
	scopeHost    string
	status       string
	bodyKey      string
	simhash      uint64
	hasSimhash   bool
	titleKey     string
	preview      string
	server       string
	certSHA256   string
	fingerprints []string
}

type webEvidencePayload struct {
	Web struct {
		Status       string `json:"status"`
		Title        string `json:"title"`
		BodySHA256   string `json:"body_sha256"`
		BodyMD5      string `json:"body_md5"`
		BodySimhash  string `json:"body_simhash"`
		BodyPreview  string `json:"body_preview"`
		HeaderSHA256 string `json:"header_sha256"`
		CertSHA256   string `json:"cert_sha256"`
		FavIconMMH3  string `json:"favicon_mmh3"`
		Server       string `json:"server"`
		ContentType  string `json:"content_type"`
	} `json:"web"`
	Finger []string `json:"finger"`
}

type webEvidenceCluster struct {
	rows      []webAssetEvidence
	matchKind string
}

func detectHomogeneity(ctx context.Context, store *gorm.DB, opts DetectorOptions) error {
	if err := detectWebHomogeneity(ctx, store, opts); err != nil {
		return err
	}
	return detectVulnerabilityHomogeneity(ctx, store, opts)
}

// detectWebHomogeneity works even when the scan has no vulnerabilities and no
// fingerprint hits. Normalized previews and SimHash cover cloud/default-vhost
// pages with rotating timestamps, request IDs and nonces.
func detectWebHomogeneity(ctx context.Context, store *gorm.DB, opts DetectorOptions) error {
	var rootIDs []string
	if err := store.Model(&db.SubTask{}).
		Where("status IN ? AND updated_at > ?", []string{"Running", "Dispatching", "Pending"}, time.Now().Add(-opts.Lookback)).
		Distinct().Pluck("root_task_id", &rootIDs).Error; err != nil {
		return err
	}
	if len(rootIDs) == 0 {
		return nil
	}

	var rows []webAssetEvidence
	if err := store.WithContext(ctx).Model(&db.Asset{}).
		Select("assets.id, assets.tenant_id, assets.project_id, assets.root_task_id, assets.task_id, assets.target, assets.protocol, assets.source, assets.service, assets.title, assets.tags, assets.taint_status, assets.updated_at, sub_tasks.batch_id, sub_tasks.agent_id").
		Joins("LEFT JOIN sub_tasks ON sub_tasks.id = assets.task_id AND sub_tasks.tenant_id = assets.tenant_id").
		Where("assets.root_task_id IN ? AND assets.updated_at > ? AND assets.protocol IN ?", rootIDs, time.Now().Add(-opts.Lookback), []string{"Web", "Domain-Bind"}).
		Order("assets.id").Limit(maxWebEvidenceRows).Scan(&rows).Error; err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	resolutions := loadWebEvidenceResolutions(ctx, store, rootIDs)
	buckets := make(map[string][]webAssetEvidence)
	for i := range rows {
		row := &rows[i]
		if strings.TrimSpace(row.TaintStatus) != "" || !parseWebAssetEvidence(row, resolutions) {
			continue
		}
		key := row.TenantID + "\x00" + row.ProjectID + "\x00" + row.scopeHost + "\x00" + row.status + "\x00" + row.titleKey
		buckets[key] = append(buckets[key], *row)
	}
	for _, key := range sortedStringKeys(buckets) {
		for _, cluster := range clusterWebEvidence(buckets[key]) {
			if err := emitWebEvidenceCluster(store, cluster, opts); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseWebAssetEvidence(row *webAssetEvidence, resolutions map[string][]string) bool {
	var payload webEvidencePayload
	if json.Unmarshal([]byte(row.Tags), &payload) != nil {
		return false
	}
	row.fingerprints = payload.Finger
	if len(row.fingerprints) > 8 {
		row.fingerprints = row.fingerprints[:8]
	}
	row.host, row.port = splitTarget(row.Target)
	if row.host == "" || row.port == "" {
		return false
	}
	row.status = strings.TrimSpace(payload.Web.Status)
	if row.status == "" {
		parts := strings.SplitN(row.Service, "/", 2)
		if len(parts) == 2 {
			row.status = strings.TrimSpace(parts[1])
		}
	}
	if _, err := strconv.Atoi(row.status); err != nil {
		return false
	}
	row.Title = firstNonEmpty(strings.TrimSpace(payload.Web.Title), strings.TrimSpace(row.Title))
	row.titleKey = strings.ToLower(strings.Join(strings.Fields(row.Title), " "))
	row.preview = strings.TrimSpace(payload.Web.BodyPreview)
	row.server = strings.TrimSpace(payload.Web.Server)
	row.certSHA256 = strings.TrimSpace(payload.Web.CertSHA256)
	switch {
	case payload.Web.BodySHA256 != "":
		row.bodyKey = "sha256:" + payload.Web.BodySHA256
	case payload.Web.BodyMD5 != "":
		row.bodyKey = "md5:" + payload.Web.BodyMD5
	case row.preview != "":
		row.bodyKey = fmt.Sprintf("preview:%x", sha256.Sum256([]byte(row.preview)))
	}
	if value, err := strconv.ParseUint(strings.TrimSpace(payload.Web.BodySimhash), 10, 64); err == nil {
		row.simhash, row.hasSimhash = value, true
	}
	if row.bodyKey == "" && !row.hasSimhash {
		return false
	}
	row.scopeHost = row.host
	if sourceHost, _ := splitTarget(row.Source); net.ParseIP(sourceHost) != nil {
		row.scopeHost = sourceHost
	} else if net.ParseIP(row.host) == nil {
		key := row.TenantID + "\x00" + row.ProjectID + "\x00" + row.host
		if ips := resolutions[key]; len(ips) > 0 {
			row.scopeHost = ips[0]
		}
	}
	return row.scopeHost != ""
}

func loadWebEvidenceResolutions(ctx context.Context, store *gorm.DB, rootIDs []string) map[string][]string {
	var rows []db.Asset
	if err := store.WithContext(ctx).Select("tenant_id", "project_id", "target", "tags").
		Where("root_task_id IN ? AND protocol = ?", rootIDs, "RealIP").Limit(maxWebEvidenceRows).Find(&rows).Error; err != nil {
		return map[string][]string{}
	}
	out := make(map[string][]string)
	for _, row := range rows {
		var payload struct {
			Domain string   `json:"domain"`
			IPs    []string `json:"ips"`
		}
		_ = json.Unmarshal([]byte(row.Tags), &payload)
		if payload.Domain == "" {
			payload.Domain = row.Target
		}
		key := row.TenantID + "\x00" + row.ProjectID + "\x00" + strings.ToLower(strings.TrimSpace(payload.Domain))
		for _, ip := range payload.IPs {
			if net.ParseIP(ip) != nil {
				out[key] = append(out[key], ip)
			}
		}
	}
	for key, ips := range out {
		sort.Strings(ips)
		out[key] = ips
	}
	return out
}

func loadWebFingerprintTargets(ctx context.Context, store *gorm.DB, rootIDs []string) map[string]bool {
	out := make(map[string]bool)
	var rows []db.FingerprintHit
	if err := store.WithContext(ctx).Select("tenant_id", "project_id", "target").
		Where("root_task_id IN ?", rootIDs).Limit(maxWebEvidenceRows).Find(&rows).Error; err != nil {
		return out
	}
	for _, row := range rows {
		out[row.TenantID+"\x00"+row.ProjectID+"\x00"+row.Target] = true
	}
	return out
}

func clusterWebEvidence(rows []webAssetEvidence) []webEvidenceCluster {
	clusters := make([]webEvidenceCluster, 0)
	for _, row := range rows {
		matched := false
		for i := range clusters {
			kind, ok := similarWebEvidence(clusters[i].rows[0], row)
			if !ok {
				continue
			}
			clusters[i].rows = append(clusters[i].rows, row)
			switch kind {
			case "near":
				clusters[i].matchKind = "near"
			case "normalized":
				if clusters[i].matchKind == "exact_body" {
					clusters[i].matchKind = "normalized"
				}
			}
			matched = true
			break
		}
		if !matched {
			clusters = append(clusters, webEvidenceCluster{rows: []webAssetEvidence{row}, matchKind: "exact_body"})
		}
	}
	return clusters
}

func similarWebEvidence(a, b webAssetEvidence) (string, bool) {
	if a.scopeHost != b.scopeHost || a.status != b.status || a.titleKey != b.titleKey {
		return "", false
	}
	if a.bodyKey != "" && a.bodyKey == b.bodyKey {
		return "exact_body", true
	}
	if a.preview != "" && a.preview == b.preview {
		return "normalized", true
	}
	if a.hasSimhash && b.hasSimhash && bits.OnesCount64(a.simhash^b.simhash) <= 6 {
		return "near", true
	}
	return "", false
}

func emitWebEvidenceCluster(store *gorm.DB, cluster webEvidenceCluster, opts DetectorOptions) error {
	if len(cluster.rows) < 2 {
		return nil
	}
	ports := map[string]struct{}{}
	targets := map[string]struct{}{}
	hosts := map[string]struct{}{}
	agents := map[string]struct{}{}
	roots := map[string]struct{}{}
	attempts := map[string]struct{}{}
	assetIDs := make([]uint, 0, len(cluster.rows))
	samples := make([]map[string]interface{}, 0, 8)
	for _, row := range cluster.rows {
		ports[row.port] = struct{}{}
		targets[row.Target] = struct{}{}
		hosts[row.host] = struct{}{}
		assetIDs = append(assetIDs, row.ID)
		if row.AgentID != "" {
			agents[row.AgentID] = struct{}{}
		}
		if row.RootTaskID != "" {
			roots[row.RootTaskID] = struct{}{}
		}
		if row.TaskID != "" {
			attempts[row.TaskID] = struct{}{}
		}
		if len(samples) < 8 {
			samples = append(samples, map[string]interface{}{
				"asset_id": row.ID, "target": row.Target, "status": row.status,
				"title": firstRunes(row.Title, 100), "server": firstRunes(row.server, 80),
				"cert_sha256": row.certSHA256, "preview": firstRunes(row.preview, 240),
				"body_hash": row.bodyKey, "fingerprints": row.fingerprints,
			})
		}
	}
	multiPort := len(ports) >= 2 && len(targets) >= 2
	multiDomain := len(hosts) >= 2 && len(targets) >= 2
	if !multiPort && !multiDomain {
		return nil
	}
	first := cluster.rows[0]
	rootIDs := sortedKeys(roots)
	agentIDs := sortedKeys(agents)
	attemptIDs := sortedKeys(attempts)
	ev := db.EgressBanEvent{
		TenantID: first.TenantID, RootTaskID: rootIDs[0], ProjectID: first.ProjectID,
		Target: first.scopeHost, Host: first.scopeHost,
		SignalType: SignalHomogeneity, Classification: ClassPending, Status: EventOpen,
		Evidence: evidence{
			"evidence_source": "web_assets", "match_kind": cluster.matchKind,
			"status": first.status, "distinct_ports": len(ports), "distinct_domains": len(hosts),
			"hits": len(targets), "ports": sortedKeys(ports), "domains": sortedKeys(hosts),
			"root_tasks": rootIDs, "agents": agentIDs, "attempts": attemptIDs,
			"asset_ids": assetIDs, "candidate_targets": sortedKeys(targets), "samples": samples,
			"duplicate_corroborated": corroboratedDuplicateCluster(cluster),
		}.JSON(),
	}
	if len(agentIDs) == 1 {
		ev.AgentID = agentIDs[0]
	}
	if len(attemptIDs) == 1 {
		ev.SubTaskID = attemptIDs[0]
	}
	if first.TaskID != "" {
		ev.BatchID = first.BatchID
	}
	// AI-enabled deployments must review candidates before rules act.
	if _, err := ai.LoadConfig(store); err == nil {
		ev.ActionReason = "AI priority: awaiting evidence review; raw endpoints retained"
	} else if errors.Is(err, ai.ErrMissingConfig) {
		applyDeterministicWebReview(&ev, cluster, len(hosts), len(ports), sortedKeys(targets))
		if ev.Classification == ClassPending {
			ev.ActionReason = "AI not configured; insufficient deterministic evidence, manual review required"
		}
	} else {
		return err
	}
	if err := insertEventIfNew(store, ev, opts.Lookback); err != nil {
		return err
	}
	log.Printf("[Sentinel] web homogeneity: tenant=%s project=%s host=%s ports=%d domains=%d hits=%d match=%s", ev.TenantID, ev.ProjectID, ev.Host, len(ports), len(hosts), len(targets), cluster.matchKind)
	return nil
}

func applyDeterministicWebReview(ev *db.EgressBanEvent, cluster webEvidenceCluster, domainCount, portCount int, candidates []string) {
	if ev == nil || (cluster.matchKind != "exact_body" && cluster.matchKind != "normalized") {
		return
	}
	status, _ := strconv.Atoi(cluster.rows[0].status)
	// Successful aliases need certificate corroboration. The body may be the
	// exact response or the normalized template with timestamps/request IDs and
	// random tokens removed; one canonical endpoint is always retained.
	if corroboratedDuplicateCluster(cluster) && (portCount >= 2 || domainCount >= 2) {
		sort.Strings(candidates)
		canonical := ""
		if len(candidates) > 0 {
			canonical = candidates[0]
		}
		var details map[string]interface{}
		if json.Unmarshal([]byte(ev.Evidence), &details) == nil {
			details["canonical_target"] = canonical
			if raw, err := json.Marshal(details); err == nil {
				ev.Evidence = string(raw)
			}
		}
		ev.Classification = ClassDuplicateWeb
		ev.RecommendedAction = ActionQuarantineAssets
		ev.Confidence = 0.98
		if cluster.matchKind == "normalized" {
			ev.Confidence = 0.95
		}
		ev.ActionReason = "规则复核：多个端点的 TLS 证书与完整正文或动态值归一化模板一致，保留一个代表，其余标为重复观察项"
		return
	}
	// Repeated error responses are catch-all observations, not equivalent
	// successful applications. Successful generic pages require review.
	if status >= 400 && (portCount >= 4 || domainCount >= 3) {
		ev.Classification = ClassSharedFrontend
		ev.RecommendedAction = ActionQuarantineAssets
		ev.Confidence = 0.99
		if cluster.matchKind == "normalized" {
			ev.Confidence = 0.97
		}
		ev.ActionReason = "规则复核：同一前端的多个端口/域名返回一致页面（完整正文一致或时间、请求 ID、随机 token 归一化后一致）"
	}
}

func sortedStringKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// A model verdict alone is not proof. Keep errors, near matches and shared
// certificate/favicon-only candidates separate; retain all raw observations.
func corroboratedDuplicateCluster(cluster webEvidenceCluster) bool {
	if len(cluster.rows) < 2 || cluster.matchKind != "exact_body" {
		return false
	}
	first := cluster.rows[0]
	if first.certSHA256 == "" || first.titleKey == "" || (!strings.HasPrefix(first.bodyKey, "sha256:") && !strings.HasPrefix(first.bodyKey, "md5:")) {
		return false
	}
	for _, row := range cluster.rows {
		status, err := strconv.Atoi(row.status)
		if err != nil || status < 200 || status >= 300 || row.bodyKey != first.bodyKey || row.certSHA256 != first.certSHA256 {
			return false
		}
		text := strings.ToLower(row.Title + " " + row.preview)
		for _, marker := range []string{"bad request", "forbidden", "access denied", "request blocked", "too many requests", "welcome to nginx", "default web site", "domain parked", "just a moment", "service unavailable"} {
			if strings.Contains(text, marker) {
				return false
			}
		}
	}
	return true
}
