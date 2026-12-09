package sentinel

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"gorm.io/gorm"
)

// DetectorOptions tunes the rule detectors. Zero values fall back to defaults.
type DetectorOptions struct {
	// Homogeneity: vulnerability evidence whose distinct scanned ports share one identical
	// response body reaches MinDistinctPorts (and MinHits total rows) inside
	// Lookback is a catch-all / WAF-intercept suspect.
	Lookback         time.Duration // default 2h
	MinDistinctPorts int           // default 4
	MinHits          int           // default 4
	// SuccessDrop: a root task whose finished-attempt failure ratio in the
	// recent window reaches FailRatio while enough attempts finished is
	// eligible for evidence/baseline review, not automatically a ban.
	// Web asset pairs use a lower candidate threshold but still require review.
	SuccessWindow time.Duration // default 5m
	MinFinished   int           // default 10
	FailRatio     float64       // default 0.6
}

func (o DetectorOptions) withDefaults() DetectorOptions {
	if o.Lookback <= 0 {
		o.Lookback = 2 * time.Hour
	}
	if o.MinDistinctPorts <= 0 {
		o.MinDistinctPorts = 4
	}
	if o.MinHits <= 0 {
		o.MinHits = 4
	}
	if o.SuccessWindow <= 0 {
		o.SuccessWindow = 5 * time.Minute
	}
	if o.MinFinished <= 0 {
		o.MinFinished = 10
	}
	if o.FailRatio <= 0 {
		o.FailRatio = 0.6
	}
	return o
}

type evidence map[string]interface{}

func (e evidence) JSON() string {
	raw, err := json.Marshal(e)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// splitTarget splits "host:port" into host/port. Targets without an explicit
// port keep the whole value as host.
func splitTarget(target string) (string, string) {
	target = strings.TrimSpace(target)
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			host := strings.ToLower(strings.TrimSpace(u.Hostname()))
			port := strings.TrimSpace(u.Port())
			if port == "" {
				switch strings.ToLower(u.Scheme) {
				case "http", "ws":
					port = "80"
				case "https", "wss":
					port = "443"
				}
			}
			return host, port
		}
	}
	if host, port, err := net.SplitHostPort(target); err == nil {
		return strings.ToLower(strings.TrimSpace(host)), strings.TrimSpace(port)
	}
	if cut := strings.IndexAny(target, "/?"); cut >= 0 {
		target = target[:cut]
	}
	return strings.ToLower(strings.TrimSpace(target)), ""
}

// RunDetectTick runs all rule detectors once and inserts deduped events.
func RunDetectTick(ctx context.Context, store *gorm.DB, opts DetectorOptions) error {
	opts = opts.withDefaults()
	if err := detectHomogeneity(ctx, store, opts); err != nil {
		return err
	}
	return detectSuccessDrop(ctx, store, opts)
}

// insertEventIfNew inserts ev unless an event with the same scope fired within
// suppressWindow. Dedup is time-windowed and status-agnostic: once a signal is
// handled (executed/dismissed) the same underlying evidence must not re-fire on
// every tick, but a genuinely new incident after the window still alerts.
func insertEventIfNew(store *gorm.DB, ev db.EgressBanEvent, suppressWindow time.Duration) error {
	q := store.Model(&db.EgressBanEvent{}).
		Where("tenant_id = ? AND project_id = ? AND signal_type = ? AND created_at > ?", ev.TenantID, ev.ProjectID, ev.SignalType, time.Now().Add(-suppressWindow))
	// Host-scoped signals (homogeneity) dedupe by target; task-scoped signals
	// (success_drop) dedupe by root task — so distinct hosts under one task are
	// all reported, not swallowed by the first.
	if ev.Target != "" {
		q = q.Where("target = ?", ev.Target)
	} else {
		q = q.Where("root_task_id = ? AND agent_id = ?", ev.RootTaskID, ev.AgentID)
	}
	var existing int64
	if err := q.Limit(1).Count(&existing).Error; err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	return store.Create(&ev).Error
}

var (
	sentinelActiveAttemptStatuses = []string{"Running", "RUNNING", "Dispatching", "DISPATCHING", "Pending", "PENDING"}
	sentinelFailedAttemptStatuses = []string{"Failed", "FAILED", "Timeout", "TIMEOUT"}
)

func normalizeSentinelTenantID(tenantID string) string {
	tid := strings.TrimSpace(tenantID)
	if tid == "" {
		return "default"
	}
	return tid
}

// detectHomogeneity groups recent vulnerabilities of actively-scanning tasks
// by (tenant, project, host, response-body hash). One dominant body across many distinct
// ports means the target answers everything with the same page.
func detectVulnerabilityHomogeneity(ctx context.Context, store *gorm.DB, opts DetectorOptions) error {
	var rootIDs []string
	if err := store.Model(&db.SubTask{}).
		Where("status IN ? AND updated_at > ?", sentinelActiveAttemptStatuses, time.Now().Add(-opts.Lookback)).
		Distinct().
		Pluck("root_task_id", &rootIDs).Error; err != nil {
		return err
	}
	if len(rootIDs) == 0 {
		return nil
	}

	type row struct {
		TenantID   string
		Target     string
		Plugin     string
		Response   string
		RootTaskID string
		ProjectID  string
	}
	var rows []row
	if err := store.Model(&db.Vulnerability{}).
		Select("tenant_id", "target", "plugin", "response", "root_task_id", "project_id").
		Where("root_task_id IN ? AND created_at > ?", rootIDs, time.Now().Add(-opts.Lookback)).
		Find(&rows).Error; err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}

	type agg struct {
		tenant   string
		host     string
		hash     string
		ports    map[string]struct{}
		targets  map[string]struct{}
		plugins  map[string]struct{}
		snippet  string
		rootTask string
		project  string
	}
	groups := map[string]*agg{}
	for _, r := range rows {
		host, port := splitTarget(r.Target)
		if host == "" || port == "" {
			continue
		}
		tenant := normalizeSentinelTenantID(r.TenantID)
		hash := bodyHash(r.Response)
		key := tenant + "|" + r.ProjectID + "|" + host + "|" + hash
		g, ok := groups[key]
		if !ok {
			g = &agg{tenant: tenant, host: host, hash: hash, ports: map[string]struct{}{}, targets: map[string]struct{}{}, plugins: map[string]struct{}{}, snippet: firstRunes(r.Response, 160), rootTask: r.RootTaskID, project: r.ProjectID}
			groups[key] = g
		}
		g.ports[port] = struct{}{}
		g.targets[r.Target] = struct{}{}
		g.plugins[r.Plugin] = struct{}{}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := groups[k]
		if len(g.ports) < opts.MinDistinctPorts || len(g.targets) < opts.MinHits {
			continue
		}
		ev := db.EgressBanEvent{
			TenantID:   g.tenant,
			RootTaskID: g.rootTask,
			ProjectID:  g.project,
			Target:     g.host,
			Host:       g.host,
			SignalType: SignalHomogeneity,
			Evidence: evidence{
				"body_hash":      g.hash,
				"distinct_ports": len(g.ports),
				"hits":           len(g.targets),
				"ports":          sortedKeys(g.ports)[:min(len(sortedKeys(g.ports)), 12)],
				"plugins":        sortedKeys(g.plugins)[:min(len(sortedKeys(g.plugins)), 8)],
				"sample":         g.snippet,
			}.JSON(),
		}
		if err := insertEventIfNew(store, ev, opts.Lookback); err != nil {
			return err
		}
		log.Printf("[Sentinel] homogeneity signal: tenant=%s host=%s ports=%d hits=%d hash=%s", g.tenant, g.host, len(g.ports), len(g.targets), g.hash[:8])
	}
	return nil
}

// detectSuccessDrop compares a root task's finished-attempt failure ratio in
// the recent window. Failure rate alone is not evidence of an egress ban.
func detectSuccessDrop(ctx context.Context, store *gorm.DB, opts DetectorOptions) error {
	cutoff := time.Now().Add(-opts.SuccessWindow)
	type stat struct {
		TenantID   string
		RootTaskID string
		ProjectID  string
		AgentID    string
		Finished   int64
		Failed     int64
	}
	var stats []stat
	if err := store.Model(&db.SubTask{}).
		Select("root_task_id, tenant_id, project_id, agent_id, COUNT(*) AS finished, SUM(CASE WHEN UPPER(status) IN ('FAILED','TIMEOUT') THEN 1 ELSE 0 END) AS failed").
		Where("finished_at IS NOT NULL AND finished_at > ? AND UPPER(status) IN ?", cutoff, []string{"DONE", "SUCCEEDED", "COMPLETED", "FAILED", "TIMEOUT"}).
		Group("root_task_id, tenant_id, project_id, agent_id").
		Having("COUNT(*) >= 1 AND CAST(SUM(CASE WHEN UPPER(status) IN ('FAILED','TIMEOUT') THEN 1 ELSE 0 END) AS FLOAT) / COUNT(*) >= ?", opts.FailRatio).
		Scan(&stats).Error; err != nil {
		return err
	}
	for _, s := range stats {
		tenantID := normalizeSentinelTenantID(s.TenantID)
		if s.Finished < int64(opts.MinFinished) {
			log.Printf("[Sentinel] success_drop insufficient_samples: finished=%d minimum=%d; no incident", s.Finished, opts.MinFinished)
			continue
		}
		ratio := 0.0
		if s.Finished > 0 {
			ratio = float64(s.Failed) / float64(s.Finished)
		}
		agentID := s.AgentID
		// Look at the actual failures before opening an incident. Compiler,
		// configuration, lifecycle and unknown errors must never imply a ban.
		var failures []db.SubTask
		if err := scopedSentinelTenantFilter(store.WithContext(ctx), tenantID).Select("failure_reason").Where("root_task_id = ? AND project_id = ? AND agent_id = ? AND finished_at > ? AND UPPER(status) IN ?", s.RootTaskID, s.ProjectID, agentID, cutoff, []string{"FAILED", "TIMEOUT"}).Find(&failures).Error; err != nil {
			return err
		}
		classes := map[string]int{}
		for _, failure := range failures {
			classes[classifyAttemptFailure(failure.FailureReason)]++
		}
		direct := classes["http_429"] + classes["explicit_block"]
		network := classes["connection_failure"]
		eligibleFailures := direct + network
		eligibleFinished := s.Finished - s.Failed + int64(eligibleFailures)
		if eligibleFinished < int64(opts.MinFinished) || float64(eligibleFailures)/float64(eligibleFinished) < opts.FailRatio {
			log.Printf("[Sentinel] success_drop insufficient_network_samples: eligible=%d; scanner/lifecycle/unknown excluded", eligibleFinished)
			continue
		}
		// A preceding same-agent/same-task window is corroboration, not a
		// substitute for concrete network evidence in the current window.
		var baseline stat
		if err := store.WithContext(ctx).Model(&db.SubTask{}).
			Select("COUNT(*) AS finished, SUM(CASE WHEN status IN ('Failed','Timeout') THEN 1 ELSE 0 END) AS failed").
			Where("root_task_id = ? AND tenant_id = ? AND project_id = ? AND agent_id = ? AND finished_at > ? AND finished_at <= ? AND status IN ?", s.RootTaskID, s.TenantID, s.ProjectID, agentID, cutoff.Add(-opts.SuccessWindow), cutoff, []string{"DONE", "Succeeded", "Completed", "Failed", "Timeout"}).Scan(&baseline).Error; err != nil {
			return err
		}
		baselineRatio := 0.0
		if baseline.Finished > 0 {
			baselineRatio = float64(baseline.Failed) / float64(baseline.Finished)
		}
		corroborated := direct >= 2 || (network >= 3 && baseline.Finished >= int64(opts.MinFinished) && float64(eligibleFailures)/float64(eligibleFinished)-baselineRatio >= 0.3)
		if agentID == "" || !corroborated {
			log.Printf("[Sentinel] success_drop insufficient_evidence: finished=%d failed=%d direct=%d network=%d baseline=%d; no ban inferred", s.Finished, s.Failed, direct, network, baseline.Finished)
			continue
		}
		ev := db.EgressBanEvent{
			TenantID:   tenantID,
			RootTaskID: s.RootTaskID,
			ProjectID:  s.ProjectID,
			AgentID:    agentID,
			SignalType: SignalSuccessDrop,
			Evidence: evidence{
				"window_minutes":          int(opts.SuccessWindow.Minutes()),
				"finished":                s.Finished,
				"failed":                  s.Failed,
				"failure_ratio":           round2(ratio),
				"suspect_agent":           agentID,
				"eligible_finished":       eligibleFinished,
				"failure_classes":         classes,
				"direct_block_samples":    direct,
				"network_failure_samples": network,
				"baseline_finished":       baseline.Finished,
				"baseline_failure_ratio":  round2(baselineRatio),
				"assessment":              "corroborated_signal_requires_review",
			}.JSON(),
		}
		if err := insertEventIfNew(store, ev, opts.SuccessWindow); err != nil {
			return err
		}
		log.Printf("[Sentinel] success_drop signal: tenant=%s root=%s finished=%d failed=%d agent=%s", tenantID, s.RootTaskID, s.Finished, s.Failed, agentID)
	}
	return nil
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func firstRunes(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > n {
		return string(r[:n])
	}
	return string(r)
}

func round2(f float64) float64 {
	return float64(int(f*100+0.5)) / 100
}

// classifyAttemptFailure deliberately recognizes only explicit evidence. A
// generic timeout, nonzero exit or 403 alone may be a scanner or policy issue.
func classifyAttemptFailure(reason string) string {
	r := strings.ToLower(strings.TrimSpace(reason))
	for _, marker := range []string{"cancel", "stopped", "paused", "heartbeat", "lease", "spot instance", "configuration", "config invalid", "requires a confirmed", "compile", "panic", "budget", "attempt exceeded"} {
		if strings.Contains(r, marker) {
			return "scanner_or_lifecycle"
		}
	}
	for _, marker := range []string{"http 429", "status 429", "status=429", "too many requests"} {
		if strings.Contains(r, marker) {
			return "http_429"
		}
	}
	for _, marker := range []string{"ip banned", "egress blocked", "waf blocked", "ip has been blocked"} {
		if strings.Contains(r, marker) {
			return "explicit_block"
		}
	}
	for _, marker := range []string{"connection refused", "connection reset by peer", "dial tcp", "i/o timeout"} {
		if strings.Contains(r, marker) {
			return "connection_failure"
		}
	}
	return "unknown"
}
