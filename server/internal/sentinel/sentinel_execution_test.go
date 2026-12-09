package sentinel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TokEat/argus/server/internal/db"
)

func TestExecuteRescanWaitsForRunningAttempt(t *testing.T) {
	store := sentinelTestDB(t)
	sub, ev := seedRescanFixture(t, store)
	if err := store.Model(&db.SubTask{}).Where("id = ?", sub.ID).Updates(map[string]interface{}{"status": "Running", "finished_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	for _, n := range []db.Node{
		{AgentID: "agent-bad", TenantID: "default", Status: "Alive", RunningTasks: 1},
		{AgentID: "agent-good", TenantID: "default", Status: "Alive"},
		{AgentID: "agent-other-tenant", TenantID: "other", Status: "Alive"},
	} {
		if err := store.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
	}
	pusher := &fakePusher{}
	ex := &Executor{DB: store, Pusher: pusher, Opts: ExecutorOptions{AutoExecute: true}}
	if _, err := ex.ExecuteByID(context.Background(), ev.ID, "admin-1", ""); err != nil {
		t.Fatal(err)
	}
	var old db.SubTask
	if err := store.Where("id = ?", sub.ID).First(&old).Error; err != nil {
		t.Fatal(err)
	}
	if old.Status != "Running" {
		t.Fatalf("source status = %s, want Running", old.Status)
	}
	var replacements int64
	if err := store.Model(&db.SubTask{}).Where("trigger = ?", TriggerEgressBanRecovery).Count(&replacements).Error; err != nil {
		t.Fatal(err)
	}
	if replacements != 0 || len(pusher.pushes) != 0 {
		t.Fatalf("running attempt was replaced: replacements=%d pushes=%d", replacements, len(pusher.pushes))
	}
}

func TestExecuteRescanNoCleanAgentFallsBackToBackoff(t *testing.T) {
	store := sentinelTestDB(t)
	_, ev := seedRescanFixture(t, store)
	// Only the banned agent exists.
	if err := store.Create(&db.Node{AgentID: "agent-bad", TenantID: "default", Status: "Alive"}).Error; err != nil {
		t.Fatal(err)
	}
	ex := &Executor{DB: store, Pusher: &fakePusher{}, Opts: ExecutorOptions{AutoExecute: true}}
	updated, err := ex.ExecuteByID(context.Background(), ev.ID, "admin-1", "")
	if err != nil {
		t.Fatalf("execute by id: %v", err)
	}
	if updated.Status != EventExecuted {
		t.Fatalf("fallback should still close the event, got %s", updated.Status)
	}
	if !strings.Contains(updated.ActionReason, "no clean egress") {
		t.Fatalf("fallback note missing, reason=%q", updated.ActionReason)
	}
	var ban db.NodeBan
	if err := store.Where("target = ? AND agent_id = ?", "10.0.0.1", "agent-bad").First(&ban).Error; err != nil {
		t.Fatalf("fallback must still record ban memory: %v", err)
	}
	var newAttempts int64
	store.Model(&db.SubTask{}).Where("trigger = ?", TriggerEgressBanRecovery).Count(&newAttempts)
	if newAttempts != 0 {
		t.Fatalf("no rescan attempt without a clean egress, got %d", newAttempts)
	}
}

func TestExecuteFlagFindingsTaintsVulns(t *testing.T) {
	store := sentinelTestDB(t)
	// Host-scoped + one unrelated vuln that must stay clean.
	seedVulnAt(t, store, "root-1", "10.0.0.1:80", "p1", "body")
	seedVulnAt(t, store, "root-1", "10.0.0.1:443", "p2", "body")
	seedVulnAt(t, store, "root-1", "10.0.0.2:80", "p3", "body")
	ev := db.EgressBanEvent{
		TenantID: "default", RootTaskID: "root-1", Target: "10.0.0.1", Host: "10.0.0.1",
		AgentID: "agent-bad", SignalType: SignalHomogeneity, Classification: ClassWAFChallenge,
		RecommendedAction: ActionFlagFindings, Status: EventOpen,
	}
	if err := store.Create(&ev).Error; err != nil {
		t.Fatal(err)
	}
	if err := RunExecuteTick(context.Background(), store, nil, false); err != nil {
		t.Fatalf("execute tick: %v", err)
	}
	var tainted, clean db.Vulnerability
	if err := store.Where("target = ?", "10.0.0.1:80").First(&tainted).Error; err != nil {
		t.Fatal(err)
	}
	if tainted.TaintStatus != TaintSuspectWAF || tainted.TaintReason == "" {
		t.Fatalf("vuln should be tainted suspect_waf: %+v", tainted)
	}
	if err := store.Where("target = ?", "10.0.0.2:80").First(&clean).Error; err != nil {
		t.Fatal(err)
	}
	if clean.TaintStatus != "" {
		t.Fatalf("unrelated host must stay clean, got %q", clean.TaintStatus)
	}
	if got := reloadEvent(t, store, ev.ID).Status; got != EventExecuted {
		t.Fatalf("flag_findings event should be executed, got %s", got)
	}
	var audits int64
	store.Model(&db.TaskAudit{}).Where("action = ? AND root_task_id = ?", "sentinel_flag_findings", "root-1").Count(&audits)
	if audits != 1 {
		t.Fatalf("expected 1 flag_findings audit, got %d", audits)
	}
}

func TestExecuteAutoDismissesScannerBugAndFalsePositive(t *testing.T) {
	for _, class := range []string{ClassScannerBug, ClassFalsePositive, ClassTargetDown} {
		store := sentinelTestDB(t)
		ev := db.EgressBanEvent{
			TenantID: "default", RootTaskID: "root-1", Target: "10.0.0.1", SignalType: SignalSuccessDrop,
			Classification: class, RecommendedAction: ActionBackoff, Status: EventOpen,
		}
		if err := store.Create(&ev).Error; err != nil {
			t.Fatal(err)
		}
		if err := RunExecuteTick(context.Background(), store, nil, false); err != nil {
			t.Fatalf("execute tick: %v", err)
		}
		if got := reloadEvent(t, store, ev.ID).Status; got != EventExecuted {
			t.Fatalf("class=%s should auto-dismiss to executed, got %s", class, got)
		}
		var bans int64
		store.Model(&db.NodeBan{}).Count(&bans)
		if bans != 0 {
			t.Fatalf("class=%s must not record a ban, got %d", class, bans)
		}
	}
}

func TestExecuteByIDRejectsAlreadyExecuted(t *testing.T) {
	store := sentinelTestDB(t)
	ev := db.EgressBanEvent{
		TenantID: "default", RootTaskID: "root-1", Target: "10.0.0.1", Host: "10.0.0.1",
		AgentID: "agent-bad", SignalType: SignalSuccessDrop, Classification: ClassBanned,
		RecommendedAction: ActionBackoff, Status: EventOpen,
	}
	if err := store.Create(&ev).Error; err != nil {
		t.Fatal(err)
	}
	ex := &Executor{DB: store}
	if _, err := ex.ExecuteByID(context.Background(), ev.ID, "admin-1", ""); err != nil {
		t.Fatalf("first execute: %v", err)
	}
	if _, err := ex.ExecuteByID(context.Background(), ev.ID, "admin-1", ""); !errors.Is(err, ErrEventNotActionable) {
		t.Fatalf("second execute should be ErrEventNotActionable, got %v", err)
	}
}

func TestLoadEnabledAndAutoExecuteDefaults(t *testing.T) {
	store := sentinelTestDB(t)
	if !LoadEnabled(store) {
		t.Fatal("sentinel enabled should default true")
	}
	if LoadAutoExecute(store) {
		t.Fatal("auto_execute should default false")
	}
	now := time.Now()
	if err := store.Save(&db.SystemConfig{Key: ConfigKeyEnabled, Value: "false", UpdatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	if LoadEnabled(store) {
		t.Fatal("sentinel enabled should honor config=false")
	}
}

func TestDetectSuccessDropPreservesTenantAndUppercaseStatusesAndPickCleanAgentIsolatesTenant(t *testing.T) {
	store := sentinelTestDB(t)
	now := time.Now()
	if err := store.Create(&db.RootTask{ID: "root-tenant-x", TenantID: "tenant-x", ProjectID: "px", Status: "RUNNING"}).Error; err != nil {
		t.Fatal(err)
	}
	for i, st := range []string{"FAILED", "FAILED", "FAILED", "FAILED", "FAILED", "FAILED", "TIMEOUT", "TIMEOUT", "DONE", "DONE"} {
		if err := store.Create(&db.SubTask{
			ID: fmt.Sprintf("tx-sub-%d", i), TenantID: "tenant-x", ProjectID: "px", RootTaskID: "root-tenant-x",
			Status: st, AgentID: "agent-banned-x", ChunkTargets: `["198.51.100.8"]`, MaxRetry: 3, FinishedAt: &now,
			FailureReason: "HTTP 429: too many requests",
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatalf("detectSuccessDrop: %v", err)
	}
	var ev db.EgressBanEvent
	if err := store.Where("root_task_id = ?", "root-tenant-x").First(&ev).Error; err != nil {
		t.Fatalf("expected success_drop event for uppercase statuses: %v", err)
	}
	if ev.TenantID != "tenant-x" || ev.AgentID != "agent-banned-x" {
		t.Fatalf("expected tenant-x event attributed to agent-banned-x, got %+v", ev)
	}

	// Foreign tenant alive node must never be picked for tenant-x rescan.
	if err := store.Create(&db.Node{AgentID: "agent-other-tenant", TenantID: "tenant-y", Status: "Alive"}).Error; err != nil {
		t.Fatal(err)
	}
	ex := &Executor{DB: store}
	if _, err := ex.pickCleanAgent(&ev); err == nil {
		t.Fatal("expected pickCleanAgent to reject foreign-tenant node")
	}
	if err := store.Create(&db.Node{AgentID: "agent-clean-x", TenantID: "tenant-x", Status: "Alive"}).Error; err != nil {
		t.Fatal(err)
	}
	gotAgent, err := ex.pickCleanAgent(&ev)
	if err != nil || gotAgent != "agent-clean-x" {
		t.Fatalf("pickCleanAgent = %q, %v; want agent-clean-x", gotAgent, err)
	}
	ev.Host = "198.51.100.8"
	foundSub, err := ex.findRescanSubTask(&ev)
	if err != nil || foundSub.TenantID != "tenant-x" {
		t.Fatalf("findRescanSubTask with DONE/FAILED uppercase statuses = %+v, %v", foundSub, err)
	}
}
