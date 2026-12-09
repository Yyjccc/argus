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

func TestSuccessDropRequiresSamplesAndEvidence(t *testing.T) {
	for _, tc := range []struct {
		name             string
		failed, finished int
		reason           string
		want             int64
	}{
		{"reported_2_of_3", 2, 3, "", 0},
		{"small_explicit_429", 2, 3, "HTTP 429 Too Many Requests", 0},
		{"unknown_failures", 8, 10, "", 0},
		{"compiler_failures", 8, 10, "compile: invalid configuration", 0},
		{"heartbeat_expired", 8, 10, "Agent heartbeat expired during execution", 0},
		{"http_probe_budget", 8, 10, "target HTTP budget exhausted", 0},
		{"cancelled_with_block_word", 8, 10, "cancelled after HTTP 429", 0},
		{"network_no_baseline", 8, 10, "dial tcp: connection reset by peer", 0},
		{"explicit_429", 8, 10, "HTTP 429 Too Many Requests", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := sentinelTestDB(t)
			now := time.Now()
			for i := 0; i < tc.finished; i++ {
				status := "Succeeded"
				reason := ""
				if i < tc.failed {
					status = "Failed"
					reason = tc.reason
				}
				sub := db.SubTask{ID: fmt.Sprintf("sub-%d", i), TenantID: "default", ProjectID: "p1", RootTaskID: "root", AgentID: "agent", Status: status, FailureReason: reason, FinishedAt: &now}
				if err := store.Create(&sub).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
				t.Fatal(err)
			}
			var n int64
			store.Model(&db.EgressBanEvent{}).Count(&n)
			if n != tc.want {
				t.Fatalf("got %d incidents, want %d", n, tc.want)
			}
		})
	}
}

func TestAIReviewPrecedesRulesAndFailureKeepsAssets(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	seedSentinelAIConfig(t, store)
	for _, port := range []string{"8400", "8443", "8500", "8600"} {
		seedWebAssetAt(t, store, "default", "p1", "root-1", "https://app.example.test:"+port, "same-error")
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatal(err)
	}
	var ev db.EgressBanEvent
	store.First(&ev)
	if ev.Classification != ClassPending || !strings.Contains(ev.ActionReason, "AI priority") {
		t.Fatalf("AI was preempted by rules: %+v", ev)
	}
	chat := &fakeSentinelChat{err: errors.New("offline")}
	if n, err := Decide(context.Background(), store, chat, 10); err != nil || n != 0 || chat.calls != 1 {
		t.Fatalf("AI retry: %d %v calls=%d", n, err, chat.calls)
	}
	store.First(&ev, ev.ID)
	if ev.Classification != ClassPending || !strings.Contains(ev.ActionReason, "AI unavailable") {
		t.Fatalf("missing safe degradation: %+v", ev)
	}
	if err := RunExecuteTick(context.Background(), store, nil, false); err != nil {
		t.Fatal(err)
	}
	var n int64
	store.Model(&db.Asset{}).Where("coalesce(taint_status, '') <> ''").Count(&n)
	if n != 0 {
		t.Fatal("model outage changed raw results")
	}
}

func TestAIErrorPageCannotBecomeDuplicateSite(t *testing.T) {
	store := sentinelTestDB(t)
	seedActiveRoot(t, store, "root-1")
	seedSentinelAIConfig(t, store)
	for _, port := range []string{"8400", "8443"} {
		seedWebAssetAt(t, store, "default", "p1", "root-1", "https://app.example.test:"+port, "same-error")
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatal(err)
	}
	chat := &fakeSentinelChat{raw: `{"classification":"duplicate_web","action":"quarantine_assets","confidence":1,"reason":"same certificate and error page","canonical_target":"https://app.example.test:8400"}`}
	if n, err := Decide(context.Background(), store, chat, 10); err != nil || n != 1 {
		t.Fatalf("decide %d %v", n, err)
	}
	var ev db.EgressBanEvent
	store.First(&ev)
	if ev.Classification == ClassDuplicateWeb || ev.RecommendedAction != ActionNone {
		t.Fatalf("AI assertion bypassed evidence: %+v", ev)
	}
}

func TestAICorroboratedAliasesAggregateAcrossTasksAndNodes(t *testing.T) {
	store := sentinelTestDB(t)
	seedSentinelAIConfig(t, store)
	for i, host := range []string{"a.example.test", "b.example.test"} {
		root := fmt.Sprintf("root-%d", i)
		seedActiveRoot(t, store, root)
		store.Model(&db.SubTask{}).Where("root_task_id = ?", root).Update("agent_id", fmt.Sprintf("agent-%d", i))
		target := "https://" + host
		seedWebAssetAt(t, store, "default", "p1", root, target, "app-body")
		tags := `{"web":{"status":"200","title":"Business application","body_sha256":"app-body","cert_sha256":"app-cert","body_preview":"business workflow"},"finger":["BusinessApp"]}`
		store.Model(&db.Asset{}).Where("target = ?", target).Updates(map[string]interface{}{"tags": tags, "source": "192.0.2.10:443"})
	}
	if err := RunDetectTick(context.Background(), store, DetectorOptions{}); err != nil {
		t.Fatal(err)
	}
	chat := &fakeSentinelChat{raw: `{"classification":"duplicate_web","action":"quarantine_assets","confidence":0.98,"reason":"matching successful application body and TLS evidence","canonical_target":"https://a.example.test"}`}
	if n, err := Decide(context.Background(), store, chat, 10); err != nil || n != 1 || chat.calls != 1 {
		t.Fatalf("decide %d %v calls=%d", n, err, chat.calls)
	}
	if err := RunExecuteTick(context.Background(), store, nil, false); err != nil {
		t.Fatal(err)
	}
	var total, duplicates int64
	store.Model(&db.Asset{}).Count(&total)
	store.Model(&db.Asset{}).Where("taint_status = ?", TaintDuplicateWeb).Count(&duplicates)
	if total != 2 || duplicates != 1 {
		t.Fatalf("raw=%d aggregated aliases=%d", total, duplicates)
	}
}

func TestSuccessDropDoesNotPoolAgents(t *testing.T) {
	store := sentinelTestDB(t)
	now := time.Now()
	for i := 0; i < 12; i++ {
		sub := db.SubTask{ID: fmt.Sprintf("a-%d", i), TenantID: "default", ProjectID: "p1", RootTaskID: "root", AgentID: fmt.Sprintf("node-%d", i/3), Status: "Failed", FailureReason: "HTTP 429", FinishedAt: &now}
		if err := store.Create(&sub).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatal(err)
	}
	var n int64
	store.Model(&db.EgressBanEvent{}).Count(&n)
	if n != 0 {
		t.Fatal("unrelated agent samples were pooled into a ban")
	}
}

func TestConnectionFailureNeedsComparableBaseline(t *testing.T) {
	for _, withBaseline := range []bool{false, true} {
		t.Run(fmt.Sprint(withBaseline), func(t *testing.T) {
			store := sentinelTestDB(t)
			now := time.Now()
			before := now.Add(-7 * time.Minute)
			for i := 0; i < 10; i++ {
				status, reason := "Succeeded", ""
				if i < 8 {
					status, reason = "Failed", "dial tcp: connection reset by peer"
				}
				row := db.SubTask{ID: fmt.Sprintf("new-%d", i), TenantID: "default", ProjectID: "p1", RootTaskID: "root", AgentID: "agent", Status: status, FailureReason: reason, FinishedAt: &now}
				if err := store.Create(&row).Error; err != nil {
					t.Fatal(err)
				}
				if withBaseline {
					old := db.SubTask{ID: fmt.Sprintf("old-%d", i), TenantID: "default", ProjectID: "p1", RootTaskID: "root", AgentID: "agent", Status: "Succeeded", FinishedAt: &before}
					if err := store.Create(&old).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
				t.Fatal(err)
			}
			var n int64
			store.Model(&db.EgressBanEvent{}).Count(&n)
			want := int64(0)
			if withBaseline {
				want = 1
			}
			if n != want {
				t.Fatalf("events=%d want %d", n, want)
			}
		})
	}
}

func TestModelCannotSelectOutsideCanonicalTarget(t *testing.T) {
	ev := db.EgressBanEvent{Evidence: `{"duplicate_corroborated":true,"candidate_targets":["https://a.example.test","https://b.example.test"]}`}
	if !eventSupportsDuplicate(&ev) || !eventHasCandidate(&ev, "https://a.example.test") || eventHasCandidate(&ev, "https://outside.example.test") {
		t.Fatal("invalid candidate membership guard")
	}
}

// Distilled offline window from sanitized ECS event 54. The real failures
// were heartbeat expiry, not HTTP denial; the successful attempt used DONE.
func TestObservedHeartbeatWindowIsNotAnEgressIncident(t *testing.T) {
	store := sentinelTestDB(t)
	now := time.Now()
	for i, status := range []string{"Failed", "Failed", "DONE"} {
		agent, reason := "node-a", "Agent heartbeat expired during execution"
		if status == "DONE" {
			agent, reason = "node-b", ""
		}
		row := db.SubTask{ID: fmt.Sprintf("observed-%d", i), TenantID: "default", ProjectID: "p1", RootTaskID: "root", AgentID: agent, Status: status, FailureReason: reason, FinishedAt: &now}
		if err := store.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if classifyAttemptFailure("Agent heartbeat expired during execution") != "scanner_or_lifecycle" || classifyAttemptFailure("target HTTP budget exhausted") != "scanner_or_lifecycle" {
		t.Fatal("operational failures were mistaken for network blocking")
	}
	if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatal(err)
	}
	var n int64
	store.Model(&db.EgressBanEvent{}).Count(&n)
	if n != 0 {
		t.Fatal("heartbeat failure created a ban alert")
	}
}

func TestDONECountsAsSuccessInObservedSchema(t *testing.T) {
	store := sentinelTestDB(t)
	now := time.Now()
	for i := 0; i < 10; i++ {
		status, reason := "DONE", ""
		if i < 8 {
			status, reason = "Failed", "HTTP 429 Too Many Requests"
		}
		row := db.SubTask{ID: fmt.Sprintf("done-%d", i), TenantID: "default", ProjectID: "p1", RootTaskID: "root", AgentID: "node", Status: status, FailureReason: reason, FinishedAt: &now}
		if err := store.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := detectSuccessDrop(context.Background(), store, DetectorOptions{}.withDefaults()); err != nil {
		t.Fatal(err)
	}
	var n int64
	store.Model(&db.EgressBanEvent{}).Count(&n)
	if n != 1 {
		t.Fatal("DONE successes were omitted from sample denominator")
	}
}

func TestDNAndObservationHashesAreNotSiteProof(t *testing.T) {
	row := webAssetEvidence{TenantID: "default", ProjectID: "p1", Target: "https://a.example.test:443", Tags: `{"web":{"status":"200","title":"shared title","cert_subject_hash":"same-dn-text-hash"},"content_hash":"observation-hash","evidence_hash":"observation-evidence-hash","finger":["DigiCert-Cert"]}`}
	if parseWebAssetEvidence(&row, nil) {
		t.Fatal("DN text/observation hashes were treated as actual body/certificate proof")
	}
}
