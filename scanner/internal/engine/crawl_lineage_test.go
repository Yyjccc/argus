package engine

import (
	"github.com/TokEat/argus/scanner/structs"
	"testing"
)

func TestCrawlFollowupContinuesApprovedParent(t *testing.T) {
	ctx := newLineageTestContext()
	ctx.Config.InputLineageParents = map[string]string{"https://www.example.com:8443": "www.example.com:8443"}
	msg := structs.OutputMessage{Type: "Web", URI: "https://www.example.com:8443/login"}
	// Must beat the normal resolved-IP parent, before and after recording.
	if got := LineageSourceFor(ctx, msg); got != "www.example.com:8443" {
		t.Fatalf("fallback parent=%q", got)
	}
	RecordLineageParent(ctx, msg)
	if got := LineageSourceFor(ctx, msg); got != "www.example.com:8443" {
		t.Fatalf("recorded parent=%q", got)
	}
	corrected := structs.OutputMessage{Type: "Web", URI: "http://www.example.com:9443/new"}
	RecordLineageParent(ctx, corrected)
	if got := LineageSourceFor(ctx, corrected); got != "www.example.com:8443" {
		t.Fatalf("corrected result detached: %q", got)
	}
	other := structs.OutputMessage{Type: "Web", URI: "https://unrelated.example.com:443/"}
	if got := LineageSourceFor(ctx, other); got == "www.example.com:8443" {
		t.Fatal("followup lineage leaked across targets")
	}
}
