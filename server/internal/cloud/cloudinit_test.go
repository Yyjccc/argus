package cloud

import (
	"strings"
	"testing"
)

func TestCloudInitAgentWorkers(t *testing.T) {
	vars := CloudInitVars{ServerAddr: "127.0.0.1:50051", APIURL: "http://127.0.0.1:8085", AgentID: "cloud-test", TenantID: "default", DownloadURL: "https://example.invalid/agent", Workers: 8}
	script, err := RenderCloudInit("", vars)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, `--workers "8"`) {
		t.Fatalf("explicit worker capacity missing from cloud-init: %s", script)
	}
	vars.Workers = 0
	script, err = RenderCloudInit("", vars)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "--workers") {
		t.Fatalf("automatic capacity must not pin --workers: %s", script)
	}
}
