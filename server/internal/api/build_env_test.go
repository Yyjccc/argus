package api

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveGoBinaryPrefersExplicitAndSearchesCommonDirs(t *testing.T) {
	found := map[string]bool{
		filepath.Join("/opt/custom/go", "go"):    true,
		filepath.Join("/usr/local/go/bin", "go"): true,
	}
	isExec := func(path string) bool { return found[filepath.Clean(path)] }

	got, ok := resolveGoBinary("/usr/bin:/bin", "/home/svc", "", "/opt/custom/go/go", isExec)
	if !ok || got != filepath.Join("/opt/custom/go", "go") {
		t.Fatalf("explicit ARGUS_GO_BIN not used: got=%q ok=%v", got, ok)
	}

	got, ok = resolveGoBinary("/usr/bin:/bin", "/home/svc", "", "", isExec)
	if !ok || got != filepath.Join("/usr/local/go/bin", "go") {
		t.Fatalf("common install path not used: got=%q ok=%v", got, ok)
	}

	if _, ok := resolveGoBinary("/usr/bin:/bin", "/home/svc", "", "", func(string) bool { return false }); ok {
		t.Fatal("expected miss when go is absent")
	}
}

func TestWithBuildCommandEnvPrependsGoDirToNarrowPath(t *testing.T) {
	dir := t.TempDir()
	goPath := filepath.Join(dir, "go")
	perm := os.FileMode(0o755)
	if runtime.GOOS == "windows" {
		goPath += ".exe"
	}
	if err := os.WriteFile(goPath, []byte("#!/bin/sh\n"), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(goPath, perm); err != nil {
		t.Fatal(err)
	}

	env := withBuildCommandEnv([]string{
		"PATH=/usr/bin:/bin",
		"HOME=/no-such-home",
		"ARGUS_GO_BIN=" + goPath,
	})
	path := envValue(env, "PATH")
	if !strings.HasPrefix(path, dir+string(os.PathListSeparator)) && !strings.HasPrefix(path, dir) {
		t.Fatalf("PATH was not prepended with go dir: %q", path)
	}
	if !strings.Contains(path, "/usr/bin") {
		t.Fatalf("original PATH entries were lost: %q", path)
	}
}

func TestWithBuildCommandEnvRewritesBlockedGoProxyDefaults(t *testing.T) {
	env := withBuildCommandEnv([]string{
		"PATH=/usr/bin:/bin",
		"HOME=/no-such-home",
	})
	if got := envValue(env, "GOPROXY"); got != defaultChinaGoProxy {
		t.Fatalf("GOPROXY=%q, want %q", got, defaultChinaGoProxy)
	}
	if got := envValue(env, "GOSUMDB"); got != defaultChinaGoSumDB {
		t.Fatalf("GOSUMDB=%q, want %q", got, defaultChinaGoSumDB)
	}

	env = withBuildCommandEnv([]string{
		"PATH=/usr/bin:/bin",
		"GOPROXY=https://proxy.golang.org,direct",
		"GOSUMDB=sum.golang.org",
	})
	if got := envValue(env, "GOPROXY"); got != defaultChinaGoProxy {
		t.Fatalf("default GOPROXY not rewritten: %q", got)
	}
	if got := envValue(env, "GOSUMDB"); got != defaultChinaGoSumDB {
		t.Fatalf("default GOSUMDB not rewritten: %q", got)
	}

	env = withBuildCommandEnv([]string{
		"PATH=/usr/bin:/bin",
		"GOPROXY=https://example.proxy.local,direct",
		"GOSUMDB=sum.example.local",
	})
	if got := envValue(env, "GOPROXY"); got != "https://example.proxy.local,direct" {
		t.Fatalf("custom GOPROXY was overwritten: %q", got)
	}
	if got := envValue(env, "GOSUMDB"); got != "sum.example.local" {
		t.Fatalf("custom GOSUMDB was overwritten: %q", got)
	}
}
