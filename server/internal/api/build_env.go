package api

import (
	"os"
	"path/filepath"
	"strings"
)

// commonGoBinDirs 是服务进程 PATH 经常漏掉的 Go 安装目录。
// systemd 启动的 argus-server 通常只有 /usr/bin:/bin，登录 shell 里的 go 不在其中。
func commonGoBinDirs(home, goroot string) []string {
	dirs := make([]string, 0, 8)
	if strings.TrimSpace(goroot) != "" {
		dirs = append(dirs, filepath.Join(goroot, "bin"))
	}
	if strings.TrimSpace(home) != "" {
		dirs = append(dirs,
			filepath.Join(home, "go", "bin"),
			filepath.Join(home, ".local", "go", "bin"),
			filepath.Join(home, "sdk", "go", "bin"),
		)
	}
	return append(dirs,
		"/usr/local/go/bin",
		"/usr/lib/go/bin",
		"/usr/lib/golang/bin",
		"/opt/go/bin",
		"/usr/local/bin",
	)
}

func fileIsExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

func pathContainsDir(pathEnv, dir string) bool {
	dir = filepath.Clean(dir)
	for _, item := range filepath.SplitList(pathEnv) {
		if filepath.Clean(item) == dir {
			return true
		}
	}
	return false
}

func envValue(env []string, key string) string {
	prefix := key + "="
	value := ""
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			value = strings.TrimPrefix(item, prefix)
		}
	}
	return value
}

func replaceEnvValue(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	found := false
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			if !found {
				out = append(out, prefix+value)
				found = true
			}
			continue
		}
		out = append(out, item)
	}
	if !found {
		out = append(out, prefix+value)
	}
	return out
}

// resolveGoBinary 在 PATH、GOROOT、常见安装路径和 ARGUS_GO_BIN 中查找 go。
func resolveGoBinary(pathEnv, home, goroot, explicit string, isExec func(string) bool) (string, bool) {
	if isExec == nil {
		isExec = fileIsExecutable
	}
	if explicit != "" && isExec(explicit) {
		return explicit, true
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, "go")
		if isExec(candidate) {
			return candidate, true
		}
	}
	for _, dir := range commonGoBinDirs(home, goroot) {
		candidate := filepath.Join(dir, "go")
		if isExec(candidate) {
			return candidate, true
		}
	}
	return "", false
}

const (
	defaultChinaGoProxy = "https://goproxy.cn,direct"
	defaultChinaGoSumDB = "sum.golang.google.cn"
)

func needsChinaGoProxy(proxy string) bool {
	proxy = strings.TrimSpace(proxy)
	return proxy == "" || proxy == "https://proxy.golang.org,direct" || proxy == "https://proxy.golang.org"
}

func needsChinaGoSumDB(sumdb string) bool {
	sumdb = strings.TrimSpace(sumdb)
	return sumdb == "" || sumdb == "sum.golang.org"
}

// withBuildCommandEnv 为平台构建补全 PATH，并在仍使用官方默认代理/校验库时
// 换成国内可到达的 GOPROXY 与 GOSUMDB，避免拉依赖后卡在 sum.golang.org。
func withBuildCommandEnv(base []string) []string {
	if base == nil {
		base = os.Environ()
	}
	path := envValue(base, "PATH")
	home := envValue(base, "HOME")
	goroot := envValue(base, "GOROOT")
	explicit := envValue(base, "ARGUS_GO_BIN")
	if goBin, ok := resolveGoBinary(path, home, goroot, explicit, fileIsExecutable); ok {
		dir := filepath.Dir(goBin)
		if !pathContainsDir(path, dir) {
			if path == "" {
				path = dir
			} else {
				path = dir + string(os.PathListSeparator) + path
			}
		}
	}
	out := replaceEnvValue(base, "PATH", path)
	if needsChinaGoProxy(envValue(out, "GOPROXY")) {
		out = replaceEnvValue(out, "GOPROXY", defaultChinaGoProxy)
	}
	if needsChinaGoSumDB(envValue(out, "GOSUMDB")) {
		out = replaceEnvValue(out, "GOSUMDB", defaultChinaGoSumDB)
	}
	return out
}
