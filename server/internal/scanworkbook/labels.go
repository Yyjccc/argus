package scanworkbook

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func SeverityLabel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "严重":
		return "严重"
	case "high", "高危":
		return "高危"
	case "medium", "中危":
		return "中危"
	case "low", "低危":
		return "低危"
	case "info", "information", "informational", "信息":
		return "信息"
	default:
		return strings.TrimSpace(severity)
	}
}

func SeverityValue(label string) string {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "严重", "critical":
		return "critical"
	case "高危", "high":
		return "high"
	case "中危", "medium":
		return "medium"
	case "低危", "low":
		return "low"
	case "信息", "info", "information", "informational":
		return "info"
	default:
		if v := strings.TrimSpace(label); v != "" {
			return strings.ToLower(v)
		}
		return "info"
	}
}

func ReviewLabel(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "confirmed", "verified", "closed", "已确认":
		return ReviewConfirmed
	case "ignored", "false_positive", "已忽略":
		return ReviewIgnored
	default:
		return ReviewPending
	}
}

func ReviewStatus(label string) string {
	switch strings.TrimSpace(label) {
	case ReviewConfirmed:
		return "confirmed"
	case ReviewIgnored:
		return "ignored"
	default:
		return "open"
	}
}

func ResultKindFromProtocol(protocol string) string {
	switch strings.TrimSpace(protocol) {
	case "Web", "Domain-Bind":
		return ResultKindWeb
	case "ProtocolCheck":
		return ResultKindProtocol
	default:
		return ResultKindPort
	}
}

func ProtocolFromResultKind(kind string) string {
	switch strings.TrimSpace(kind) {
	case ResultKindWeb:
		return "Web"
	case ResultKindProtocol:
		return "ProtocolCheck"
	default:
		return "PortScan"
	}
}

func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func ParseTime(v string) time.Time {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func ParsePort(v string) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 {
		return 0
	}
	return n
}

func FormatPort(port int) string {
	if port <= 0 {
		return ""
	}
	return strconv.Itoa(port)
}

// ParseHostPort 从访问地址和主机列抽出主机、端口与 URL。
func ParseHostPort(address, hostCol string, port int) (host string, gotPort int, assetURL string) {
	address = strings.TrimSpace(address)
	hostCol = strings.TrimSpace(hostCol)
	gotPort = port
	if strings.Contains(address, "://") {
		assetURL = address
		if u, err := url.Parse(address); err == nil {
			h, p := hostOf(u.Host)
			if hostCol == "" {
				host = h
			} else {
				host = hostCol
			}
			if gotPort == 0 {
				gotPort = p
			}
			if gotPort == 0 {
				switch strings.ToLower(u.Scheme) {
				case "https":
					gotPort = 443
				case "http":
					gotPort = 80
				}
			}
			return host, gotPort, assetURL
		}
	}
	host = hostCol
	if host == "" {
		host, p := splitHostPort(address)
		if gotPort == 0 {
			gotPort = p
		}
		return host, gotPort, ""
	}
	if gotPort == 0 {
		_, p := splitHostPort(address)
		gotPort = p
	}
	return host, gotPort, ""
}

func hostOf(hostport string) (string, int) {
	return splitHostPort(hostport)
}

func splitHostPort(v string) (string, int) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", 0
	}
	if host, port, err := net.SplitHostPort(v); err == nil {
		return host, ParsePort(port)
	}
	// 纯 IPv6 无端口。
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(v, "["), "]"), 0
	}
	return v, 0
}

// NormalizeHostPort 把 URL 或 host:port 收成 "host:port"，用于资产与指纹对齐。
func NormalizeHostPort(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	host, port := "", 0
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			host, port = hostOf(u.Host)
			if port == 0 {
				switch strings.ToLower(u.Scheme) {
				case "https":
					port = 443
				case "http":
					port = 80
				}
			}
		}
	} else {
		host, port = splitHostPort(v)
	}
	if host == "" {
		return v
	}
	if port > 0 {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return host
}

func GuessTargetType(target string) string {
	target = strings.TrimSpace(target)
	if strings.Contains(target, "://") {
		return "URL"
	}
	if host, port := splitHostPort(target); port > 0 {
		if ip := net.ParseIP(host); ip != nil {
			return "IP:端口"
		}
		return "URL"
	}
	if ip := net.ParseIP(target); ip != nil {
		return "IP"
	}
	return "URL"
}

func EncodeReference(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "[]"
	}
	if json.Valid([]byte(raw)) && strings.HasPrefix(strings.TrimSpace(raw), "[") {
		return raw
	}
	b, err := json.Marshal([]string{raw})
	if err != nil {
		return "[]"
	}
	return string(b)
}

func DecodeReference(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var items []string
	if err := json.Unmarshal([]byte(raw), &items); err == nil {
		return strings.Join(filterNonEmpty(items), " ")
	}
	return raw
}

func filterNonEmpty(items []string) []string {
	out := items[:0]
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func JoinFingerprintNames(names []string) string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return strings.Join(out, "\n")
}

func ProjectNameFromTitle(title string) string {
	title = strings.TrimSpace(title)
	title = strings.TrimSuffix(title, "资产扫描结果")
	title = strings.TrimSpace(title)
	if title == "" {
		return "导入的扫描结果"
	}
	return title
}

func TitleFromProjectName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "资产扫描结果"
	}
	if strings.HasSuffix(name, "资产扫描结果") {
		return name
	}
	return name + "资产扫描结果"
}
