package db

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TokEat/argus/shared/proto/go/targetutil"
)

// taskOwnerEntry 缓存任务归属信息
type taskOwnerEntry struct {
	ProjectID  string
	TenantID   string
	RootTaskID string
}

// taskOwnerLRU 有界 LRU 缓存，防止长期运行内存膨胀
type taskOwnerLRU struct {
	mu      sync.Mutex
	items   map[string]*taskOwnerEntry
	order   []string // 插入顺序，用于淘汰
	maxSize int
}

func newTaskOwnerLRU(maxSize int) *taskOwnerLRU {
	return &taskOwnerLRU{
		items:   make(map[string]*taskOwnerEntry, maxSize),
		order:   make([]string, 0, maxSize),
		maxSize: maxSize,
	}
}

func (c *taskOwnerLRU) Load(key string) (*taskOwnerEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.items[key]
	return entry, ok
}

func (c *taskOwnerLRU) Store(key string, entry *taskOwnerEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.items[key]; exists {
		c.items[key] = entry
		return
	}
	// 淘汰最旧的条目
	if len(c.order) >= c.maxSize {
		evictKey := c.order[0]
		c.order = c.order[1:]
		delete(c.items, evictKey)
	}
	c.items[key] = entry
	c.order = append(c.order, key)
}

// taskOwnerCache 有界 LRU：最多缓存 10000 个 taskID 映射
var taskOwnerCache = newTaskOwnerLRU(10000)

// normalizeTarget 将各种格式的 target 归一化为统一格式，
// 确保同一主机在 assets / fingerprint_hits / vulnerabilities 三表中的 target 值一致。
//
// 规则：
//   - 纯 IP → 保持原样: "192.168.1.1"
//   - IP:Port → 保持原样: "192.168.1.1:80"
//   - URL → 提取为 scheme://host:port（保留 scheme 和端口）: "https://example.com:443"
//   - 域名 → 保持原样: "example.com"
func normalizeTarget(raw string) string {
	return targetutil.NormalizeTarget(raw)
}

// ResultTargetKey 把扫描结果 target 归一成三表关联用的同一把键。
func ResultTargetKey(raw string) string {
	return normalizeTarget(raw)
}

// extractHostAndPort 从归一化 target 解析主机与端口，供 vulnerabilities 的
// host/port 列过滤。scheme:// 走 url.Parse 取 Hostname+Port（http/https 无显式
// 端口补 80/443）；host:port 走 net.SplitHostPort；裸 host 返回 (host,0)；
// 解析不出主机返回 ("",0)。
func extractHostAndPort(target string) (string, int) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", 0
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || u.Hostname() == "" {
			return "", 0
		}
		port := 0
		if p := u.Port(); p != "" {
			if pv, err := strconv.Atoi(p); err == nil {
				port = pv
			}
		} else if port = schemeDefaultPort(u.Scheme); port < 0 {
			port = 0
		}
		return u.Hostname(), port
	}
	if host, portStr, err := net.SplitHostPort(target); err == nil {
		port := 0
		if pv, err := strconv.Atoi(portStr); err == nil {
			port = pv
		}
		return strings.TrimSpace(host), port
	}
	// 裸 host / IP（无端口）。带单冒号的非端口形态（如 IPv6）回落到整体清洗。
	if host := net.ParseIP(target); host != nil {
		return target, 0
	}
	return strings.TrimSpace(target), 0
}

// schemeDefaultPort 返回 scheme 的默认端口；未知 scheme 返回 -1。
func schemeDefaultPort(scheme string) int {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	}
	return -1
}

// nucleiPacketPair 是 nuclei ResultEvent.Packet 中的单步请求/响应对。
type nucleiPacketPair struct {
	Request  string
	Response string
}

// parseNucleiPacket 解析 ResultEvent JSON 的 packet 字段。nuclei 把多发包
// 模板的完整步骤编码为 map[int]RequestResponsePair，JSON 序列化为
// {"0":{"Request":...,"Response":...},"1":{...},...}。这里按步骤序号升序返回；
// packet 缺失或为空时返回 nil。
func parseNucleiPacket(event map[string]interface{}) []nucleiPacketPair {
	raw, ok := event["packet"].(map[string]interface{})
	if !ok || len(raw) == 0 {
		return nil
	}
	type keyedPair struct {
		index int
		pair  nucleiPacketPair
	}
	keyed := make([]keyedPair, 0, len(raw))
	for key, value := range raw {
		idx, err := strconv.Atoi(key)
		if err != nil {
			continue
		}
		m, ok := value.(map[string]interface{})
		if !ok {
			continue
		}
		pair := nucleiPacketPair{
			Request:  payloadString(m, "Request"),
			Response: payloadString(m, "Response"),
		}
		if pair.Request == "" && pair.Response == "" {
			continue
		}
		keyed = append(keyed, keyedPair{index: idx, pair: pair})
	}
	sort.Slice(keyed, func(i, j int) bool { return keyed[i].index < keyed[j].index })
	pairs := make([]nucleiPacketPair, len(keyed))
	for i, k := range keyed {
		pairs[i] = k.pair
	}
	return pairs
}

// formatNucleiPacketSequence 把多步请求/响应渲染为带序号的可读序列，
// 便于人工判断与复现（例如第一步发送命令、第二步取回显）。
func formatNucleiPacketSequence(pairs []nucleiPacketPair) (string, string) {
	var reqSB, respSB strings.Builder
	for i, pair := range pairs {
		step := i + 1
		fmt.Fprintf(&reqSB, "===== [Request %d] =====\n%s\n\n", step, pair.Request)
		fmt.Fprintf(&respSB, "===== [Response %d] =====\n%s\n\n", step, pair.Response)
	}
	return strings.TrimRight(reqSB.String(), "\n"), strings.TrimRight(respSB.String(), "\n")
}

func splitFingerprintToken(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if !strings.Contains(raw, ",") {
		return []string{raw}
	}
	parts := strings.Split(raw, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		result = append(result, part)
	}
	return result
}

func extractFingerprintProductNames(payloadType, plugin string, payload map[string]interface{}) []string {
	candidates := make([]string, 0, 4)

	if plugin != "" {
		candidates = append(candidates, splitFingerprintToken(plugin)...)
	}

	if payload != nil {
		if raw, ok := payload["finger"]; ok {
			switch typed := raw.(type) {
			case []interface{}:
				for _, item := range typed {
					if name, ok := item.(string); ok {
						candidates = append(candidates, splitFingerprintToken(name)...)
					}
				}
			case []string:
				for _, item := range typed {
					candidates = append(candidates, splitFingerprintToken(item)...)
				}
			case string:
				candidates = append(candidates, splitFingerprintToken(typed)...)
			}
		}
	}

	if len(candidates) == 0 {
		fallback := strings.TrimSpace(payloadType)
		switch fallback {
		case "", "Finger", "Active-Finger", "fingerprint", "web_fingerprint", "tech":
		default:
			candidates = append(candidates, fallback)
		}
	}

	seen := make(map[string]struct{}, len(candidates))
	result := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || strings.EqualFold(candidate, "unknown") {
			continue
		}
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		result = append(result, candidate)
	}
	return result
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	case "info", "informational":
		return "Info"
	default:
		return "Unknown"
	}
}

func isOSINTAssetPayloadType(payloadType string) bool {
	return payloadType == "Quake" || payloadType == "Hunter" || payloadType == "Fofa"
}

// assetPayloadTypes / fingerprintPayloadTypes / vulnerabilityPayloadTypes
// 声明 payload Type 到结果表的唯一路由。漏洞表只接收漏洞类 Type；
// CDN-Domain 等资产类 Type 永远不进入 vulnerabilities。
var (
	assetPayloadTypes = map[string]struct{}{
		"asset": {}, "port_scan": {}, "subdomain": {},
		"Web": {}, "Protocol": {}, "ProtocolCheck": {}, "PortScan": {}, "IPAlive": {},
		"Domain": {}, "Domain-Bind": {}, "Nmap": {}, "DNS-SubFinder": {}, "DNS-Brute": {},
		"CDN-Domain": {}, "RealIP": {},
		"Quake": {}, "Hunter": {}, "Fofa": {},
	}
	fingerprintPayloadTypes = map[string]struct{}{
		"fingerprint": {}, "web_fingerprint": {}, "tech": {},
		"Finger": {}, "Active-Finger": {},
	}
	vulnerabilityPayloadTypes = map[string]struct{}{
		"nuclei": {}, "gopoc": {}, "GoPoc": {}, "Nuclei": {}, "vulnerability": {},
	}
)

func isAssetPayloadType(payloadType string) bool {
	_, ok := assetPayloadTypes[payloadType]
	return ok
}

func isFingerprintPayloadType(payloadType string) bool {
	_, ok := fingerprintPayloadTypes[payloadType]
	return ok
}

// isVulnerabilityPayloadType 是写入 vulnerabilities 表的唯一准入判定；
// 资产类（含 CDN-Domain）与指纹类 Type 在集合层面与之互斥。
func isVulnerabilityPayloadType(payloadType string) bool {
	_, ok := vulnerabilityPayloadTypes[payloadType]
	return ok
}

func payloadString(payload map[string]interface{}, key string) string {
	if payload == nil {
		return ""
	}
	value, ok := payload[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(value)
}

func payloadPortString(payload map[string]interface{}) string {
	if payload == nil {
		return ""
	}
	switch value := payload["port"].(type) {
	case string:
		return strings.TrimSpace(value)
	case float64:
		if value > 0 {
			return strconv.Itoa(int(value))
		}
	}
	return ""
}

func osintTargetFromPayload(payload map[string]interface{}, fallback string) string {
	if uri := payloadString(payload, "uri"); uri != "" {
		return uri
	}
	if ip := payloadString(payload, "ip"); ip != "" {
		if port := payloadPortString(payload); port != "" {
			return ip + ":" + port
		}
	}
	for _, key := range []string{"target", "host", "url", "ip"} {
		if value := payloadString(payload, key); value != "" {
			return value
		}
	}
	return fallback
}

func AddResultAsync(taskID string, payloadType string, payloadJSON string) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return
	}
	// 优先从 LRU 缓存查找任务归属；未命中时严格按真实 SubTask 解析归属，拒绝无主结果回退到 default 租户。
	var projectID, tenantID, rootTaskID string
	if entry, ok := taskOwnerCache.Load(taskID); ok {
		projectID = entry.ProjectID
		tenantID = entry.TenantID
		rootTaskID = entry.RootTaskID
	} else {
		if DB == nil {
			log.Printf("[AddResultAsync] dropped result for task %q: database not initialized", taskID)
			return
		}
		var subTask SubTask
		if err := DB.Select("project_id", "tenant_id", "root_task_id").Where("id = ?", taskID).First(&subTask).Error; err != nil {
			log.Printf("[AddResultAsync] dropped orphan result for unknown sub_task %q: %v", taskID, err)
			return
		}
		projectID = strings.TrimSpace(subTask.ProjectID)
		if projectID == "" {
			projectID = "default_project"
		}
		tenantID = strings.TrimSpace(subTask.TenantID)
		if tenantID == "" {
			tenantID = "default"
		}
		rootTaskID = subTask.RootTaskID
		taskOwnerCache.Store(taskID, &taskOwnerEntry{ProjectID: projectID, TenantID: tenantID, RootTaskID: rootTaskID})
	}

	target := "unknown"
	var p map[string]interface{}
	var port int
	var service, title, severity, plugin, source, certSubject string

	if err := json.Unmarshal([]byte(payloadJSON), &p); err == nil {
		// 提取 target
		if t, ok := p["target"].(string); ok && t != "" {
			target = t
		} else if t, ok := p["host"].(string); ok && t != "" {
			target = t
		} else if t, ok := p["url"].(string); ok && t != "" {
			target = t
		} else if t, ok := p["ip"].(string); ok && t != "" {
			target = t
			if portStr, ok := p["port"].(string); ok && portStr != "" {
				target = t + ":" + portStr
			} else if portFl, ok := p["port"].(float64); ok && portFl > 0 {
				target = t + ":" + fmt.Sprint(portFl)
			}
		} else if gp, ok := p["go_poc"].(map[string]interface{}); ok {
			if t, ok := gp["Target"].(string); ok && t != "" {
				target = t
			}
		}
		// 精细化字段提取
		if v, ok := p["port"].(float64); ok {
			port = int(v)
		} else if v, ok := p["port"].(string); ok && v != "" {
			if pv, err := strconv.Atoi(v); err == nil {
				port = pv
			}
		}
		if v, ok := p["service"].(string); ok {
			service = v
		}
		if v, ok := p["title"].(string); ok {
			title = v
		}
		if v, ok := p["severity"].(string); ok {
			severity = v
		}
		if v, ok := p["plugin"].(string); ok {
			plugin = v
		} else if v, ok := p["name"].(string); ok {
			plugin = v
		}
		if v, ok := p["source"].(string); ok {
			source = v
		}
	}

	if WSBroadcastHook != nil {
		WSBroadcastHook(tenantID, map[string]interface{}{
			"type":    payloadType,
			"target":  target,
			"payload": payloadJSON,
		})
	}

	switch {
	case isAssetPayloadType(payloadType):
		// Agent 通过 ddout.OutputMessage 发送的 Type 为大写开头（如 Web/Protocol/PortScan/IPAlive/Domain/Nmap）
		// 统一归入资产表
		if isOSINTAssetPayloadType(payloadType) {
			target = osintTargetFromPayload(p, target)
			if proto, ok := p["protocol"].(string); ok && proto != "" {
				service = proto
			}
		}

		// 对 Web 类型提取更丰富的字段
		if payloadType == "Web" || payloadType == "Domain-Bind" {
			if uri, ok := p["uri"].(string); ok && target == "unknown" {
				target = uri
			}
			if web, ok := p["web"].(map[string]interface{}); ok {
				if t, ok := web["title"].(string); ok && t != "" {
					title = t
				}
				if s, ok := web["status"].(string); ok && s != "" {
					service = "http/" + s
				}
				if cert, ok := web["cert"].(string); ok {
					certSubject = cert
				}
			}
		}
		if payloadType == "PortScan" {
			if ip, ok := p["ip"].(string); ok {
				target = ip
				if portStr, ok := p["port"].(string); ok {
					target = ip + ":" + portStr
				}
			}
		}
		if payloadType == "Protocol" || payloadType == "Nmap" || payloadType == "ProtocolCheck" {
			if ip, ok := p["ip"].(string); ok {
				target = ip
				if portStr, ok := p["port"].(string); ok {
					target = ip + ":" + portStr
				}
			}
			if proto, ok := p["protocol"].(string); ok {
				service = proto
			}
		}
		if payloadType == "Domain" || payloadType == "DNS-SubFinder" || payloadType == "DNS-Brute" || payloadType == "CDN-Domain" || payloadType == "RealIP" {
			if domain, ok := p["domain"].(string); ok {
				target = domain
			}
		}
		if payloadType == "IPAlive" {
			if ip, ok := p["ip"].(string); ok {
				target = ip
			}
		}

		// 归一化 target，确保三表关联一致性
		target = normalizeTarget(target)

		// 尝试从 target 中回填端口号（如果精细化提取未命中）
		if port == 0 && strings.Contains(target, ":") {
			if u, err := url.Parse(target); err == nil && u.Port() != "" {
				if pv, err := strconv.Atoi(u.Port()); err == nil {
					port = pv
				}
			} else if _, portStr, err := net.SplitHostPort(target); err == nil {
				if pv, err := strconv.Atoi(portStr); err == nil {
					port = pv
				}
			}
		}

		// 构建真实 URL。OSINT 的纯 IP:Port 输出仍只作为资产 target 保存。
		actualURL := ""
		if payloadType == "Web" || payloadType == "Domain-Bind" ||
			(isOSINTAssetPayloadType(payloadType) && strings.Contains(target, "://")) {
			actualURL = target // target 已 normalize 为 scheme://host:port 格式
		}

		// 疑似 CDN 标记：CDN-Domain 记录本身，或携带 tag=cdn 的
		// Web / Domain-Bind 探测结果（来自被判定为 CDN 的域名）。
		cdn := payloadType == "CDN-Domain"
		if !cdn {
			if tag, ok := p["tag"].(string); ok {
				cdn = strings.EqualFold(tag, "cdn")
			}
		}

		assetBuffer <- Asset{
			TenantID: tenantID, ProjectID: projectID, TaskID: taskID, RootTaskID: rootTaskID, Target: target, Protocol: payloadType,
			Port: port, URL: actualURL, Title: title, Service: service, CertSubject: certSubject,
			Source: ResultLineageSource(DB, tenantID, projectID, source),
			Tags:   payloadJSON, CDN: cdn, Status: "alive", CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
	case isFingerprintPayloadType(payloadType):
		// Agent 通过 ddout 发送的指纹 Type 为 Finger/Active-Finger。
		// 原实现将 finger[] 拼接成一个字符串，容易产生“顺序变化导致重复”
		// 和“单产品维度漏报”。这里改为逐产品名写入。
		if uri, ok := p["uri"].(string); ok && target == "unknown" {
			target = uri
		}
		// 归一化 target，确保三表关联一致性
		target = normalizeTarget(target)
		productNames := extractFingerprintProductNames(payloadType, plugin, p)
		if len(productNames) == 0 {
			break
		}
		ruleName := fingerprintRuleName(payloadType, p)
		for _, productName := range productNames {
			fpBuffer <- FingerprintHit{
				TenantID: tenantID, ProjectID: projectID, TaskID: taskID, RootTaskID: rootTaskID, Target: target, ProductName: productName,
				RuleName: ruleName, Evidence: payloadJSON, CreatedAt: time.Now(), UpdatedAt: time.Now(),
			}
		}
	case payloadType == "CrawlSite":
		// 主动爬取提取的"同主机不同站点"关联资产候选。
		cs, ok := p["crawl_site"].(map[string]interface{})
		if !ok {
			break
		}
		rawURL := payloadString(cs, "url")
		if rawURL == "" {
			rawURL = target
		}
		if rawURL == "" || rawURL == "unknown" {
			break
		}
		aiControl, _ := cs["ai_control"].(bool)
		aiStatus := "confirmed"
		if aiControl {
			aiStatus = "pending"
		}
		portF, _ := cs["port"].(float64)
		crawlSiteBuffer <- CrawlSiteCandidate{
			TenantID: tenantID, ProjectID: projectID, TaskID: taskID, RootTaskID: rootTaskID,
			SourceURL: payloadString(cs, "source_url"),
			URL:       rawURL, Scheme: payloadString(cs, "scheme"),
			Host: payloadString(cs, "host"), Port: int(portF),
			LinkContext: payloadString(cs, "link_context"),
			SiteType:    payloadString(cs, "site_type"),
			DedupeHash:  crawlSiteDedupeHash(projectID, rawURL),
			AIControl:   aiControl, AIStatus: aiStatus,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
	case payloadType == "SensitiveInfo":
		// 页面/JS 中提取的敏感信息候选。
		si, ok := p["sensitive_info"].(map[string]interface{})
		if !ok {
			break
		}
		kind := payloadString(si, "kind")
		value := payloadString(si, "value")
		if value == "" {
			break
		}
		host := payloadString(si, "host")
		aiControl, _ := si["ai_control"].(bool)
		aiStatus := "confirmed"
		if aiControl {
			aiStatus = "pending"
		}
		sensitiveBuffer <- SensitiveFinding{
			TenantID: tenantID, ProjectID: projectID, TaskID: taskID, RootTaskID: rootTaskID,
			SourceURL: payloadString(si, "source_url"), Host: host,
			Kind: kind, Value: value, Snippet: payloadString(si, "snippet"),
			DedupeHash: sensitiveDedupeHash(projectID, host, kind, value),
			AIControl:  aiControl, AIStatus: aiStatus,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
	case payloadType == "phase":
		// Agent PhaseHook 发送的阶段进度事件，仅广播到 WebSocket，不入库
		if WSBroadcastHook != nil {
			WSBroadcastHook(tenantID, map[string]interface{}{
				"type":    "phase",
				"task_id": taskID,
				"payload": payloadJSON,
			})
		}
		return
	case isVulnerabilityPayloadType(payloadType):
		if severity == "" {
			severity = "Unknown"
		}
		if plugin == "" {
			plugin = payloadType
		}

		var reqData, respData, description, reference, matchedAt string

		// GoPoc 类型提取
		if payloadType == "GoPoc" {
			if goPoc, ok := p["go_poc"].(map[string]interface{}); ok {
				if name, ok := goPoc["PocName"].(string); ok && name != "" {
					plugin = name
				}
				if t, ok := goPoc["Target"].(string); ok && t != "" {
					target = t
				}
				if sec, ok := goPoc["Security"].(string); ok && sec != "" {
					severity = sec
				}
				if left, ok := goPoc["InfoLeft"].(string); ok {
					reqData = left
				}
				if right, ok := goPoc["InfoRight"].(string); ok {
					respData = right
				}
				if desc, ok := goPoc["Description"].(string); ok {
					description = desc
				}
			}
		}

		// Nuclei 类型提取：nuclei 字段是完整 ResultEvent 的 JSON 字符串
		if payloadType == "Nuclei" {
			if nucleiStr, ok := p["nuclei"].(string); ok && nucleiStr != "" {
				plugin = nucleiStr // 向后兼容：保留原始字符串作为 plugin

				// 二次解析 ResultEvent JSON，提取 request/response/info 等字段
				var event map[string]interface{}
				if json.Unmarshal([]byte(nucleiStr), &event) == nil {
					// 提取 template-id 作为更精确的 plugin 名
					if tid, ok := event["template-id"].(string); ok && tid != "" {
						plugin = tid
					}
					// 提取 request / response
					if r, ok := event["request"].(string); ok {
						reqData = r
					}
					if r, ok := event["response"].(string); ok {
						respData = r
					}
					// 多步骤 Packet 序列（优先级高于单 request/response）：
					// nuclei 对多发包模板只把最后一次交互写入 request/response，
					// 完整步骤在 packet 字段，展开为编号序列便于人工判断与复现。
					if pairs := parseNucleiPacket(event); len(pairs) > 1 {
						reqData, respData = formatNucleiPacketSequence(pairs)
					}
					// 提取 matched URL
					if m, ok := event["matched-at"].(string); ok {
						matchedAt = m
					} else if m, ok := event["matched"].(string); ok {
						matchedAt = m
					}
					// 提取 host 作为 target
					if h, ok := event["host"].(string); ok && h != "" {
						target = h
					}
					// 提取 severity
					if info, ok := event["info"].(map[string]interface{}); ok {
						if s, ok := info["severity"].(string); ok && s != "" {
							severity = s
						}
						if d, ok := info["description"].(string); ok {
							description = d
						}
						if refs, ok := info["reference"]; ok {
							if refBytes, err := json.Marshal(refs); err == nil {
								reference = string(refBytes)
							}
						}
						if name, ok := info["name"].(string); ok && name != "" {
							description = name + "\n" + description
						}
					}
				}
			}
		}

		// 归一化 target，确保三表关联一致性
		target = normalizeTarget(target)
		severity = normalizeSeverity(severity)
		vulnHost, vulnPort := extractHostAndPort(target)

		vulnBuffer2 <- Vulnerability{
			TenantID: tenantID, ProjectID: projectID, TaskID: taskID, RootTaskID: rootTaskID, Target: target, Plugin: plugin,
			Severity: severity, Host: vulnHost, Port: vulnPort, Payload: payloadJSON, Status: "open",
			Request: reqData, Response: respData, Description: description,
			Reference: reference, MatchedAt: matchedAt,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
	}
}
