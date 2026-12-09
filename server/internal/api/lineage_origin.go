package api

import (
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/shared/proto/go/targetutil"
	"github.com/gin-gonic/gin"
)

// buildAssetLineageResponse validates the synthetic origin against the actual
// RootTask input. A derived IP without a matching input row is useful evidence
// but is not a complete lineage and must not be presented as one.
func buildAssetLineageResponse(c *gin.Context, projectID string, startAsset db.Asset) AssetLineageResponse {
	nodes := buildAssetLineageChain(c, projectID, startAsset)
	resp := AssetLineageResponse{Nodes: nodes}
	originals, ok := loadLineageOriginalTargets(c, projectID, startAsset)
	if !ok || len(originals) == 0 {
		resp.Message = "未找到该资产的 RootTask 原始输入，链路不完整"
		return resp
	}
	if original, matched := matchLineageOriginalInput(originals, nodes); matched {
		resp.Complete = true
		resp.OriginMatched = true
		if len(resp.Nodes) > 0 {
			resp.Nodes[0].Target = original
		}
		return resp
	}
	resp.Message = "链路起点未匹配 RootTask.original_targets 中的任何输入行"
	return resp
}

func loadLineageOriginalTargets(c *gin.Context, projectID string, startAsset db.Asset) ([]string, bool) {
	tenantID := currentTenantID(c)
	rootTaskID := strings.TrimSpace(startAsset.RootTaskID)
	if rootTaskID == "" && strings.TrimSpace(startAsset.TaskID) != "" {
		if err := db.DB.Model(&db.SubTask{}).Select("root_task_id").
			Where("tenant_id = ? AND project_id = ? AND id = ?", tenantID, projectID, startAsset.TaskID).
			Limit(1).Scan(&rootTaskID).Error; err != nil {
			return nil, false
		}
	}
	if rootTaskID == "" {
		return nil, false
	}
	var root db.RootTask
	if err := db.DB.Select("original_targets").
		Where("tenant_id = ? AND project_id = ? AND id = ?", tenantID, projectID, rootTaskID).
		First(&root).Error; err != nil {
		return nil, false
	}
	targets, err := decodeStoredTargetList(root.OriginalTargets, true)
	return targets, err == nil
}

func matchLineageOriginalInput(originals []string, nodes []AssetLineageNode) (string, bool) {
	if len(nodes) == 0 {
		return "", false
	}
	current := strings.TrimSpace(nodes[0].Target)
	for _, original := range originals {
		original = strings.TrimSpace(original)
		if original == "" {
			continue
		}
		if sameNormalizedLineageTarget(original, current) || originalSegmentContainsIP(original, current) || originalMatchesDomainChain(original, current, nodes) {
			return original, true
		}
	}
	return "", false
}

func sameNormalizedLineageTarget(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(targetutil.NormalizeTarget(a), targetutil.NormalizeTarget(b))
}

func originalSegmentContainsIP(original, current string) bool {
	ip, ok := lineageIPAddr(current)
	if !ok {
		return false
	}
	if prefix, err := netip.ParsePrefix(strings.TrimSpace(original)); err == nil {
		return prefix.Contains(ip)
	}
	parts := strings.Split(original, "-")
	if len(parts) != 2 {
		return false
	}
	start, startErr := netip.ParseAddr(strings.TrimSpace(parts[0]))
	end, endErr := netip.ParseAddr(strings.TrimSpace(parts[1]))
	return startErr == nil && endErr == nil && start.Compare(ip) <= 0 && ip.Compare(end) <= 0
}

// lineageIPAddr extracts a literal IP from a bare address, host:port, or URL.
func lineageIPAddr(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr, true
	}
	host := lineageHost(raw)
	if host == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(host)
	return addr, err == nil
}

func lineageIPString(raw string) (string, bool) {
	addr, ok := lineageIPAddr(raw)
	if !ok {
		return "", false
	}
	return addr.String(), true
}

// lineageHost returns the canonical hostname or IP from a URL, host:port, or bare host.
func lineageHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		return normalizeLineageHost(u.Hostname())
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return normalizeLineageHost(host)
	}
	return normalizeLineageHost(raw)
}

func normalizeLineageHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func originalMatchesDomainChain(original, current string, nodes []AssetLineageNode) bool {
	// Direct URL input may legitimately produce only a Web row. Matching its
	// normalized origin preserves the exact original path in the response.
	for _, node := range nodes[1:] {
		if isLineageWebStage(node) && sameNormalizedLineageTarget(original, node.Target) {
			return true
		}
	}
	// Web/Domain-Bind hostnames, domain-stage assets, and the synthetic input
	// can all identify the same seed after protocol correction, www redirect,
	// or a chain that only recorded the resolved IP. Suffix matching is host
	// identity only; it does not treat CIDR/IP-range inputs as domains, and
	// it does not invent a match for an unrelated original row.
	for _, node := range nodes[1:] {
		if !isLineageWebStage(node) && (node.NodeType != "asset" || !isLineageDomainStage(node.Stage)) {
			continue
		}
		if hostBelongsToOriginal(node.Target, original) {
			return true
		}
	}
	if hostBelongsToOriginal(current, original) && len(nodes) > 1 && lineageNodeSupportsOrigin(nodes[1]) {
		return true
	}
	return false
}

func isLineageWebStage(node AssetLineageNode) bool {
	return node.NodeType == "asset" && (node.Stage == "Web" || node.Stage == "Domain-Bind")
}

func lineageNodeSupportsOrigin(node AssetLineageNode) bool {
	if node.NodeType != "asset" {
		return false
	}
	if isLineageDomainStage(node.Stage) || node.Stage == "Web" || node.Stage == "Domain-Bind" || node.Stage == "resolution" {
		return true
	}
	switch node.Stage {
	case "IPAlive", "PortScan", "Protocol", "ProtocolCheck", "Nmap":
		return true
	default:
		return false
	}
}

func domainBelongsToInput(domain, original string) bool {
	return hostBelongsToOriginal(domain, original)
}

// hostBelongsToOriginal reports whether candidate is the same host as original,
// or a subdomain of a domain/URL/host:port original. Literal IPs only match
// the same address; CIDR and hyphenated ranges are not treated as domain seeds.
func hostBelongsToOriginal(candidate, original string) bool {
	original = strings.TrimSpace(original)
	if original == "" || isLineageSegmentOriginal(original) {
		return false
	}
	candHost := lineageHost(candidate)
	origHost := lineageHost(original)
	if candHost == "" || origHost == "" {
		return false
	}
	candIP := net.ParseIP(candHost)
	origIP := net.ParseIP(origHost)
	if candIP != nil || origIP != nil {
		return candIP != nil && origIP != nil && candIP.Equal(origIP)
	}
	return candHost == origHost || strings.HasSuffix(candHost, "."+origHost)
}

func isLineageSegmentOriginal(original string) bool {
	if strings.Contains(original, "://") {
		return false
	}
	if _, err := netip.ParsePrefix(strings.TrimSpace(original)); err == nil {
		return true
	}
	parts := strings.Split(original, "-")
	if len(parts) != 2 {
		return false
	}
	_, startErr := netip.ParseAddr(strings.TrimSpace(parts[0]))
	_, endErr := netip.ParseAddr(strings.TrimSpace(parts[1]))
	return startErr == nil && endErr == nil
}

func isLineageDomainStage(stage string) bool {
	switch stage {
	case "Domain", "DNS-SubFinder", "DNS-Brute", "CDN-Domain", "RealIP", "Subdomain", "subdomain":
		return true
	default:
		return false
	}
}
