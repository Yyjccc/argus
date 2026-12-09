package engine

import (
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/TokEat/argus/scanner/structs"
	"github.com/TokEat/argus/scanner/utils"
	"github.com/TokEat/argus/shared/proto/go/targetutil"
)

// lineageChildKey extracts the identity of the target this message describes,
// mirroring how the server derives Asset.Target from the same payload. The
// result is normalized before being used as a LineageParents key so the agent
// and server agree on the join key.
func lineageChildKey(msg structs.OutputMessage) string {
	switch msg.Type {
	case "Web", "Domain-Bind", "Finger", "Active-Finger":
		return msg.URI
	case "PortScan", "Protocol", "ProtocolCheck", "Nmap":
		if msg.IP != "" && msg.Port != "" {
			return msg.IP + ":" + msg.Port
		}
		return msg.IP
	case "IPAlive":
		return msg.IP
	case "Domain", "DNS-SubFinder", "DNS-Brute", "CDN-Domain", "RealIP",
		"Subdomain", "subdomain":
		return msg.Domain
	default:
		if msg.URI != "" {
			return msg.URI
		}
		if msg.GoPoc.Target != "" {
			return msg.GoPoc.Target
		}
		if msg.IP != "" && msg.Port != "" {
			return msg.IP + ":" + msg.Port
		}
		if msg.IP != "" {
			return msg.IP
		}
		return msg.Domain
	}
}

// deriveLineageParent determines the parent target of the message's child
// target from pipeline state known at production time. This is agent-side and
// exact: it is the reference the agent reports, not a server-side inference.
// The returned identity is normalized by the caller.
func deriveLineageParent(ctx *ScanContext, msg structs.OutputMessage, childKey string) string {
	switch msg.Type {
	case "Web", "Domain-Bind":
		// Prefer the resolved ip:port so domain-form Web results join the same
		// port-discovery chain as IP-form results. Unresolved domains retain a
		// domain parent instead of inventing an IP ancestor.
		return webLineageParent(ctx, msg.URI)
	case "PortScan", "Protocol", "ProtocolCheck", "Nmap":
		// ip:port -> ip
		return msg.IP
	case "IPAlive":
		// ip -> the scan-input segment (CIDR/IP range) it was enumerated from,
		// so a host discovered by scanning "10.3.130.0/24" traces back to that
		// segment as the lineage start, not to its own derived address. When the
		// IP is not inside any segment input, prefer the scan seed domain that
		// resolved to it (not only the first mapped subdomain).
		if seg := inputSegmentForIP(ctx, msg.IP); seg != "" {
			return seg
		}
		return seedDomainForIP(ctx, msg.IP)
	case "Domain", "DNS-SubFinder", "DNS-Brute", "CDN-Domain", "RealIP", "Subdomain", "subdomain":
		// subdomain / resolved host -> the root input domain it belongs to.
		return rootDomainSuffix(ctx, msg.Domain)
	default:
		return ""
	}
}

// RecordLineageParent stores the exact parent of the message's child target.
// Called from the pipeline's wrapped emit at the moment the child is produced,
// so the provenance is captured regardless of when the message is streamed.
func RecordLineageParent(ctx *ScanContext, msg structs.OutputMessage) {
	if ctx == nil {
		return
	}
	child := targetutil.NormalizeTarget(lineageChildKey(msg))
	if child == "" || child == "unknown" {
		return
	}
	parent := targetutil.NormalizeTarget(deriveLineageParent(ctx, msg, child))
	if explicit := inputLineageParent(ctx, child); explicit != "" {
		parent = explicit
	}
	if parent == "" || parent == "unknown" || parent == child {
		return
	}
	ctx.LineageParentsLock.Lock()
	if ctx.LineageParents == nil {
		ctx.LineageParents = make(map[string]string)
	}
	ctx.LineageParents[child] = parent
	ctx.LineageParentsLock.Unlock()
}

// LineageSourceFor returns the parent target for the message's child target,
// for stamping onto OutputMessage.Source at the single OutputHook choke point.
// It prefers the explicitly recorded parent and falls back to derivation.
func LineageSourceFor(ctx *ScanContext, msg structs.OutputMessage) string {
	if ctx == nil {
		return ""
	}
	child := targetutil.NormalizeTarget(lineageChildKey(msg))
	if child == "" || child == "unknown" {
		return ""
	}
	ctx.LineageParentsLock.Lock()
	parent, ok := ctx.LineageParents[child]
	ctx.LineageParentsLock.Unlock()
	if ok && parent != "" {
		return parent
	}
	if parent := inputLineageParent(ctx, child); parent != "" {
		return parent
	}
	return targetutil.NormalizeTarget(deriveLineageParent(ctx, msg, child))
}

func webLineageParent(ctx *ScanContext, raw string) string {
	hostPort := bareHostPort(raw)
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" || net.ParseIP(host) != nil {
		return hostPort
	}
	if ctx != nil {
		ctx.IPDomainMapLock.Lock()
		var ips []string
		for ip, domains := range ctx.IPDomainMap {
			for _, domain := range domains {
				if strings.EqualFold(domain, host) {
					ips = append(ips, ip)
					break
				}
			}
		}
		ctx.IPDomainMapLock.Unlock()
		if len(ips) > 0 {
			sort.Strings(ips)
			_, port, _ := net.SplitHostPort(hostPort)
			return net.JoinHostPort(ips[0], port)
		}
	}
	return host
}

// bareHostPort returns "host:port" for a URL with default ports filled in,
// without the scheme. Returns "" when raw is not a URL.
func bareHostPort(raw string) string {
	if !strings.Contains(raw, "://") {
		return ""
	}
	u, err := url.Parse(targetutil.NormalizeTarget(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}

// firstDomainForIP returns the first domain recorded as resolving to ip.
func firstDomainForIP(ctx *ScanContext, ip string) string {
	if ctx == nil || ip == "" {
		return ""
	}
	ctx.IPDomainMapLock.Lock()
	defer ctx.IPDomainMapLock.Unlock()
	for _, d := range ctx.IPDomainMap[ip] {
		if d != "" {
			return d
		}
	}
	return ""
}

// inputSegmentForIP returns the CIDR/IP-range input target that contains ip —
// the original scan segment the address was enumerated from. Lineage must start
// at that input, so a host found by scanning a segment traces back to the
// segment itself rather than stopping at the derived IP.
func inputSegmentForIP(ctx *ScanContext, ip string) string {
	if ctx == nil || ip == "" {
		return ""
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	for _, target := range ctx.Config.Targets {
		target = strings.TrimSpace(target)
		// Only segment inputs (CIDR / IP range) qualify: a bare-IP input is its
		// own root and must not be turned into a self-parent.
		if !strings.Contains(target, "/") && !strings.Contains(target, "-") {
			continue
		}
		if utils.TargetContainsIP(target, parsed) {
			return target
		}
	}
	return ""
}

// seedDomainForIP returns the scan seed that resolved to ip. A mapped
// subdomain is lifted to the longest matching input host so later server-side
// origin checks can join RootTask.original_targets.
func seedDomainForIP(ctx *ScanContext, ip string) string {
	if ctx == nil || ip == "" {
		return ""
	}
	ctx.IPDomainMapLock.Lock()
	mapped := append([]string{}, ctx.IPDomainMap[ip]...)
	ctx.IPDomainMapLock.Unlock()
	bestInput := ""
	for _, domain := range mapped {
		host := normalizeLineageScanHost(domain)
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		for _, target := range ctx.Config.Targets {
			inputHost := inputScanHost(target)
			if inputHost == "" {
				continue
			}
			if (host == inputHost || strings.HasSuffix(host, "."+inputHost)) && len(inputHost) > len(bestInput) {
				bestInput = inputHost
			}
		}
	}
	if bestInput != "" {
		return bestInput
	}
	if domain := firstDomainForIP(ctx, ip); domain != "" {
		if root := rootDomainSuffix(ctx, domain); root != "" {
			return root
		}
		return domain
	}
	return ""
}

// rootDomainSuffix returns the longest input host that is a proper suffix of
// domain (i.e. the root domain the subdomain was enumerated from). URL and
// host:port inputs contribute their hostname; CIDR/IP-range/bare-IP inputs do
// not, so a derived host is never attached to a segment seed.
func rootDomainSuffix(ctx *ScanContext, domain string) string {
	if ctx == nil || domain == "" {
		return ""
	}
	domain = normalizeLineageScanHost(domain)
	if domain == "" || net.ParseIP(domain) != nil {
		return ""
	}
	best := ""
	for _, target := range ctx.Config.Targets {
		host := inputScanHost(target)
		if host == "" || domain == host {
			continue
		}
		if strings.HasSuffix(domain, "."+host) && len(host) > len(best) {
			best = host
		}
	}
	return best
}

func inputScanHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "/") && !strings.Contains(raw, "://") {
		return ""
	}
	if !strings.Contains(raw, "://") && strings.Count(raw, "-") == 1 {
		parts := strings.Split(raw, "-")
		if net.ParseIP(strings.TrimSpace(parts[0])) != nil && net.ParseIP(strings.TrimSpace(parts[1])) != nil {
			return ""
		}
	}
	host := normalizeLineageScanHost(raw)
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func normalizeLineageScanHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		raw = u.Hostname()
	} else if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")
	raw = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return raw
}

// Redirect/protocol correction may change scheme/port. Metadata continuation
// is valid only for the same input host and a single unambiguous parent. This
// does not authorize requests: probe-session boundaries still govern requests.
func inputLineageParent(ctx *ScanContext, child string) string {
	if parent := ctx.Config.InputLineageParents[child]; parent != "" {
		return parent
	}
	u, err := url.Parse(child)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	parent := ""
	for raw, candidate := range ctx.Config.InputLineageParents {
		input, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(strings.TrimSuffix(input.Hostname(), "."), strings.TrimSuffix(u.Hostname(), ".")) {
			continue
		}
		if parent != "" && parent != candidate {
			return ""
		}
		parent = candidate
	}
	return parent
}
