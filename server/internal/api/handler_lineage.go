package api

import (
	"net"
	"net/http"
	"strings"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/shared/proto/go/targetutil"
	"github.com/gin-gonic/gin"
)

// maxLineageDepth bounds the parent walk so a corrupted source cycle can never
// loop forever (the seen-set is the primary guard; this is the backstop).
const maxLineageDepth = 32

// AssetLineageNode is one step in a scan-lineage chain, root-first. Stage is a
// human-readable producing-stage / label (asset Protocol, vuln plugin, fp
// product, or "input" for the synthetic origin node). For "input" nodes Target
// is the original scan input (the IP/domain the chain started from) and may be
// empty only when no lineage data exists at all.
type AssetLineageNode struct {
	Target   string `json:"target"`
	Stage    string `json:"stage"`
	NodeType string `json:"node_type"` // input | asset | fingerprint | vulnerability
}

// AssetLineageResponse is the root-first lineage chain for a result.
type AssetLineageResponse struct {
	Nodes         []AssetLineageNode `json:"nodes"`
	Complete      bool               `json:"complete"`
	OriginMatched bool               `json:"origin_matched"`
	Message       string             `json:"message,omitempty"`
}

// buildAssetLineageChain walks startAsset's Source pointers up to the root and
// returns the chain root-first with a synthetic "input" origin node prepended.
// The origin node's Target names the actual scan input the chain started from:
// the root asset's own target when it has no parent reference, or its Source
// reference when the input never materialized as an asset row.
func buildAssetLineageChain(c *gin.Context, projectID string, startAsset db.Asset) []AssetLineageNode {
	tenantID := currentTenantID(c)
	nodes := []AssetLineageNode{}
	seen := map[string]bool{}
	inputTarget := ""
	cur := &startAsset
	var resolutionParents map[string][]db.Asset
	ensureResolution := func() map[string][]db.Asset {
		if resolutionParents == nil {
			resolutionParents = loadLineageResolutionParents(tenantID, projectID, startAsset.RootTaskID)
		}
		return resolutionParents
	}
	for cur != nil && !seen[cur.Target] && len(nodes) < maxLineageDepth {
		seen[cur.Target] = true
		nodes = append([]AssetLineageNode{{Target: cur.Target, Stage: cur.Protocol, NodeType: "asset"}}, nodes...)
		src := strings.TrimSpace(cur.Source)
		if parent, ok := findLineageParentAsset(tenantID, projectID, src); ok {
			cur = &parent
			continue
		}
		// An empty Source or a missing ip/ip:port parent must not present a
		// derived address as the scan input when a RealIP row for the same
		// task (or, if this root has none, the same project) records the host.
		ipRaw := src
		if ipRaw == "" {
			ipRaw = cur.Target
		}
		if ip, ok := lineageIPString(ipRaw); ok {
			if parent, ok := resolutionParentForIP(ensureResolution(), ip, seen); ok {
				if src != "" && src != parent.Target && !seen[src] {
					nodes = append([]AssetLineageNode{{Target: src, Stage: "resolution", NodeType: "asset"}}, nodes...)
					seen[src] = true
				}
				cur = &parent
				continue
			}
		}
		if src == "" {
			inputTarget = cur.Target
			break
		}
		// Input target was never stored as an asset row; Source is its identity.
		inputTarget = src
		break
	}
	if inputTarget == "" && cur != nil {
		inputTarget = strings.TrimSpace(cur.Source)
		if inputTarget == "" {
			inputTarget = cur.Target
		}
	}
	return append([]AssetLineageNode{{Target: inputTarget, Stage: "input", NodeType: "input"}}, nodes...)
}

func findLineageParentAsset(tenantID, projectID, source string) (db.Asset, bool) {
	source = strings.TrimSpace(source)
	if source == "" {
		return db.Asset{}, false
	}
	keys := []string{source, targetutil.NormalizeTarget(source)}
	if strings.Contains(source, "://") {
		if host := lineageHost(source); host != "" {
			keys = append(keys, host)
		}
	}
	seen := map[string]bool{}
	for _, key := range keys {
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		var parent db.Asset
		err := db.DB.Where("tenant_id = ? AND project_id = ? AND target = ?", tenantID, projectID, key).
			Order("created_at asc").First(&parent).Error
		if err == nil {
			return parent, true
		}
	}
	return db.Asset{}, false
}

func resolutionParentForIP(parents map[string][]db.Asset, ip string, seen map[string]bool) (db.Asset, bool) {
	for _, candidate := range parents[ip] {
		if strings.TrimSpace(candidate.Target) == "" || seen[candidate.Target] {
			continue
		}
		return candidate, true
	}
	return db.Asset{}, false
}

func loadLineageResolutionParents(tenantID, projectID, rootTaskID string) map[string][]db.Asset {
	out := make(map[string][]db.Asset)
	add := func(rows []db.Asset) {
		for _, row := range rows {
			domain, ips := parseRealIPAsset(row.Target, row.Tags)
			if domain == "" {
				continue
			}
			for _, ip := range ips {
				if parsed := net.ParseIP(ip); parsed != nil {
					key := parsed.String()
					out[key] = append(out[key], row)
				}
			}
		}
	}
	if strings.TrimSpace(rootTaskID) != "" {
		var scoped []db.Asset
		if err := db.DB.Where("tenant_id = ? AND project_id = ? AND root_task_id = ? AND protocol = ?", tenantID, projectID, rootTaskID, "RealIP").
			Order("created_at asc, id asc").Limit(maxAssetResolutions).Find(&scoped).Error; err == nil && len(scoped) > 0 {
			add(scoped)
			if len(out) > 0 {
				return out
			}
		}
	}
	// Fall back to the project only when this root has no usable RealIP rows,
	// so older assets missing RootTaskID can still be joined. Do not mix
	// another task's resolutions on top of this task's set.
	var rows []db.Asset
	if err := db.DB.Where("tenant_id = ? AND project_id = ? AND protocol = ?", tenantID, projectID, "RealIP").
		Order("created_at asc, id asc").Limit(maxAssetResolutions).Find(&rows).Error; err != nil {
		return out
	}
	add(rows)
	return out
}

// findHostAsset locates the asset a vuln/fingerprint was detected on by matching
// its (normalized) Target within the project.
func findHostAsset(c *gin.Context, projectID, target string) (db.Asset, bool) {
	tenantID := currentTenantID(c)
	var asset db.Asset
	err := db.DB.Where("tenant_id = ? AND project_id = ? AND target = ?", tenantID, projectID, targetutil.NormalizeTarget(target)).
		Order("created_at asc").First(&asset).Error
	return asset, err == nil
}

func getAssetLineage(c *gin.Context) {
	project, ok := requireProjectAccess(c, strings.TrimSpace(c.Query("project_id")))
	if !ok {
		return
	}
	var asset db.Asset
	if err := db.DB.Where("tenant_id = ? AND project_id = ? AND id = ?", currentTenantID(c), project.ID, c.Param("id")).First(&asset).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "asset not found"})
		return
	}
	c.JSON(http.StatusOK, buildAssetLineageResponse(c, project.ID, asset))
}

func getVulnLineage(c *gin.Context) {
	project, ok := requireProjectAccess(c, strings.TrimSpace(c.Query("project_id")))
	if !ok {
		return
	}
	var vuln db.Vulnerability
	if err := db.DB.Where("tenant_id = ? AND project_id = ? AND id = ?", currentTenantID(c), project.ID, c.Param("id")).First(&vuln).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "vulnerability not found"})
		return
	}
	resp := AssetLineageResponse{}
	if host, found := findHostAsset(c, project.ID, vuln.Target); found {
		resp = buildAssetLineageResponse(c, project.ID, host)
	} else {
		resp.Nodes = append([]AssetLineageNode{{Target: "", Stage: "input", NodeType: "input"}},
			AssetLineageNode{Target: targetutil.NormalizeTarget(vuln.Target), Stage: "target", NodeType: "asset"})
		resp.Message = "未找到漏洞对应的宿主资产，链路不完整"
	}
	resp.Nodes = append(resp.Nodes, AssetLineageNode{Target: vuln.Target, Stage: vuln.Plugin, NodeType: "vulnerability"})
	c.JSON(http.StatusOK, resp)
}

func getFingerprintLineage(c *gin.Context) {
	project, ok := requireProjectAccess(c, strings.TrimSpace(c.Query("project_id")))
	if !ok {
		return
	}
	var fp db.FingerprintHit
	if err := db.DB.Where("tenant_id = ? AND project_id = ? AND id = ?", currentTenantID(c), project.ID, c.Param("id")).First(&fp).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "fingerprint not found"})
		return
	}
	resp := AssetLineageResponse{}
	if host, found := findHostAsset(c, project.ID, fp.Target); found {
		resp = buildAssetLineageResponse(c, project.ID, host)
	} else {
		resp.Nodes = append([]AssetLineageNode{{Target: "", Stage: "input", NodeType: "input"}},
			AssetLineageNode{Target: targetutil.NormalizeTarget(fp.Target), Stage: "target", NodeType: "asset"})
		resp.Message = "未找到指纹对应的宿主资产，链路不完整"
	}
	resp.Nodes = append(resp.Nodes, AssetLineageNode{Target: fp.Target, Stage: fp.ProductName, NodeType: "fingerprint"})
	c.JSON(http.StatusOK, resp)
}
