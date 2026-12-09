package api

import (
	"net/http"
	"strings"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
)

// getCrawlSiteLineage traces a content-extracted candidate through its exact
// SourceURL. Candidate promotion is not required: the extraction edge exists
// even while AI review is pending or the candidate was rejected.
func getCrawlSiteLineage(c *gin.Context) {
	project, ok := requireProjectAccess(c, strings.TrimSpace(c.Query("project_id")))
	if !ok {
		return
	}
	var candidate db.CrawlSiteCandidate
	if err := db.DB.Where("tenant_id = ? AND project_id = ? AND id = ?", currentTenantID(c), project.ID, c.Param("id")).First(&candidate).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "crawl-site candidate not found"})
		return
	}
	resp := AssetLineageResponse{Message: "候选缺少来源页面，链路不完整"}
	if sourceURL := strings.TrimSpace(candidate.SourceURL); sourceURL != "" {
		if source, found := findHostAsset(c, project.ID, sourceURL); found {
			resp = buildAssetLineageResponse(c, project.ID, source)
			resp.Nodes = append(resp.Nodes, AssetLineageNode{Target: sourceURL, Stage: "source_url", NodeType: "api"})
		} else {
			resp.Message = "来源页面资产不存在，无法连接到 RootTask 原始输入"
			resp.Nodes = []AssetLineageNode{{Target: sourceURL, Stage: "source_url", NodeType: "api"}}
		}
	}
	resp.Nodes = append(resp.Nodes, AssetLineageNode{Target: candidate.URL, Stage: "CrawlSite", NodeType: "crawl_site"})
	c.JSON(http.StatusOK, resp)
}
