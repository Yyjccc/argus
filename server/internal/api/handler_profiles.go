package api

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	profileGroupHost        = "host"
	profileGroupVuln        = "vuln"
	profileGroupFingerprint = "fingerprint"
	profileGroupWeb         = "web"
	profileGroupPort        = "port"

	profileDetailLimit = 1000
)

// ProfileVulnGroup 按漏洞插件汇聚已入库资产。
type ProfileVulnGroup struct {
	Key         string `json:"key"`
	Plugin      string `json:"plugin"`
	Severity    string `json:"severity"`
	VulnCount   int64  `json:"vuln_count"`
	TargetCount int64  `json:"target_count"`
	HostCount   int64  `json:"host_count"`
}

// ProfileFingerprintGroup 按指纹产品汇聚已入库资产。
type ProfileFingerprintGroup struct {
	Key         string `json:"key"`
	ProductName string `json:"product_name"`
	HitCount    int64  `json:"hit_count"`
	TargetCount int64  `json:"target_count"`
	HostCount   int64  `json:"host_count"`
}

// ProfileWebGroup 按 Web 站点（主机+端口）汇聚已入库的 Web 资产。
type ProfileWebGroup struct {
	Key              string `json:"key"`
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Title            string `json:"title"`
	URL              string `json:"url"`
	Transport        string `json:"transport"`
	Service          string `json:"service"`
	StatusCode       int    `json:"status_code"`
	AssetCount       int64  `json:"asset_count"`
	FingerprintCount int64  `json:"fingerprint_count"`
	VulnCount        int64  `json:"vuln_count"`
}

// ProfilePortGroup 按端口号汇聚已入库资产。
type ProfilePortGroup struct {
	Key         string `json:"key"`
	Port        int    `json:"port"`
	AssetCount  int64  `json:"asset_count"`
	TargetCount int64  `json:"target_count"`
	HostCount   int64  `json:"host_count"`
}

// ProfileMember 是汇聚类展开后的分页成员，不含证据/请求包等大字段。
type ProfileMember struct {
	Host        string `json:"host"`
	Target      string `json:"target"`
	Port        int    `json:"port"`
	Title       string `json:"title,omitempty"`
	URL         string `json:"url,omitempty"`
	Service     string `json:"service,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Plugin      string `json:"plugin,omitempty"`
	Severity    string `json:"severity,omitempty"`
	ProductName string `json:"product_name,omitempty"`
	Status      string `json:"status,omitempty"`
}

type profileSearch struct {
	Text     string
	Ports    []int
	TextPort int
}

func parseProfileGroupBy(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", profileGroupHost, "hosts":
		return profileGroupHost, true
	case profileGroupVuln, "vulnerability", "vulnerabilities", "vulns":
		return profileGroupVuln, true
	case profileGroupFingerprint, "fingerprints", "fp", "product":
		return profileGroupFingerprint, true
	case profileGroupWeb, "site", "sites":
		return profileGroupWeb, true
	case profileGroupPort, "ports":
		return profileGroupPort, true
	default:
		return "", false
	}
}

func parseProfileSearch(c *gin.Context) profileSearch {
	text := strings.TrimSpace(c.Query("search"))
	ports := parseCSVPorts(c.Query("port"))
	textPort := -1
	if text != "" {
		if pv, err := strconv.Atoi(text); err == nil && pv >= 0 && pv <= 65535 {
			textPort = pv
		}
	}
	return profileSearch{Text: text, Ports: ports, TextPort: textPort}
}

func (s profileSearch) Active() bool {
	return s.Text != "" || len(s.Ports) > 0
}

func (s profileSearch) like() string {
	return "%" + s.Text + "%"
}

func scopedProfileQuery(c *gin.Context, model interface{}) *gorm.DB {
	q := db.DB.Model(model).Where("tenant_id = ?", currentTenantID(c))
	q, _ = applyProjectScope(c, q, "project_id")
	return q
}

func applyProfileAssetSearch(query *gorm.DB, s profileSearch) *gorm.DB {
	if !s.Active() {
		return query
	}
	if s.Text != "" {
		like := s.like()
		if s.TextPort >= 0 {
			query = query.Where(
				"(target LIKE ? OR url LIKE ? OR title LIKE ? OR service LIKE ? OR protocol LIKE ? OR cert_subject LIKE ? OR port = ?)",
				like, like, like, like, like, like, s.TextPort,
			)
		} else {
			query = query.Where(
				"(target LIKE ? OR url LIKE ? OR title LIKE ? OR service LIKE ? OR protocol LIKE ? OR cert_subject LIKE ?)",
				like, like, like, like, like, like,
			)
		}
	}
	if len(s.Ports) > 0 {
		query = query.Where("port IN ?", s.Ports)
	}
	return query
}

func applyProfileVulnSearch(c *gin.Context, query *gorm.DB, s profileSearch) *gorm.DB {
	if !s.Active() {
		return query
	}
	assetSub := applyProfileAssetSearch(scopedProfileQuery(c, &db.Asset{}), s).Select("DISTINCT target")
	orSQL := "target IN (?)"
	args := []interface{}{assetSub}
	if s.Text != "" {
		like := s.like()
		orSQL += " OR target LIKE ? OR plugin LIKE ? OR description LIKE ? OR host LIKE ?"
		args = append(args, like, like, like, like)
		if s.TextPort >= 0 {
			orSQL += " OR port = ?"
			args = append(args, s.TextPort)
		}
	}
	if len(s.Ports) > 0 {
		orSQL += " OR port IN ?"
		args = append(args, s.Ports)
	}
	return query.Where("("+orSQL+")", args...)
}

func applyProfileFingerprintSearch(c *gin.Context, query *gorm.DB, s profileSearch) *gorm.DB {
	if !s.Active() {
		return query
	}
	assetSub := applyProfileAssetSearch(scopedProfileQuery(c, &db.Asset{}), s).Select("DISTINCT target")
	if s.Text == "" {
		return query.Where("target IN (?)", assetSub)
	}
	like := s.like()
	return query.Where(
		"(product_name LIKE ? OR target LIKE ? OR rule_name LIKE ? OR target IN (?))",
		like, like, like, assetSub,
	)
}

func listProfileMatchingTargets(c *gin.Context) ([]string, error) {
	s := parseProfileSearch(c)
	seen := make(map[string]struct{})
	add := func(targets []string) {
		for _, target := range targets {
			target = strings.TrimSpace(target)
			if target == "" {
				continue
			}
			seen[target] = struct{}{}
		}
	}

	var assetTargets []string
	assetQ := scopedProfileQuery(c, &db.Asset{})
	if s.Active() {
		assetQ = applyProfileAssetSearch(assetQ, s)
	}
	if err := assetQ.Distinct("target").Pluck("target", &assetTargets).Error; err != nil {
		return nil, err
	}
	add(assetTargets)
	if !s.Active() {
		return mapKeys(seen), nil
	}

	var vulnTargets []string
	if err := applyProfileVulnSearch(c, scopedProfileQuery(c, &db.Vulnerability{}), s).
		Distinct("target").Pluck("target", &vulnTargets).Error; err != nil {
		return nil, err
	}
	add(vulnTargets)

	var fpTargets []string
	if err := applyProfileFingerprintSearch(c, scopedProfileQuery(c, &db.FingerprintHit{}), s).
		Distinct("target").Pluck("target", &fpTargets).Error; err != nil {
		return nil, err
	}
	add(fpTargets)
	return mapKeys(seen), nil
}

func mapKeys(seen map[string]struct{}) []string {
	out := make([]string, 0, len(seen))
	for key := range seen {
		out = append(out, key)
	}
	return out
}

func writeProfileList(c *gin.Context, data interface{}, page, pageSize, total int, groupBy string) {
	if data == nil {
		data = []struct{}{}
	}
	c.JSON(http.StatusOK, gin.H{
		"data":      data,
		"page":      page,
		"page_size": pageSize,
		"total":     total,
		"group_by":  groupBy,
	})
}

func profilePageBounds(page, pageSize, total int) (int, int, bool) {
	if total < 0 {
		total = 0
	}
	start := (page - 1) * pageSize
	if start < 0 {
		start = 0
	}
	if start >= total {
		return start, start, false
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return start, end, true
}

func distinctHosts(targets []string) []string {
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		host := extractHost(target)
		if host == "" {
			host = strings.TrimSpace(target)
		}
		if host == "" {
			continue
		}
		seen[host] = struct{}{}
	}
	hosts := mapKeys(seen)
	sort.Strings(hosts)
	return hosts
}

func webSiteKey(host string, port int) string {
	return host + "|" + strconv.Itoa(port)
}

func parseWebSiteKey(key string) (string, int, bool) {
	key = strings.TrimSpace(key)
	idx := strings.LastIndex(key, "|")
	if idx <= 0 || idx == len(key)-1 {
		return "", 0, false
	}
	port, err := strconv.Atoi(key[idx+1:])
	if err != nil || port < 0 || port > 65535 {
		return "", 0, false
	}
	host := strings.TrimSpace(key[:idx])
	if host == "" {
		return "", 0, false
	}
	return host, port, true
}

func severityFromRank(rank int) string {
	switch rank {
	case 5:
		return "Critical"
	case 4:
		return "High"
	case 3:
		return "Medium"
	case 2:
		return "Low"
	case 1:
		return "Info"
	default:
		return "Unknown"
	}
}

func severityRankSQL() string {
	return `MAX(CASE LOWER(TRIM(COALESCE(severity, '')))
		WHEN 'critical' THEN 5
		WHEN 'high' THEN 4
		WHEN 'medium' THEN 3
		WHEN 'low' THEN 2
		WHEN 'info' THEN 1
		ELSE 0 END)`
}

func countByTarget(c *gin.Context, model interface{}, targets []string) map[string]int64 {
	if len(targets) == 0 {
		return map[string]int64{}
	}
	type targetCount struct {
		Target string
		Count  int64
	}
	var rows []targetCount
	q := scopedProfileQuery(c, model).Select("target, COUNT(*) as count").Where("target IN ?", targets).Group("target")
	if err := q.Scan(&rows).Error; err != nil {
		return map[string]int64{}
	}
	out := make(map[string]int64, len(rows))
	for _, row := range rows {
		out[row.Target] = row.Count
	}
	return out
}

func sumCounts(counts map[string]int64, targets []string) int64 {
	var total int64
	for _, target := range targets {
		total += counts[target]
	}
	return total
}
