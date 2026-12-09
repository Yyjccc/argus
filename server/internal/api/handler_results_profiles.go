package api

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/server/internal/storage"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// HostProfile 以主机(IP/域名)为单位聚合的画像
type HostProfile struct {
	Host             string              `json:"host"`
	Ports            []PortInfo          `json:"ports"`
	Assets           []db.Asset          `json:"assets"`
	Fingerprints     []db.FingerprintHit `json:"fingerprints"`
	Vulns            []db.Vulnerability  `json:"vulns"`
	AssetCount       int64               `json:"asset_count"`
	FingerprintCount int64               `json:"fingerprint_count"`
	VulnCount        int64               `json:"vuln_count"`
}

// PortInfo 是某主机上一个端口的聚合视图：跨阶段（PortScan/Nmap/Web 等）按端口号
// 合并成一行。Transport/StatusCode 从 Asset.Service（如 "http/200"）派生。
type PortInfo struct {
	Port       int      `json:"port"`
	Transport  string   `json:"transport"`   // 应用协议/方案: http/https/tcp/...
	Service    string   `json:"service"`     // 合并后的最佳 Service 原值, 如 http/200
	StatusCode int      `json:"status_code"` // HTTP 状态码, 未知=0
	Title      string   `json:"title"`
	URL        string   `json:"url"`
	Stages     []string `json:"stages"`    // 去重保序的阶段标签, 如 ["PortScan","Nmap","Web"]
	AssetIDs   []uint   `json:"asset_ids"` // 该端口贡献的 Asset.ID（前端详情抽屉过滤用）
}

// resolvePortForAsset 从 Asset.Port 或 Target 字符串解析端口号，解析失败返回 0。
func resolvePortForAsset(a db.Asset) int {
	if a.Port != 0 {
		return a.Port
	}
	if a.Target == "" {
		return 0
	}
	if u, err := url.Parse(a.Target); err == nil && u.Port() != "" {
		if pv, e := strconv.Atoi(u.Port()); e == nil {
			return pv
		}
	}
	if _, portStr, err := net.SplitHostPort(a.Target); err == nil {
		if pv, e := strconv.Atoi(portStr); e == nil {
			return pv
		}
	}
	return 0
}

// wellKnownPortTransports 兜底：Service/URL 都拿不到协议时按知名端口推断。
var wellKnownPortTransports = map[int]string{
	80: "http", 81: "http", 8080: "http", 8081: "http", 8000: "http",
	8888: "http", 8008: "http", 8088: "http", 8090: "http",
	443: "https", 8443: "https", 4443: "https",
	53: "dns", 22: "ssh", 21: "ftp", 25: "smtp", 110: "pop3", 143: "imap",
	3306: "mysql", 5432: "postgres", 6379: "redis", 27017: "mongodb",
}

// parseService 从 Asset.Service（如 "http/200"）拆出应用协议与 HTTP 状态码。
// 状态码仅当第二段能解析为 100–599 的整数时采纳。拿不到协议时按
// URL scheme → 知名端口 → "tcp" 兜底。
func parseService(a db.Asset) (transport string, statusCode int) {
	service := strings.TrimSpace(a.Service)
	parts := strings.SplitN(service, "/", 2)
	transport = strings.ToLower(strings.TrimSpace(parts[0]))
	if len(parts) == 2 {
		if code, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && code >= 100 && code <= 599 {
			statusCode = code
		}
	}
	if transport != "" {
		return transport, statusCode
	}
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil && u.Scheme != "" {
			return strings.ToLower(u.Scheme), statusCode
		}
	}
	if tk, ok := wellKnownPortTransports[a.Port]; ok {
		return tk, statusCode
	}
	if port := resolvePortForAsset(a); port != 0 {
		if tk, ok := wellKnownPortTransports[port]; ok {
			return tk, statusCode
		}
	}
	return "tcp", statusCode
}

// serviceRank 给 Service 质量打分：有状态码 > 仅有协议 > 空，用于合并择优。
func serviceRank(service string) int {
	parts := strings.SplitN(strings.TrimSpace(service), "/", 2)
	if len(parts) == 2 {
		if code, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && code >= 100 && code <= 599 {
			return 3
		}
	}
	if strings.TrimSpace(parts[0]) != "" {
		return 2
	}
	return 1
}

// extractHost 从 target 字符串中提取主机部分 (IP 或域名)
// 支持格式: "1.2.3.4:80", "http://example.com:8080", "example.com"
func extractHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return target
	}
	// URL 格式
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			return u.Hostname()
		}
	}
	// IP:Port 或 IP:Port:Extra 格式
	if host, _, err := net.SplitHostPort(target); err == nil {
		return host
	}
	// 可能是 IP:Port:Proto 三段式
	parts := strings.Split(target, ":")
	if len(parts) >= 2 {
		if ip := net.ParseIP(parts[0]); ip != nil {
			return parts[0]
		}
	}
	return target
}

func getProfiles(c *gin.Context) {
	groupBy, ok := parseProfileGroupBy(c.Query("group_by"))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported group_by"})
		return
	}
	switch groupBy {
	case profileGroupVuln:
		getProfileVulnGroups(c)
	case profileGroupFingerprint:
		getProfileFingerprintGroups(c)
	case profileGroupWeb:
		getProfileWebGroups(c)
	case profileGroupPort:
		getProfilePortGroups(c)
	default:
		getProfileHostGroups(c)
	}
}

func exportVulns(c *gin.Context) {
	var vulns []db.Vulnerability
	tenantID := currentTenantID(c)
	query := db.DB.Model(&db.Vulnerability{}).Where("tenant_id = ?", tenantID)
	query = applyReportResultScope(c, query, reportResultVulnerability)
	query.Find(&vulns)

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{"TenantID", "ProjectID", "TaskID", "Target", "Plugin", "Severity", "DetectedAt"})
	for _, v := range vulns {
		_ = writer.Write([]string{v.TenantID, v.ProjectID, v.TaskID, v.Target, v.Plugin, v.Severity, v.CreatedAt.Format(time.RFC3339)})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	recordReportExport(c, tenantID, "vulnerabilities", "vulnerabilities.csv", buf.Bytes())

	c.Writer.Header().Set("Content-Type", "text/csv")
	c.Writer.Header().Set("Content-Disposition", "attachment;filename=vulnerabilities.csv")
	c.Data(http.StatusOK, "text/csv", buf.Bytes())
}

func exportAssets(c *gin.Context) {
	var assets []db.Asset
	tenantID := currentTenantID(c)
	query := db.DB.Model(&db.Asset{}).Where("tenant_id = ?", tenantID)
	query = applyReportResultScope(c, query, reportResultAsset)
	query, err := applyAssetKindFilter(query, c.Query("kind"))
	if err != nil {
		if errors.Is(err, errUnknownAssetKind) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	query.Find(&assets)

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{"TenantID", "ProjectID", "TaskID", "Target", "Protocol", "Port", "URL", "Title", "Service", "DetectedAt"})
	for _, a := range assets {
		_ = writer.Write([]string{a.TenantID, a.ProjectID, a.TaskID, a.Target, a.Protocol, strconv.Itoa(a.Port), a.URL, a.Title, a.Service, a.CreatedAt.Format(time.RFC3339)})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	recordReportExport(c, tenantID, "assets", "assets.csv", buf.Bytes())

	c.Writer.Header().Set("Content-Type", "text/csv")
	c.Writer.Header().Set("Content-Disposition", "attachment;filename=assets.csv")
	c.Data(http.StatusOK, "text/csv", buf.Bytes())
}

func exportFingerprints(c *gin.Context) {
	var fps []db.FingerprintHit
	tenantID := currentTenantID(c)
	query := db.DB.Model(&db.FingerprintHit{}).Where("tenant_id = ?", tenantID)
	query = applyReportResultScope(c, query, reportResultFingerprint)
	query = applyFingerprintResultFilters(query, c.Query("search"), c.Query("source"))
	query.Find(&fps)

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{"TenantID", "ProjectID", "TaskID", "Target", "MatchedURL", "ProductName", "RuleName", "Source", "SourceLabel", "DetectedAt"})
	for _, f := range fps {
		source := db.ClassifyFingerprintSource(f.RuleName, f.Evidence)
		_ = writer.Write([]string{
			f.TenantID, f.ProjectID, f.TaskID, f.Target, db.FingerprintMatchedURL(f.Target, f.Evidence),
			f.ProductName, f.RuleName, source, db.FingerprintSourceLabel(source), f.CreatedAt.Format(time.RFC3339),
		})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	recordReportExport(c, tenantID, "fingerprints", "fingerprints.csv", buf.Bytes())

	c.Writer.Header().Set("Content-Type", "text/csv")
	c.Writer.Header().Set("Content-Disposition", "attachment;filename=fingerprints.csv")
	c.Data(http.StatusOK, "text/csv", buf.Bytes())
}

type reportResultKind uint8

const (
	reportResultVulnerability reportResultKind = iota
	reportResultAsset
	reportResultFingerprint
)

type reportResultReuseSource struct {
	SourceAttemptID string
	Target          string
	AttemptStatus   string
}

func applyReportResultScope(c *gin.Context, query *gorm.DB, kind reportResultKind) *gorm.DB {
	query, _ = applyProjectScope(c, query, "project_id")
	if taskID := strings.TrimSpace(c.Query("task_id")); taskID != "" {
		query = applyTaskResultScope(c, query, taskID, kind)
	}
	return query
}

func applyTaskResultScope(c *gin.Context, query *gorm.DB, taskID string, kind reportResultKind) *gorm.DB {
	scopedTaskIDs := resolveAccessibleTaskIDs(c, taskID)
	if len(scopedTaskIDs) == 0 {
		return query.Where("1 = 0")
	}
	taskScope := db.DB.Where("task_id IN ?", scopedTaskIDs)
	if kind == reportResultVulnerability {
		return query.Where(taskScope)
	}

	tenantID := currentTenantID(c)
	var root db.RootTask
	if err := db.DB.Select("id", "project_id").Where("id = ? AND tenant_id = ?", taskID, tenantID).First(&root).Error; err != nil {
		return query.Where(taskScope)
	}

	stages := []string{string(scanplan.StageFingerprint)}
	if kind == reportResultAsset {
		stages = []string{
			string(scanplan.StageSubdomainDiscovery),
			string(scanplan.StageCDNClassification), string(scanplan.StageICMPDiscovery),
			string(scanplan.StageTCPLiveness), string(scanplan.StagePortScan),
			string(scanplan.StageProtocolIdentify), string(scanplan.StageHTTPProbe),
			string(scanplan.StageHostBinding), string(scanplan.StageDirectoryProbe),
		}
	}
	var sources []reportResultReuseSource
	if err := db.DB.WithContext(c.Request.Context()).Table("task_coverage_links AS l").Distinct().
		Select("l.source_attempt_id, c.normalized_target AS target, source.status AS attempt_status").
		Joins("JOIN scan_coverages AS c ON c.id = l.coverage_id AND c.tenant_id = l.tenant_id AND c.project_id = l.project_id").
		Joins("JOIN sub_tasks AS source ON source.id = l.source_attempt_id AND source.tenant_id = l.tenant_id AND source.project_id = l.project_id AND source.root_task_id = l.source_task_id").
		Where("l.tenant_id = ? AND l.project_id = ? AND l.root_task_id = ? AND l.link_type = ? AND l.status = ?", tenantID, root.ProjectID, root.ID, "reused", "active").
		Where("c.stage IN ? AND c.status = ?", stages, string(scanplan.CoverageComplete)).
		Where("c.source_task_id = l.source_task_id AND c.source_batch_id = l.source_batch_id AND c.source_attempt_id = l.source_attempt_id").
		Where("c.valid_until IS NULL OR c.valid_until > ?", time.Now().UTC()).
		Scan(&sources).Error; err != nil {
		log.Printf("[Results] failed to load reusable result scope for task %s: %v", taskID, err)
		return query.Where(taskScope)
	}
	seen := make(map[string]struct{}, len(sources))
	for _, source := range sources {
		if db.CanonicalAttemptState(source.AttemptStatus) != db.AttemptStateCompleted {
			continue
		}
		source.SourceAttemptID = strings.TrimSpace(source.SourceAttemptID)
		source.Target = strings.TrimSpace(source.Target)
		if source.SourceAttemptID == "" || source.Target == "" {
			continue
		}
		key := source.SourceAttemptID + "\x00" + source.Target
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		taskScope = taskScope.Or("task_id = ? AND target = ?", source.SourceAttemptID, source.Target)
	}
	return query.Where(taskScope)
}

func recordReportExport(c *gin.Context, tenantID, reportType, fileName string, content []byte) {
	store, err := storage.NewLocalStore(routerRuntime().ObjectStorageRoot)
	if err != nil {
		log.Printf("[Report] storage unavailable: %v", err)
		return
	}
	now := time.Now().UTC()
	format := "csv"
	if strings.HasSuffix(strings.ToLower(fileName), ".xlsx") {
		format = "xlsx"
	}
	key := fmt.Sprintf("reports/%s/%s-%s.%s", tenantID, reportType, now.Format("20060102T150405Z"), format)
	obj, err := store.Put(c.Request.Context(), key, bytes.NewReader(content))
	if err != nil {
		log.Printf("[Report] failed to persist export %s: %v", key, err)
		return
	}
	report := db.Report{
		ID:        fmt.Sprintf("%s:%d", tenantID, now.UnixNano()),
		ProjectID: strings.TrimSpace(c.Query("project_id")),
		Name:      fileName,
		Type:      reportType,
		Format:    format,
		FileURL:   "local://" + obj.Key,
		Status:    "ready",
		CreatedBy: currentUserID(c),
		CreatedAt: now,
	}
	if err := db.DB.Create(&report).Error; err != nil {
		log.Printf("[Report] failed to record export metadata %s: %v", report.ID, err)
	}
}
