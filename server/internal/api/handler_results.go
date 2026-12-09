package api

import (
	"errors"
	"fmt"
	"log"

	"net/http"

	"strconv"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func getVulns(c *gin.Context) {
	var vulns []db.Vulnerability
	tenantID := currentTenantID(c)
	query := db.DB.Where("tenant_id = ?", tenantID)
	query, _ = applyProjectScope(c, query, "project_id")
	if taskID := c.Query("task_id"); taskID != "" {
		query = applyTaskResultScope(c, query, taskID, reportResultVulnerability)
	}
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		query = applyVulnSearch(query, search)
	}
	query = applyCSVResultFilter(query, "severity", c.Query("severity"), true)
	query = applyCSVResultFilter(query, "plugin", c.Query("plugin"), false)
	query = applyCSVResultFilter(query, "ai_status", c.Query("ai_status"), true)
	query = applyCSVResultFilter(query, "status", c.Query("status"), true)
	query = applyCSVResultFilter(query, "host", c.Query("host"), false)
	if ports := parseCSVPorts(c.Query("port")); len(ports) > 0 {
		query = query.Where("port IN ?", ports)
	}
	query = applyResultSort(c, query, "created_at", map[string]string{
		"severity":   "severity",
		"created_at": "created_at",
		"updated_at": "updated_at",
		"target":     "target",
		"plugin":     "plugin",
		"status":     "status",
		"ai_status":  "ai_status",
		"matched_at": "matched_at",
	})
	page, pageSize, total, ok := paginateResultQuery(c, query, &db.Vulnerability{}, &vulns)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, pagedResponse(vulns, total, page, pageSize, ""))
}

// applyVulnSearch 做漏洞跨列自由文本模糊匹配（同一 term）。plugin≈nuclei
// template-id≈CVE，覆盖 CVE 检索；host 列为 Feature 新增的主机过滤维度。
// 用显式括号把 OR 组聚合，与后续 AND 过滤正确分组。
func applyVulnSearch(query *gorm.DB, search string) *gorm.DB {
	term := "%" + strings.TrimSpace(search) + "%"
	return query.Where(
		"(target LIKE ? OR plugin LIKE ? OR description LIKE ? OR host LIKE ?)",
		term, term, term, term,
	)
}

// applyAssetSearch 做资产跨列自由文本模糊匹配（同一 term）：目标/URL/标题/服务。
// 单表查询，列名无歧义，无需限定表前缀。括号聚合 OR 组，与后续 AND 过滤正确分组。
func applyAssetSearch(query *gorm.DB, search string) *gorm.DB {
	term := "%" + strings.TrimSpace(search) + "%"
	return query.Where(
		"(target LIKE ? OR url LIKE ? OR title LIKE ? OR service LIKE ?)",
		term, term, term, term,
	)
}

// parseCSVPorts 把逗号分隔的端口串解析成 int 切片，忽略空项与非法项。
// port 为整数列，单独解析为 int 绑定，避免 int vs text 绑定类型问题。
func parseCSVPorts(raw string) []int {
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if pv, err := strconv.Atoi(part); err == nil && pv >= 0 && pv <= 65535 {
			ports = append(ports, pv)
		}
	}
	return ports
}

// applyCSVResultFilter 按列做逗号分隔多值过滤。raw 形如 "a,b,!c"：普通项为包含
// （IN），"!" 前缀项为排除（<>）。lower=true 时对列与取值套 LOWER()，用于大小写
// 不敏感的枚举列（severity/status/ai_status）；插件名等标识列传 false 保持精确匹配。
// 漏洞列表服务端分页，必须由数据库过滤，避免客户端只对当前页过滤导致总数/分页错乱。
// column 只能由调用点硬编码传入，不得取自用户输入，无注入面。
func applyCSVResultFilter(query *gorm.DB, column, raw string, lower bool) *gorm.DB {
	var include, exclude []string
	for _, part := range splitResultFilterValues(raw) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.HasPrefix(part, "!") {
			if negated := strings.TrimSpace(strings.TrimPrefix(part, "!")); negated != "" {
				exclude = append(exclude, negated)
			}
			continue
		}
		include = append(include, part)
	}
	col := "TRIM(COALESCE(" + column + ", ''))"
	if lower {
		col = "LOWER(" + col + ")"
		for i := range include {
			include[i] = strings.ToLower(include[i])
		}
		for i := range exclude {
			exclude[i] = strings.ToLower(exclude[i])
		}
	}
	if len(include) > 0 {
		query = query.Where(col+" IN ?", include)
	}
	for _, value := range exclude {
		query = query.Where(col+" <> ?", value)
	}
	return query
}

func splitResultFilterValues(raw string) []string {
	var out []string
	var b strings.Builder
	inQuotes := false
	for _, r := range raw {
		switch {
		case r == '"':
			inQuotes = !inQuotes
		case r == ',' && !inQuotes:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	out = append(out, b.String())
	return out
}

// applyAssetFingerprintFilter 按指纹产品名过滤资产。raw 形如 "Apache,!Nginx"：
// 普通项为「资产关联了这些产品」，"!" 前缀项为「排除关联了这些产品的资产」。
// 资产↔指纹的权威关联在 Go 端按 endpointIdentity(host|port)+key 扩展计算
// （attachAssetFingerprints），无法纯 SQL 复刻；此处用子查询做直连匹配
// （assets.target/url = fingerprint_hits.target），覆盖标准 web 关联，
// 跨主机 retarget 别名（CDN/RealIP 交叉引用）可能漏——作为收窄过滤可接受。
// 子查询套 tenant+project+task 三层作用域，不越权；值走 ? 绑定，无注入面。
// 外表列必须限定 assets. 前缀，避免与子查询里的 target 列歧义。
func applyAssetFingerprintFilter(c *gin.Context, query *gorm.DB, raw string) *gorm.DB {
	var include, exclude []string
	for _, part := range splitResultFilterValues(raw) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.HasPrefix(part, "!") {
			if negated := strings.TrimSpace(strings.TrimPrefix(part, "!")); negated != "" {
				exclude = append(exclude, negated)
			}
			continue
		}
		include = append(include, part)
	}
	if len(include) == 0 && len(exclude) == 0 {
		return query
	}
	subquery := func(values []string) *gorm.DB {
		fp := db.DB.Model(&db.FingerprintHit{}).Select("target").Where("tenant_id = ?", currentTenantID(c))
		fp, _ = applyProjectScope(c, fp, "project_id")
		if taskID := strings.TrimSpace(c.Query("task_id")); taskID != "" {
			fp = applyTaskResultScope(c, fp, taskID, reportResultFingerprint)
		}
		return fp.Where("product_name IN ?", values)
	}
	if len(include) > 0 {
		// 每个占位符用独立子查询实例，避免同一 *gorm.DB 复用的共享状态问题。
		query = query.Where("assets.target IN (?) OR assets.url IN (?)", subquery(include), subquery(include))
	}
	for _, value := range exclude {
		query = query.Where("assets.target NOT IN (?) AND assets.url NOT IN (?)", subquery([]string{value}), subquery([]string{value}))
	}
	return query
}

// getVuln 返回单条漏洞全量字段（含 Request/Response 证据包），供结果详情查询。
// 访问收敛：requireProjectAccess + tenant + project + id。
func getVuln(c *gin.Context) {
	project, ok := requireProjectAccess(c, strings.TrimSpace(c.Query("project_id")))
	if !ok {
		return
	}
	var vuln db.Vulnerability
	if err := db.DB.Where("tenant_id = ? AND project_id = ? AND id = ?", currentTenantID(c), project.ID, c.Param("id")).First(&vuln).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "vulnerability not found"})
		return
	}
	c.JSON(http.StatusOK, vuln)
}

// getVulnFacets 返回漏洞列表过滤维度（插件/状态/AI 研判）的 distinct 值与计数，
// 供前端过滤下拉填充选项。作用域与 getVulns 一致（租户 + 项目 + 任务 + 搜索
// + severity 视图），任务取自路径 :id，保证选项与列表数据对齐；空值不计入选项。
func getVulnFacets(c *gin.Context) {
	tenantID := currentTenantID(c)
	base := func() *gorm.DB {
		query := db.DB.Model(&db.Vulnerability{}).Where("tenant_id = ?", tenantID)
		query, _ = applyProjectScope(c, query, "project_id")
		query = applyTaskResultScope(c, query, c.Param("id"), reportResultVulnerability)
		if search := strings.TrimSpace(c.Query("search")); search != "" {
			query = applyVulnSearch(query, search)
		}
		return applyCSVResultFilter(query, "severity", c.Query("severity"), true)
	}
	type facetItem struct {
		Value string `json:"value"`
		Count int64  `json:"count"`
	}
	load := func(column string) []facetItem {
		// 初始化为非空切片，保证空结果序列化为 [] 而非 null，
		// 前端 .map 渲染选项不会因 null 抛 TypeError。
		items := []facetItem{}
		err := base().
			Select(column + " AS value, COUNT(*) AS count").
			Where(column + " <> ''").
			Group(column).
			Order("count DESC").
			Scan(&items).Error
		if err != nil {
			log.Printf("[Results] vuln facets %s failed: %v", column, err)
			return []facetItem{}
		}
		return items
	}
	// port 为整数列，不能套用 "<> ''" 文本谓词，单独按 port>0 分组计数。
	loadPorts := func() []facetItem {
		var rows []struct {
			Value int   `gorm:"column:value"`
			Count int64 `gorm:"column:count"`
		}
		if err := base().
			Select("port AS value, COUNT(*) AS count").
			Where("port > 0").
			Group("port").
			Order("count DESC").
			Scan(&rows).Error; err != nil {
			log.Printf("[Results] vuln facets port failed: %v", err)
			return []facetItem{}
		}
		items := make([]facetItem, 0, len(rows))
		for _, r := range rows {
			items = append(items, facetItem{Value: strconv.Itoa(r.Value), Count: r.Count})
		}
		return items
	}
	c.JSON(http.StatusOK, gin.H{
		"plugins":     load("plugin"),
		"statuses":    load("status"),
		"ai_statuses": load("ai_status"),
		"hosts":       load("host"),
		"ports":       loadPorts(),
	})
}

// getAssetFacets 返回资产列表过滤维度（服务/指纹产品）的 distinct 值与计数，
// 供前端过滤下拉填充选项。作用域与 getAssets 对齐：租户 + 项目 + 任务(:id)
// + 跨列搜索 + kind 视图（kind 是资产的「视图」开关，对应漏洞的 severity 视图）。
// 指纹选项按 tenant+project+task 取全集，不随其它维度选择收缩（与漏洞 facets
// 口径一致）。空值初始化为 []，避免前端 .map 对 null 抛 TypeError。
func getAssetFacets(c *gin.Context) {
	tenantID := currentTenantID(c)
	type facetItem struct {
		Value string `json:"value"`
		Count int64  `json:"count"`
	}
	assetBase := func() *gorm.DB {
		query := db.DB.Model(&db.Asset{}).Where("tenant_id = ?", tenantID)
		query, _ = applyProjectScope(c, query, "project_id")
		query = applyTaskResultScope(c, query, c.Param("id"), reportResultAsset)
		if search := strings.TrimSpace(c.Query("search")); search != "" {
			query = applyAssetSearch(query, search)
		}
		return query
	}
	kind := strings.TrimSpace(c.Query("kind"))
	assetQuery, kindErr := applyAssetKindFilter(assetBase(), kind)
	if kindErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errUnknownAssetKind.Error()})
		return
	}
	services := []facetItem{}
	if err := withoutQueryOrder(assetQuery).
		Select("service AS value, COUNT(*) AS count").
		Where("service <> ''").
		Group("service").
		Order("count DESC").
		Scan(&services).Error; err != nil {
		log.Printf("[Results] asset facets service failed: %v", err)
		services = []facetItem{}
	}
	fp := db.DB.Model(&db.FingerprintHit{}).Where("tenant_id = ?", tenantID)
	fp, _ = applyProjectScope(c, fp, "project_id")
	fp = applyTaskResultScope(c, fp, c.Param("id"), reportResultFingerprint)
	fingerprints := []facetItem{}
	if err := withoutQueryOrder(fp).
		Select("product_name AS value, COUNT(*) AS count").
		Group("product_name").
		Order("count DESC").
		Scan(&fingerprints).Error; err != nil {
		log.Printf("[Results] asset facets fingerprint failed: %v", err)
		fingerprints = []facetItem{}
	}
	c.JSON(http.StatusOK, gin.H{
		"services":     services,
		"fingerprints": fingerprints,
	})
}

func getAssets(c *gin.Context) {
	var assets []db.Asset
	tenantID := currentTenantID(c)
	query := db.DB.Where("tenant_id = ?", tenantID).Order("created_at desc")
	query, _ = applyProjectScope(c, query, "project_id")
	if taskID := c.Query("task_id"); taskID != "" {
		query = applyTaskResultScope(c, query, taskID, reportResultAsset)
	}
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		query = applyAssetSearch(query, search)
	}
	query = applyCSVResultFilter(query, "service", c.Query("service"), false)
	query = applyCSVResultFilter(query, "title", c.Query("title"), true)
	query = applyAssetFingerprintFilter(c, query, c.Query("fingerprint"))
	stats, err := collectAssetResultStats(query)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	query, err = applyAssetKindFilter(query, c.Query("kind"))
	if err != nil {
		if errors.Is(err, errUnknownAssetKind) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	page, pageSize, total, ok := paginateResultQuery(c, query, &db.Asset{}, &assets)
	if !ok {
		return
	}
	items, err := attachAssetFingerprints(c, assets, stats.Resolutions)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, pagedResponseWithStats(items, total, page, pageSize, "", stats))
}

func getFingerprints(c *gin.Context) {
	var fps []db.FingerprintHit
	baseQuery := fingerprintResultQuery(c)
	if strings.EqualFold(strings.TrimSpace(c.Query("group_by")), "product") {
		getFingerprintGroups(c, baseQuery)
		return
	}
	query := baseQuery.Order("created_at desc")
	page, pageSize, total, ok := paginateResultQuery(c, query, &db.FingerprintHit{}, &fps)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, pagedResponse(fps, total, page, pageSize, ""))
}

func fingerprintResultQuery(c *gin.Context) *gorm.DB {
	tenantID := currentTenantID(c)
	query := db.DB.Model(&db.FingerprintHit{}).Where("tenant_id = ?", tenantID)
	query, _ = applyProjectScope(c, query, "project_id")
	if taskID := c.Query("task_id"); taskID != "" {
		query = applyTaskResultScope(c, query, taskID, reportResultFingerprint)
	}
	return applyFingerprintResultFilters(query, c.Query("search"), c.Query("source"))
}

func applyFingerprintResultFilters(query *gorm.DB, search, source string) *gorm.DB {
	search = strings.TrimSpace(search)
	if search != "" {
		like := "%" + search + "%"
		query = query.Where("product_name LIKE ? OR target LIKE ? OR evidence LIKE ? OR rule_name LIKE ?", like, like, like, like)
	}
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "directory", "active":
		query = query.Where(
			"(LOWER(COALESCE(rule_name, '')) IN ? OR LOWER(evidence) LIKE ? OR LOWER(evidence) LIKE ?) AND LOWER(COALESCE(rule_name, '')) NOT IN ? AND LOWER(evidence) NOT LIKE ? AND LOWER(evidence) NOT LIKE ?",
			[]string{"active-finger", "directory"},
			`%"type":"active-finger"%`,
			`%"type": "active-finger"%`,
			[]string{"dir-fallback", "behavior-probe"},
			`%[dir-fallback]%`,
			`%[behavior-probe:%`,
		)
	case "behavior":
		query = query.Where("LOWER(COALESCE(rule_name, '')) = ? OR LOWER(evidence) LIKE ?", "behavior-probe", `%[behavior-probe:%`)
	case "fallback":
		query = query.Where("LOWER(COALESCE(rule_name, '')) = ? OR LOWER(evidence) LIKE ?", "dir-fallback", `%[dir-fallback]%`)
	case "passive":
		query = query.Where(
			"LOWER(COALESCE(rule_name, '')) NOT IN ? AND LOWER(evidence) NOT LIKE ? AND LOWER(evidence) NOT LIKE ? AND LOWER(evidence) NOT LIKE ?",
			[]string{"active-finger", "directory", "dir-fallback", "behavior-probe"},
			`%"type":"active-finger"%`,
			`%[dir-fallback]%`,
			`%[behavior-probe:%`,
		)
	}
	return query
}

type fingerprintGroupTarget struct {
	ID          uint
	Target      string
	MatchedURL  string
	RuleName    string
	Source      string
	SourceLabel string
	Evidence    string `json:",omitempty"`
	HasEvidence bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type fingerprintGroup struct {
	ProductName         string
	TargetCount         int64
	DistinctTargetCount int64
	Targets             []fingerprintGroupTarget `json:",omitempty"`
	Sources             []string
	SourceLabels        []string
	FirstSeen           time.Time
	LastSeen            time.Time
}

// fingerprintSourceSelectSQL classifies a hit's source in SQL so group
// metadata can be aggregated without shipping evidence blobs to the API.
func fingerprintSourceSelectSQL() string {
	return `CASE
		WHEN LOWER(COALESCE(rule_name, '')) = 'dir-fallback' OR LOWER(COALESCE(evidence, '')) LIKE '%[dir-fallback]%' THEN 'fallback'
		WHEN LOWER(COALESCE(rule_name, '')) = 'behavior-probe' OR LOWER(COALESCE(evidence, '')) LIKE '%[behavior-probe:%' THEN 'behavior'
		WHEN LOWER(COALESCE(rule_name, '')) = 'active-finger' OR LOWER(COALESCE(evidence, '')) LIKE '%"type":"active-finger"%' OR LOWER(COALESCE(evidence, '')) LIKE '%"type": "active-finger"%' THEN 'directory'
		ELSE 'passive'
	END`
}

func getFingerprintGroups(c *gin.Context, query *gorm.DB) {
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		query = query.Where("product_name LIKE ?", "%"+search+"%")
	}
	page, pageSize := parsePagination(c, 20, 200)
	totalQuery := query.Session(&gorm.Session{}).
		Select("product_name").
		Group("product_name")

	var total int64
	if err := db.DB.Table("(?) as grouped", totalQuery).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	type groupRow struct {
		ProductName         string
		TargetCount         int64
		DistinctTargetCount int64
	}
	rows := make([]groupRow, 0)
	if err := query.Session(&gorm.Session{}).
		Select("product_name, COUNT(*) as target_count, COUNT(DISTINCT target) as distinct_target_count").
		Group("product_name").
		Order("target_count DESC, product_name ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Scan(&rows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	productNames := make([]string, 0, len(rows))
	groups := make([]fingerprintGroup, 0, len(rows))
	for _, row := range rows {
		groups = append(groups, fingerprintGroup{
			ProductName:         row.ProductName,
			TargetCount:         row.TargetCount,
			DistinctTargetCount: row.DistinctTargetCount,
		})
		productNames = append(productNames, row.ProductName)
	}

	if len(productNames) > 0 {
		type sourceRow struct {
			ProductName string
			Source      string
		}
		sourceExpr := fingerprintSourceSelectSQL()
		sourceRows := make([]sourceRow, 0)
		if err := query.Session(&gorm.Session{}).
			Select("product_name, "+sourceExpr+" AS source").
			Where("product_name IN ?", productNames).
			Group("product_name, " + sourceExpr).
			Scan(&sourceRows).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		sourcesByProduct := make(map[string][]string, len(productNames))
		for _, row := range sourceRows {
			sourcesByProduct[row.ProductName] = append(sourcesByProduct[row.ProductName], row.Source)
		}
		for i := range groups {
			groups[i].Sources = db.UniqueFingerprintSources(sourcesByProduct[groups[i].ProductName])
			groups[i].SourceLabels = db.FingerprintSourceLabels(groups[i].Sources)
		}

		// Load first/last seen from ordinary timestamp columns so SQLite tests
		// and Postgres both scan cleanly. Evidence is not selected.
		type timeRow struct {
			ProductName string
			CreatedAt   time.Time
			UpdatedAt   time.Time
		}
		timeRows := make([]timeRow, 0)
		if err := query.Session(&gorm.Session{}).
			Model(&db.FingerprintHit{}).
			Select("product_name, created_at, updated_at").
			Where("product_name IN ?", productNames).
			Find(&timeRows).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		groupIndexByProduct := make(map[string]int, len(groups))
		for i, group := range groups {
			groupIndexByProduct[group.ProductName] = i
		}
		for _, row := range timeRows {
			idx, ok := groupIndexByProduct[row.ProductName]
			if !ok {
				continue
			}
			group := &groups[idx]
			if group.FirstSeen.IsZero() || row.CreatedAt.Before(group.FirstSeen) {
				group.FirstSeen = row.CreatedAt
			}
			if group.LastSeen.IsZero() || row.UpdatedAt.After(group.LastSeen) {
				group.LastSeen = row.UpdatedAt
			}
		}
	}

	c.JSON(http.StatusOK, pagedResponseWithStats(groups, total, page, pageSize, "", fingerprintGroupStats(query)))
}

func buildFingerprintGroupTarget(hit db.FingerprintHit, includeEvidence bool) fingerprintGroupTarget {
	source := db.ClassifyFingerprintSource(hit.RuleName, hit.Evidence)
	item := fingerprintGroupTarget{
		ID:          hit.ID,
		Target:      hit.Target,
		MatchedURL:  db.FingerprintMatchedURL(hit.Target, hit.Evidence),
		RuleName:    hit.RuleName,
		Source:      source,
		SourceLabel: db.FingerprintSourceLabel(source),
		HasEvidence: strings.TrimSpace(hit.Evidence) != "",
		CreatedAt:   hit.CreatedAt,
		UpdatedAt:   hit.UpdatedAt,
	}
	if includeEvidence {
		item.Evidence = hit.Evidence
	}
	return item
}

func getFingerprintGroupTargets(c *gin.Context) {
	productName := strings.TrimSpace(c.Query("product_name"))
	if productName == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "product_name is required"})
		return
	}
	includeEvidence := parseBoolQuery(c.Query("include_evidence"))
	query := fingerprintResultQuery(c).Where("product_name = ?", productName)
	page, pageSize := parsePagination(c, 20, 200)

	var total int64
	if err := query.Session(&gorm.Session{}).Model(&db.FingerprintHit{}).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	hits := make([]db.FingerprintHit, 0)
	if err := query.Session(&gorm.Session{}).
		Order("target ASC, created_at ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Find(&hits).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	targets := make([]fingerprintGroupTarget, 0, len(hits))
	for _, hit := range hits {
		targets = append(targets, buildFingerprintGroupTarget(hit, includeEvidence))
	}
	c.JSON(http.StatusOK, pagedResponse(targets, total, page, pageSize, ""))
}

func getFingerprintTargetEvidence(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id is required"})
		return
	}
	query := fingerprintResultQuery(c)
	var hit db.FingerprintHit
	if err := query.Session(&gorm.Session{}).Where("id = ?", id).First(&hit).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "fingerprint not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ID": hit.ID, "Evidence": hit.Evidence})
}

// fingerprintGroupStats aggregates hit counts over the same scoped (and
// search-filtered) query used for grouping, independent of pagination.
func fingerprintGroupStats(query *gorm.DB) struct {
	TotalHits       int64 `json:"total_hits"`
	DistinctTargets int64 `json:"distinct_targets"`
} {
	var stats struct {
		TotalHits       int64 `json:"total_hits"`
		DistinctTargets int64 `json:"distinct_targets"`
	}
	query.Session(&gorm.Session{}).Model(&db.FingerprintHit{}).
		Select("COUNT(*) AS total_hits, COUNT(DISTINCT target) AS distinct_targets").
		Scan(&stats)
	return stats
}

// applyResultSort applies an optional sort clause from query parameters.
// supported maps frontend sort field names to database column/expression names.
// For severity, it uses a CASE expression so the order reflects actual risk
// (critical > high > medium > low > info > unknown) instead of alphabetical.
func applyResultSort(c *gin.Context, query *gorm.DB, defaultField string, supported map[string]string) *gorm.DB {
	sortField := strings.TrimSpace(c.Query("sort"))
	if sortField == "" {
		sortField = defaultField
	}
	sortField = strings.ToLower(sortField)

	sortOrder := strings.ToLower(strings.TrimSpace(c.Query("order")))
	if sortOrder != "asc" && sortOrder != "desc" {
		sortOrder = "desc"
	}

	column, ok := supported[sortField]
	if !ok {
		column = defaultField
	}

	if column == "severity" {
		return query.Order(fmt.Sprintf(
			"CASE LOWER(severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END %s",
			sortOrder,
		))
	}
	return query.Order(fmt.Sprintf("%s %s", column, sortOrder))
}

func paginateResultQuery(c *gin.Context, query *gorm.DB, model interface{}, dest interface{}) (int, int, int64, bool) {
	page, pageSize := parsePagination(c, 20, 200)
	var total int64
	if err := query.Session(&gorm.Session{}).Model(model).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return page, pageSize, 0, false
	}
	if total == 0 {
		page = 1
	} else if lastPage := int((total + int64(pageSize) - 1) / int64(pageSize)); page > lastPage {
		page = lastPage
	}
	if err := query.Session(&gorm.Session{}).Limit(pageSize).Offset((page - 1) * pageSize).Find(dest).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return page, pageSize, total, false
	}
	return page, pageSize, total, true
}
