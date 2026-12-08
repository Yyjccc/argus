package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func getProfileMembers(c *gin.Context) {
	groupBy, ok := parseProfileGroupBy(c.Query("group_by"))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported group_by"})
		return
	}
	key := strings.TrimSpace(c.Query("key"))
	if key == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "key is required"})
		return
	}
	page, pageSize := parsePagination(c, 20, 200)
	s := parseProfileSearch(c)

	var members []ProfileMember
	var total int64
	var err error
	switch groupBy {
	case profileGroupHost:
		members, total, err = listHostProfileMembers(c, key, s, page, pageSize)
	case profileGroupVuln:
		members, total, err = listVulnProfileMembers(c, key, s, page, pageSize)
	case profileGroupFingerprint:
		members, total, err = listFingerprintProfileMembers(c, key, s, page, pageSize)
	case profileGroupWeb:
		members, total, err = listWebProfileMembers(c, key, s, page, pageSize)
	case profileGroupPort:
		members, total, err = listPortProfileMembers(c, key, s, page, pageSize)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported group_by"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if members == nil {
		members = []ProfileMember{}
	}
	c.JSON(http.StatusOK, pagedResponse(members, total, page, pageSize, ""))
}

func assetMatchesHost(target, url, host string) bool {
	if extractHost(target) == host {
		return true
	}
	if url != "" && extractHost(url) == host {
		return true
	}
	return false
}

func applyHostGuessFilter(query *gorm.DB, host string) *gorm.DB {
	host = strings.TrimSpace(host)
	if host == "" {
		return query.Where("1 = 0")
	}
	return query.Where(
		"target = ? OR target LIKE ? OR target LIKE ? OR target LIKE ? OR target LIKE ? OR url LIKE ? OR url LIKE ? OR url LIKE ?",
		host,
		host+":%",
		"%://"+host,
		"%://"+host+"/%",
		"%://"+host+":%",
		"%://"+host,
		"%://"+host+"/%",
		"%://"+host+":%",
	)
}

func listHostProfileMembers(c *gin.Context, host string, s profileSearch, page, pageSize int) ([]ProfileMember, int64, error) {
	var rows []profileAssetLite
	query := applyHostGuessFilter(applyProfileAssetSearch(scopedProfileQuery(c, &db.Asset{}), s), host)
	if err := query.Select("id, target, port, title, url, service, protocol, status").
		Order("port ASC, target ASC, id ASC").
		Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	matched := make([]profileAssetLite, 0, len(rows))
	for _, row := range rows {
		if assetMatchesHost(row.Target, row.URL, host) {
			matched = append(matched, row)
		}
	}
	total := int64(len(matched))
	start, end, ok := profilePageBounds(page, pageSize, int(total))
	if !ok {
		return []ProfileMember{}, total, nil
	}
	return assetLitesToMembers(matched[start:end]), total, nil
}

func assetLitesToMembers(rows []profileAssetLite) []ProfileMember {
	members := make([]ProfileMember, 0, len(rows))
	for _, row := range rows {
		port := row.Port
		if port == 0 {
			port = resolvePortForAsset(db.Asset{Target: row.Target, Port: row.Port, URL: row.URL})
		}
		host := extractHost(row.Target)
		if host == "" {
			host = extractHost(row.URL)
		}
		members = append(members, ProfileMember{
			Host:     host,
			Target:   row.Target,
			Port:     port,
			Title:    row.Title,
			URL:      row.URL,
			Service:  row.Service,
			Protocol: row.Protocol,
			Status:   row.Status,
		})
	}
	return members
}

func listVulnProfileMembers(c *gin.Context, plugin string, s profileSearch, page, pageSize int) ([]ProfileMember, int64, error) {
	query := applyProfileVulnSearch(c, scopedProfileQuery(c, &db.Vulnerability{}), s).Where("plugin = ?", plugin)
	var total int64
	if err := query.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []db.Vulnerability
	if err := query.Session(&gorm.Session{}).
		Select("target, host, port, plugin, severity, status, matched_at").
		Order("target ASC, id ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	members := make([]ProfileMember, 0, len(rows))
	for _, row := range rows {
		host := strings.TrimSpace(row.Host)
		if host == "" {
			host = extractHost(row.Target)
		}
		members = append(members, ProfileMember{
			Host:     host,
			Target:   row.Target,
			Port:     row.Port,
			URL:      row.MatchedAt,
			Plugin:   row.Plugin,
			Severity: row.Severity,
			Status:   row.Status,
		})
	}
	return members, total, nil
}

func listFingerprintProfileMembers(c *gin.Context, product string, s profileSearch, page, pageSize int) ([]ProfileMember, int64, error) {
	query := applyProfileFingerprintSearch(c, scopedProfileQuery(c, &db.FingerprintHit{}), s).Where("product_name = ?", product)
	var total int64
	if err := query.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []db.FingerprintHit
	if err := query.Session(&gorm.Session{}).
		Select("target, product_name, rule_name").
		Order("target ASC, id ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	members := make([]ProfileMember, 0, len(rows))
	for _, row := range rows {
		members = append(members, ProfileMember{
			Host:        extractHost(row.Target),
			Target:      row.Target,
			Port:        resolvePortForAsset(db.Asset{Target: row.Target}),
			ProductName: row.ProductName,
			Protocol:    row.RuleName,
		})
	}
	return members, total, nil
}

func listWebProfileMembers(c *gin.Context, key string, s profileSearch, page, pageSize int) ([]ProfileMember, int64, error) {
	host, port, ok := parseWebSiteKey(key)
	if !ok {
		return nil, 0, nil
	}
	query, err := applyAssetKindFilter(scopedProfileQuery(c, &db.Asset{}), assetKindWeb)
	if err != nil {
		return nil, 0, err
	}
	if s.Active() {
		targets, err := listProfileMatchingTargets(c)
		if err != nil {
			return nil, 0, err
		}
		if len(targets) == 0 {
			return []ProfileMember{}, 0, nil
		}
		query = query.Where("target IN ?", targets)
	}
	var rows []profileAssetLite
	if err := query.Select("id, target, port, title, url, service, protocol, status").
		Order("target ASC, id ASC").
		Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	matched := make([]profileAssetLite, 0)
	for _, row := range rows {
		asset := db.Asset{Target: row.Target, Port: row.Port, URL: row.URL}
		rowHost := extractHost(row.Target)
		if rowHost == "" {
			rowHost = extractHost(row.URL)
		}
		if rowHost == host && resolvePortForAsset(asset) == port {
			matched = append(matched, row)
		}
	}
	total := int64(len(matched))
	start, end, ok := profilePageBounds(page, pageSize, int(total))
	if !ok {
		return []ProfileMember{}, total, nil
	}
	return assetLitesToMembers(matched[start:end]), total, nil
}

func listPortProfileMembers(c *gin.Context, key string, s profileSearch, page, pageSize int) ([]ProfileMember, int64, error) {
	port, err := strconv.Atoi(strings.TrimSpace(key))
	if err != nil || port <= 0 || port > 65535 {
		return []ProfileMember{}, 0, nil
	}
	query := scopedProfileQuery(c, &db.Asset{}).Where("port = ?", port)
	if s.Active() {
		targets, err := listProfileMatchingTargets(c)
		if err != nil {
			return nil, 0, err
		}
		if len(targets) == 0 {
			return []ProfileMember{}, 0, nil
		}
		query = query.Where("target IN ?", targets)
	}
	var total int64
	if err := query.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []profileAssetLite
	if err := query.Session(&gorm.Session{}).
		Select("id, target, port, title, url, service, protocol, status").
		Order("target ASC, id ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	return assetLitesToMembers(rows), total, nil
}
