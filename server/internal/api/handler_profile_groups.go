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

func getProfileHostGroups(c *gin.Context) {
	page, pageSize := parsePagination(c, 20, 200)
	allTargets, err := listProfileMatchingTargets(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	hostTargetsMap := make(map[string][]string)
	for _, target := range allTargets {
		host := extractHost(target)
		if host == "" {
			host = strings.TrimSpace(target)
		}
		if host == "" {
			continue
		}
		hostTargetsMap[host] = append(hostTargetsMap[host], target)
	}
	allHosts := make([]string, 0, len(hostTargetsMap))
	for host := range hostTargetsMap {
		allHosts = append(allHosts, host)
	}
	sort.Strings(allHosts)
	totalHosts := len(allHosts)
	start, end, ok := profilePageBounds(page, pageSize, totalHosts)
	if !ok {
		writeProfileList(c, []HostProfile{}, page, pageSize, totalHosts, profileGroupHost)
		return
	}
	pagedHosts := allHosts[start:end]

	var pagedTargets []string
	for _, host := range pagedHosts {
		pagedTargets = append(pagedTargets, hostTargetsMap[host]...)
	}
	if len(pagedTargets) == 0 {
		writeProfileList(c, []HostProfile{}, page, pageSize, totalHosts, profileGroupHost)
		return
	}

	assetCounts := countByTarget(c, &db.Asset{}, pagedTargets)
	fpCounts := countByTarget(c, &db.FingerprintHit{}, pagedTargets)
	vulnCounts := countByTarget(c, &db.Vulnerability{}, pagedTargets)

	var assets []db.Asset
	if err := scopedProfileQuery(c, &db.Asset{}).Where("target IN ?", pagedTargets).
		Order("created_at desc").Limit(profileDetailLimit).Find(&assets).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var fps []db.FingerprintHit
	if err := scopedProfileQuery(c, &db.FingerprintHit{}).Where("target IN ?", pagedTargets).
		Order("created_at desc").Limit(profileDetailLimit).Find(&fps).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var vulns []db.Vulnerability
	if err := scopedProfileQuery(c, &db.Vulnerability{}).Where("target IN ?", pagedTargets).
		Order("created_at desc").Limit(profileDetailLimit).Find(&vulns).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	profiles := make([]HostProfile, 0, len(pagedHosts))
	for _, host := range pagedHosts {
		hp := HostProfile{Host: host}
		targets := hostTargetsMap[host]
		targetSet := make(map[string]bool, len(targets))
		for _, target := range targets {
			targetSet[target] = true
			hp.AssetCount += assetCounts[target]
			hp.FingerprintCount += fpCounts[target]
			hp.VulnCount += vulnCounts[target]
		}

		portByNum := make(map[int]*PortInfo)
		var portOrder []int
		for _, a := range assets {
			if !targetSet[a.Target] {
				continue
			}
			hp.Assets = append(hp.Assets, a)
			resolvedPort := resolvePortForAsset(a)
			if resolvedPort == 0 {
				continue
			}
			transport, statusCode := parseService(a)
			info, exists := portByNum[resolvedPort]
			if !exists {
				info = &PortInfo{Port: resolvedPort, Transport: transport, Service: a.Service, StatusCode: statusCode, Title: a.Title, URL: a.URL}
				portByNum[resolvedPort] = info
				portOrder = append(portOrder, resolvedPort)
			} else {
				if a.URL != "" {
					if info.URL == "" || info.Title == "" {
						if a.Title != "" {
							info.Title = a.Title
						}
						info.URL = a.URL
					}
				} else if info.Title == "" && a.Title != "" {
					info.Title = a.Title
				}
				if serviceRank(a.Service) > serviceRank(info.Service) {
					info.Service = a.Service
				}
				if info.StatusCode == 0 && statusCode != 0 {
					info.StatusCode = statusCode
					if info.Transport == "" || info.Transport == "tcp" {
						info.Transport = transport
					}
				}
			}
			stageSeen := false
			for _, stage := range info.Stages {
				if stage == a.Protocol {
					stageSeen = true
					break
				}
			}
			if !stageSeen {
				info.Stages = append(info.Stages, a.Protocol)
			}
			info.AssetIDs = append(info.AssetIDs, a.ID)
		}
		for _, port := range portOrder {
			hp.Ports = append(hp.Ports, *portByNum[port])
		}
		for _, f := range fps {
			if targetSet[f.Target] {
				hp.Fingerprints = append(hp.Fingerprints, f)
			}
		}
		for _, v := range vulns {
			if targetSet[v.Target] {
				hp.Vulns = append(hp.Vulns, v)
			}
		}
		sort.Slice(hp.Ports, func(i, j int) bool { return hp.Ports[i].Port < hp.Ports[j].Port })
		if hp.Assets == nil {
			hp.Assets = []db.Asset{}
		}
		if hp.Fingerprints == nil {
			hp.Fingerprints = []db.FingerprintHit{}
		}
		if hp.Vulns == nil {
			hp.Vulns = []db.Vulnerability{}
		}
		profiles = append(profiles, hp)
	}
	writeProfileList(c, profiles, page, pageSize, totalHosts, profileGroupHost)
}

func getProfileVulnGroups(c *gin.Context) {
	s := parseProfileSearch(c)
	page, pageSize := parsePagination(c, 20, 200)
	query := applyProfileVulnSearch(c, scopedProfileQuery(c, &db.Vulnerability{}), s)

	totalQuery := query.Session(&gorm.Session{}).Select("plugin").Group("plugin")
	var total int64
	if err := db.DB.Table("(?) as grouped", totalQuery).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	type groupRow struct {
		Plugin       string
		SeverityRank int
		VulnCount    int64
		TargetCount  int64
	}
	rows := make([]groupRow, 0)
	if err := query.Session(&gorm.Session{}).
		Select("plugin, " + severityRankSQL() + " as severity_rank, COUNT(*) as vuln_count, COUNT(DISTINCT target) as target_count").
		Group("plugin").
		Order("vuln_count DESC, plugin ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Scan(&rows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	plugins := make([]string, 0, len(rows))
	groups := make([]ProfileVulnGroup, 0, len(rows))
	for _, row := range rows {
		plugins = append(plugins, row.Plugin)
		groups = append(groups, ProfileVulnGroup{
			Key:         row.Plugin,
			Plugin:      row.Plugin,
			Severity:    severityFromRank(row.SeverityRank),
			VulnCount:   row.VulnCount,
			TargetCount: row.TargetCount,
		})
	}
	if len(plugins) > 0 {
		var targets []struct {
			Plugin string
			Target string
		}
		if err := query.Session(&gorm.Session{}).
			Select("plugin, target").
			Where("plugin IN ?", plugins).
			Group("plugin, target").
			Scan(&targets).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		byPlugin := make(map[string][]string, len(plugins))
		for _, row := range targets {
			byPlugin[row.Plugin] = append(byPlugin[row.Plugin], row.Target)
		}
		for i := range groups {
			groups[i].HostCount = int64(len(distinctHosts(byPlugin[groups[i].Plugin])))
		}
	}
	writeProfileList(c, groups, page, pageSize, int(total), profileGroupVuln)
}

func getProfileFingerprintGroups(c *gin.Context) {
	s := parseProfileSearch(c)
	page, pageSize := parsePagination(c, 20, 200)
	query := applyProfileFingerprintSearch(c, scopedProfileQuery(c, &db.FingerprintHit{}), s)

	totalQuery := query.Session(&gorm.Session{}).Select("product_name").Group("product_name")
	var total int64
	if err := db.DB.Table("(?) as grouped", totalQuery).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	type groupRow struct {
		ProductName string
		HitCount    int64
		TargetCount int64
	}
	rows := make([]groupRow, 0)
	if err := query.Session(&gorm.Session{}).
		Select("product_name, COUNT(*) as hit_count, COUNT(DISTINCT target) as target_count").
		Group("product_name").
		Order("hit_count DESC, product_name ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Scan(&rows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	products := make([]string, 0, len(rows))
	groups := make([]ProfileFingerprintGroup, 0, len(rows))
	for _, row := range rows {
		products = append(products, row.ProductName)
		groups = append(groups, ProfileFingerprintGroup{
			Key:         row.ProductName,
			ProductName: row.ProductName,
			HitCount:    row.HitCount,
			TargetCount: row.TargetCount,
		})
	}
	if len(products) > 0 {
		var targets []struct {
			ProductName string
			Target      string
		}
		if err := query.Session(&gorm.Session{}).
			Select("product_name, target").
			Where("product_name IN ?", products).
			Group("product_name, target").
			Scan(&targets).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		byProduct := make(map[string][]string, len(products))
		for _, row := range targets {
			byProduct[row.ProductName] = append(byProduct[row.ProductName], row.Target)
		}
		for i := range groups {
			groups[i].HostCount = int64(len(distinctHosts(byProduct[groups[i].ProductName])))
		}
	}
	writeProfileList(c, groups, page, pageSize, int(total), profileGroupFingerprint)
}

type profileAssetLite struct {
	ID       uint
	Target   string
	Port     int
	Title    string
	URL      string
	Service  string
	Protocol string
	Status   string
}

func getProfileWebGroups(c *gin.Context) {
	s := parseProfileSearch(c)
	page, pageSize := parsePagination(c, 20, 200)
	query, err := applyAssetKindFilter(scopedProfileQuery(c, &db.Asset{}), assetKindWeb)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if s.Active() {
		targets, err := listProfileMatchingTargets(c)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if len(targets) == 0 {
			writeProfileList(c, []ProfileWebGroup{}, page, pageSize, 0, profileGroupWeb)
			return
		}
		query = query.Where("target IN ?", targets)
	}

	var rows []profileAssetLite
	if err := query.Select("id, target, port, title, url, service, protocol, status").
		Find(&rows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	type siteAgg struct {
		Host       string
		Port       int
		Title      string
		URL        string
		Transport  string
		Service    string
		StatusCode int
		AssetCount int64
		Targets    []string
	}
	sites := make(map[string]*siteAgg)
	order := make([]string, 0)
	for _, row := range rows {
		asset := db.Asset{Target: row.Target, Port: row.Port, Title: row.Title, URL: row.URL, Service: row.Service, Protocol: row.Protocol}
		host := extractHost(row.Target)
		if host == "" {
			host = extractHost(row.URL)
		}
		if host == "" {
			host = strings.TrimSpace(row.Target)
		}
		if host == "" {
			continue
		}
		port := resolvePortForAsset(asset)
		key := webSiteKey(host, port)
		agg, exists := sites[key]
		if !exists {
			transport, statusCode := parseService(asset)
			agg = &siteAgg{Host: host, Port: port, Title: row.Title, URL: row.URL, Transport: transport, Service: row.Service, StatusCode: statusCode}
			sites[key] = agg
			order = append(order, key)
		}
		agg.AssetCount++
		agg.Targets = append(agg.Targets, row.Target)
		if (agg.Title == "" && row.Title != "") || (agg.URL == "" && row.URL != "") {
			if row.Title != "" {
				agg.Title = row.Title
			}
			if row.URL != "" {
				agg.URL = row.URL
			}
		}
		if serviceRank(row.Service) > serviceRank(agg.Service) {
			agg.Service = row.Service
		}
		transport, statusCode := parseService(asset)
		if agg.StatusCode == 0 && statusCode != 0 {
			agg.StatusCode = statusCode
		}
		if (agg.Transport == "" || agg.Transport == "tcp") && transport != "" {
			agg.Transport = transport
		}
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := sites[order[i]], sites[order[j]]
		if a.AssetCount != b.AssetCount {
			return a.AssetCount > b.AssetCount
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Port < b.Port
	})
	total := len(order)
	start, end, ok := profilePageBounds(page, pageSize, total)
	if !ok {
		writeProfileList(c, []ProfileWebGroup{}, page, pageSize, total, profileGroupWeb)
		return
	}
	pagedKeys := order[start:end]
	var pagedTargets []string
	for _, key := range pagedKeys {
		pagedTargets = append(pagedTargets, uniqueStrings(sites[key].Targets)...)
	}
	fpCounts := countByTarget(c, &db.FingerprintHit{}, pagedTargets)
	vulnCounts := countByTarget(c, &db.Vulnerability{}, pagedTargets)
	groups := make([]ProfileWebGroup, 0, len(pagedKeys))
	for _, key := range pagedKeys {
		agg := sites[key]
		targets := uniqueStrings(agg.Targets)
		groups = append(groups, ProfileWebGroup{
			Key:              key,
			Host:             agg.Host,
			Port:             agg.Port,
			Title:            agg.Title,
			URL:              agg.URL,
			Transport:        agg.Transport,
			Service:          agg.Service,
			StatusCode:       agg.StatusCode,
			AssetCount:       agg.AssetCount,
			FingerprintCount: sumCounts(fpCounts, targets),
			VulnCount:        sumCounts(vulnCounts, targets),
		})
	}
	writeProfileList(c, groups, page, pageSize, total, profileGroupWeb)
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func getProfilePortGroups(c *gin.Context) {
	s := parseProfileSearch(c)
	page, pageSize := parsePagination(c, 20, 200)
	query := scopedProfileQuery(c, &db.Asset{}).Where("port > 0")
	if s.Active() {
		targets, err := listProfileMatchingTargets(c)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if len(targets) == 0 {
			writeProfileList(c, []ProfilePortGroup{}, page, pageSize, 0, profileGroupPort)
			return
		}
		query = query.Where("target IN ?", targets)
	}

	totalQuery := query.Session(&gorm.Session{}).Select("port").Group("port")
	var total int64
	if err := db.DB.Table("(?) as grouped", totalQuery).Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	type groupRow struct {
		Port        int
		AssetCount  int64
		TargetCount int64
	}
	rows := make([]groupRow, 0)
	if err := query.Session(&gorm.Session{}).
		Select("port, COUNT(*) as asset_count, COUNT(DISTINCT target) as target_count").
		Group("port").
		Order("asset_count DESC, port ASC").
		Limit(pageSize).
		Offset((page - 1) * pageSize).
		Scan(&rows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	ports := make([]int, 0, len(rows))
	groups := make([]ProfilePortGroup, 0, len(rows))
	for _, row := range rows {
		ports = append(ports, row.Port)
		groups = append(groups, ProfilePortGroup{
			Key:         strconv.Itoa(row.Port),
			Port:        row.Port,
			AssetCount:  row.AssetCount,
			TargetCount: row.TargetCount,
		})
	}
	if len(ports) > 0 {
		var targets []struct {
			Port   int
			Target string
		}
		if err := query.Session(&gorm.Session{}).
			Select("port, target").
			Where("port IN ?", ports).
			Group("port, target").
			Scan(&targets).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		byPort := make(map[int][]string, len(ports))
		for _, row := range targets {
			byPort[row.Port] = append(byPort[row.Port], row.Target)
		}
		for i := range groups {
			groups[i].HostCount = int64(len(distinctHosts(byPort[groups[i].Port])))
		}
	}
	writeProfileList(c, groups, page, pageSize, int(total), profileGroupPort)
}
