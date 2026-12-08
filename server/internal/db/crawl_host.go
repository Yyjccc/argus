package db

import (
	"encoding/json"
	"net"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// CrawlHostKey uses the result-ingestion parser, ignoring scheme, path and port.
// Host identity (not IP resolution/certificates) is used for this admission check.
func CrawlHostKey(raw string) string {
	host, _ := extractHostAndPort(raw)
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func CrawlCandidateHost(c CrawlSiteCandidate) string {
	if c.URL != "" {
		return CrawlHostKey(c.URL)
	}
	return CrawlHostKey(c.Host)
}

// CrawlHostAlreadyStored is tenant/project scoped and does not truncate the
// asset library. The candidate's own prior promotion is excluded for outbox
// repair; another candidate's promotion is not. Database errors fail closed.
func CrawlHostAlreadyStored(store *gorm.DB, c CrawlSiteCandidate) (bool, error) {
	host := CrawlCandidateHost(c)
	if host == "" {
		return true, nil
	}
	var rows []Asset
	found := false
	err := store.Model(&Asset{}).Select("id", "target", "url", "protocol", "tags").
		Where("tenant_id = ? AND project_id = ?", c.TenantID, c.ProjectID).
		FindInBatches(&rows, 500, func(_ *gorm.DB, _ int) error {
			for _, a := range rows {
				if CrawlHostKey(a.Target) != host && CrawlHostKey(a.URL) != host {
					continue
				}
				if c.ID != 0 && a.Protocol == "crawl" {
					var tags struct {
						CandidateID uint `json:"candidate_id"`
					}
					if json.Unmarshal([]byte(a.Tags), &tags) == nil && tags.CandidateID == c.ID {
						continue
					}
				}
				found = true
			}
			return nil
		}).Error
	return found, err
}

const CrawlHostStoredReason = "host_already_in_assets"

// SaveCrawlSiteCandidates is the sole buffered admission gate. Existing hosts
// never enter the candidates table, and exact replay never replaces provenance.
func SaveCrawlSiteCandidates(store *gorm.DB, batch []CrawlSiteCandidate) (int, error) {
	saved := 0
	for _, c := range batch {
		exists, err := CrawlHostAlreadyStored(store, c)
		if err != nil {
			return saved, err
		}
		if exists {
			continue
		}
		// Include the tenant and canonical URL in new hashes; preserve old rows.
		c.DedupeHash = crawlSiteDedupeHash(c.TenantID+"|"+c.ProjectID, normalizeTarget(c.URL))
		// Preserve distinct paths in explicitly path-scoped candidates.
		if c.SiteType == "path_app" || c.SiteType == "hidden_path" {
			c.DedupeHash = crawlSiteDedupeHash(c.TenantID+"|"+c.ProjectID, c.URL)
		}
		var legacy int64
		if err := store.Model(&CrawlSiteCandidate{}).Where("tenant_id = ? AND project_id = ? AND url = ?", c.TenantID, c.ProjectID, c.URL).Count(&legacy).Error; err != nil {
			return saved, err
		}
		if legacy > 0 {
			continue
		}
		result := store.Clauses(clause.OnConflict{DoNothing: true}).Create(&c)
		if result.Error != nil {
			return saved, result.Error
		}
		saved += int(result.RowsAffected)
	}
	return saved, nil
}
