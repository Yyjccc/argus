package sentinel

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/TokEat/argus/server/internal/db"
	"gorm.io/gorm"
)

type assetReviewEvidence struct {
	AssetIDs         []uint   `json:"asset_ids"`
	CandidateTargets []string `json:"candidate_targets"`
	CanonicalTarget  string   `json:"canonical_target"`
}

// quarantineAssets applies a reviewed event to the exact tenant/project and
// candidate set. It never deletes assets and never trusts an AI-provided target
// outside the detector's candidate list.
func (e *Executor) quarantineAssets(ev *db.EgressBanEvent) (int64, error) {
	if ev == nil || strings.TrimSpace(ev.TenantID) == "" || strings.TrimSpace(ev.ProjectID) == "" {
		return 0, errors.New("sentinel asset review requires tenant and project scope")
	}
	var details assetReviewEvidence
	if err := json.Unmarshal([]byte(ev.Evidence), &details); err != nil {
		return 0, fmt.Errorf("decode asset review evidence: %w", err)
	}
	if len(details.AssetIDs) == 0 && len(details.CandidateTargets) == 0 {
		return 0, errors.New("sentinel asset review has no bounded candidates")
	}
	taint := TaintSuspectCatchall
	canonical := ""
	if ev.Classification == ClassDuplicateWeb {
		if !eventSupportsDuplicate(ev) {
			return 0, errors.New("insufficient corroborated site-equivalence evidence")
		}
		taint = TaintDuplicateWeb
		sort.Strings(details.CandidateTargets)
		for _, target := range details.CandidateTargets {
			if target == details.CanonicalTarget {
				canonical = target
				break
			}
		}
		if canonical == "" {
			return 0, errors.New("duplicate representative must be an evidence candidate")
		}
	}
	reason := fmt.Sprintf("sentinel event %d (%s): %s", ev.ID, ev.Classification, firstRunes(ev.ActionReason, 800))
	if canonical != "" {
		reason += "; canonical=" + canonical
	}

	var assetsTainted, vulnsTainted int64
	err := e.DB.Transaction(func(tx *gorm.DB) error {
		query := tx.Model(&db.Asset{}).
			Where("tenant_id = ? AND project_id = ? AND protocol IN ? AND coalesce(taint_status, '') = ''", ev.TenantID, ev.ProjectID, []string{"Web", "Domain-Bind"})
		if len(details.AssetIDs) > 0 {
			query = query.Where("id IN ?", details.AssetIDs)
		} else {
			query = query.Where("target IN ?", details.CandidateTargets)
		}
		if canonical != "" {
			query = query.Where("target <> ?", canonical)
		}
		res := query.Updates(map[string]interface{}{"taint_status": taint, "taint_reason": reason})
		if res.Error != nil {
			return res.Error
		}
		assetsTainted = res.RowsAffected

		if ev.Classification == ClassWAFChallenge || ev.Classification == ClassSharedFrontend {
			if len(details.CandidateTargets) > 0 {
				res = tx.Model(&db.Vulnerability{}).
					Where("tenant_id = ? AND project_id = ? AND target IN ? AND coalesce(taint_status, '') = ''", ev.TenantID, ev.ProjectID, details.CandidateTargets).
					Updates(map[string]interface{}{"taint_status": TaintSuspectWAF, "taint_reason": reason})
				if res.Error != nil {
					return res.Error
				}
				vulnsTainted = res.RowsAffected
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	e.audit(ev, "sentinel_quarantine_assets", map[string]interface{}{
		"assets_tainted": assetsTainted, "vulnerabilities_tainted": vulnsTainted,
		"taint_status": taint, "canonical_target": canonical,
	})
	return assetsTainted, nil
}
