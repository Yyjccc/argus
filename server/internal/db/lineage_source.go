package db

import (
	"github.com/TokEat/argus/shared/proto/go/targetutil"
	"gorm.io/gorm"
)

// ResultLineageSource preserves an exact known path-application parent instead
// of collapsing it onto the Web result itself. Unknown paths retain the legacy
// host-level normalization. The existence check is strictly tenant/project scoped.
func ResultLineageSource(store *gorm.DB, tenantID, projectID, raw string) string {
	base := targetutil.NormalizeTarget(raw)
	parent := targetutil.NormalizeTargetWithPath(raw)
	if parent == base || store == nil {
		return base
	}
	var id uint
	if store.Model(&Asset{}).Select("id").Where("tenant_id = ? AND project_id = ? AND target = ?", tenantID, projectID, parent).Limit(1).Scan(&id).Error == nil && id > 0 {
		return parent
	}
	return base
}
