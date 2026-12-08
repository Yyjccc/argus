package db

import (
	"encoding/json"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// RebatchDispatchingSubTask splits an unrouted, unstarted attempt into smaller
// stable batches. The original batch/attempt keeps the first chunk; siblings
// are appended with new sequence numbers. No execution identity is rewritten
// after routing, so results and retry history cannot be duplicated.
func RebatchDispatchingSubTask(store *gorm.DB, expected *SubTask, targetSize int) (SubTask, int, bool, error) {
	if store == nil || expected == nil || targetSize < 1 {
		return SubTask{}, 0, false, nil
	}
	var current SubTask
	var targets []string
	if err := json.Unmarshal([]byte(expected.ChunkTargets), &targets); err != nil || len(targets) <= targetSize {
		return SubTask{}, 0, false, err
	}
	chunks := make([][]string, 0, (len(targets)+targetSize-1)/targetSize)
	for start := 0; start < len(targets); start += targetSize {
		end := start + targetSize
		if end > len(targets) {
			end = len(targets)
		}
		chunks = append(chunks, targets[start:end])
	}

	err := store.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND tenant_id = ? AND status = ? AND agent_id = ? AND routed_agent_id = ? AND stream_msg_id = ?",
				expected.ID, expected.TenantID, "Dispatching", "", "", "").First(&current).Error; err != nil {
			return err
		}
		if current.RootTaskID != expected.RootTaskID || current.BatchID != expected.BatchID || current.StartedAt != nil {
			return errAttemptStateChanged
		}
		var root RootTask
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND tenant_id = ?", current.RootTaskID, current.TenantID).First(&root).Error; err != nil {
			return err
		}
		batch, err := ensureTaskBatchForAttempt(tx, &current, root)
		if err != nil {
			return err
		}
		if batch.LatestAttemptID != current.ID || batch.ArchivedAt != nil || CanonicalBatchControlState(batch.ControlState) != BatchControlActive {
			return errAttemptStateChanged
		}
		firstJSON, _ := json.Marshal(chunks[0])
		now := time.Now()
		update := tx.Model(&SubTask{}).
			Where("id = ? AND tenant_id = ? AND status = ? AND agent_id = ? AND routed_agent_id = ? AND stream_msg_id = ?",
				current.ID, current.TenantID, "Dispatching", "", "", "").
			Updates(map[string]interface{}{"chunk_targets": string(firstJSON), "updated_at": now})
		if update.Error != nil || update.RowsAffected != 1 {
			return errAttemptStateChanged
		}
		if err := tx.Model(&TaskBatch{}).
			Where("id = ? AND tenant_id = ? AND latest_attempt_id = ?", batch.ID, current.TenantID, current.ID).
			Updates(map[string]interface{}{"targets": string(firstJSON), "target_count": len(chunks[0]), "updated_at": now}).Error; err != nil {
			return err
		}

		sequence, err := nextTaskBatchSequence(tx, current.TenantID, current.RootTaskID)
		if err != nil {
			return err
		}
		for index, chunk := range chunks[1:] {
			chunkJSON, _ := json.Marshal(chunk)
			batchSequence := sequence + index
			siblingBatchID := fmt.Sprintf("%s-dynamic-%d", batch.ID, batchSequence)
			siblingAttemptID := siblingBatchID + "-attempt-1"
			siblingBatch := batch
			siblingBatch.ID = siblingBatchID
			siblingBatch.Sequence = batchSequence
			siblingBatch.Targets = string(chunkJSON)
			siblingBatch.TargetCount = len(chunk)
			siblingBatch.Status = "Dispatching"
			siblingBatch.CurrentAttemptNo = 1
			siblingBatch.AttemptCount = 1
			siblingBatch.LatestAttemptID = siblingAttemptID
			siblingBatch.CreatedAt = time.Time{}
			siblingBatch.UpdatedAt = time.Time{}
			if err := tx.Create(&siblingBatch).Error; err != nil {
				return err
			}
			sibling := current
			sibling.ID = siblingAttemptID
			sibling.BatchID = siblingBatchID
			sibling.AttemptNo = 1
			sibling.ParentAttemptID = ""
			sibling.Trigger = AttemptTriggerInitial
			sibling.ChunkTargets = string(chunkJSON)
			sibling.Status = "Dispatching"
			sibling.AgentID = ""
			sibling.StreamMsgID = ""
			sibling.RoutedAgentID = ""
			sibling.RoutedAt = nil
			sibling.StartedAt = nil
			sibling.FinishedAt = nil
			sibling.CreatedAt = time.Time{}
			sibling.UpdatedAt = time.Time{}
			if err := tx.Create(&sibling).Error; err != nil {
				return err
			}
		}
		if err := tx.Model(&RootTask{}).
			Where("id = ? AND tenant_id = ?", root.ID, root.TenantID).
			Update("total_chunks", gorm.Expr("total_chunks + ?", len(chunks)-1)).Error; err != nil {
			return err
		}
		if err := tx.Create(&TaskAudit{
			TenantID: current.TenantID, ProjectID: current.ProjectID, RootTaskID: current.RootTaskID,
			BatchID: current.BatchID, AttemptID: current.ID, OperatorID: "scheduler", Action: "dispatch_rebatch",
			BeforeStatus: "Dispatching", AfterStatus: "Dispatching",
			Details: fmt.Sprintf(`{"source_targets":%d,"result_batches":%d,"target_size":%d}`, len(targets), len(chunks), targetSize),
		}).Error; err != nil {
			return err
		}
		current.ChunkTargets = string(firstJSON)
		return nil
	})
	if err != nil {
		if err == gorm.ErrRecordNotFound || err == errAttemptStateChanged {
			return SubTask{}, 0, false, nil
		}
		return SubTask{}, 0, false, err
	}
	return current, len(chunks), true, nil
}
