package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/shared/proto/go/scanpolicy"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// appendTargets 向运行中的任务动态追加目标
// POST /tasks/:id/append  body: { "targets": "1.1.1.1\n2.2.2.2" }
func appendTargets(c *gin.Context) {
	rootTaskID := strings.TrimSpace(c.Param("id"))
	idempotencyKey, idempotencyRequested, err := parseTaskAppendIdempotencyKey(c.Request.Header)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": "invalid_idempotency_key", "error": err.Error()})
		return
	}
	var req struct {
		Targets json.RawMessage `json:"targets"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	rawTargets, err := parseTargets(req.Targets)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(rawTargets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No targets to append"})
		return
	}

	tenantID := currentTenantID(c)
	var rootTask db.RootTask
	if err := db.DB.Where("id = ? AND tenant_id = ?", rootTaskID, tenantID).First(&rootTask).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Task not found"})
		return
	}
	if !canAccessProject(c, rootTask.ProjectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project not accessible"})
		return
	}
	if rootTask.ArchivedAt != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "archived task cannot accept new targets"})
		return
	}
	if !idempotencyRequested && routerRuntime().TaskQueue == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "task queue not initialized"})
		return
	}
	operatorID := taskOperatorID(c)

	type appendResult struct {
		newTargets        []string
		duplicateTargets  []string
		newTaskBatches    []db.TaskBatch
		newSubTasks       []db.SubTask
		targetSummary     taskTargetSummary
		profile           batchProfile
		configVersion     int
		totalChunks       int
		totalTargets      int
		projectScopeAdded int
		projectSeedsAdded int
		dispatch          bool
		replayed          bool
		outcome           string
		dispatched        int
		dispatchPending   int
	}
	result := appendResult{
		profile: batchProfile{
			BatchesByType: make(map[string]int),
			BatchSize:     make(map[string]int),
		},
	}
	var validationErr error
	var requestHash string

	err = db.DB.Transaction(func(tx *gorm.DB) error {
		var current db.RootTask
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND tenant_id = ?", rootTaskID, tenantID).
			First(&current).Error; err != nil {
			return err
		}
		if current.ArchivedAt != nil {
			return errTaskCannotAppend
		}
		switch db.CanonicalTaskState(current.Status) {
		case db.TaskStateStopping, db.TaskStateCreated, db.TaskStateUnknown:
			return errTaskCannotAppend
		}

		var project db.Project
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND tenant_id = ?", current.ProjectID, tenantID).
			First(&project).Error; err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(project.Status), "active") {
			return errProjectInactive
		}
		var existingIdempotency db.TaskAppendIdempotency
		var hasExistingIdempotency bool
		if idempotencyRequested {
			existingIdempotency, hasExistingIdempotency, err = db.FindTaskAppendIdempotencyTx(tx, tenantID, current.ProjectID, current.ID, operatorID, taskAppendIdempotencyOperation, idempotencyKey)
			if err != nil {
				return err
			}
		}

		var configRevision db.TaskConfigRevision
		if hasExistingIdempotency {
			err = tx.Where("tenant_id = ? AND project_id = ? AND root_task_id = ? AND version = ?", tenantID, current.ProjectID, current.ID, existingIdempotency.ConfigVersion).First(&configRevision).Error
		} else {
			configRevision, err = db.CurrentTaskConfigRevision(tx, current)
		}
		if err != nil {
			return err
		}
		result.configVersion = configRevision.Version
		if legacyProviderConfigJSON(configRevision.Config) {
			return fmt.Errorf("Provider discovery configuration is Server-only; append is rejected")
		}
		targetMode := detectTargetModeFromStoredConfig(configRevision.Config)
		requested := normalizeTargetsForMode(rawTargets, targetMode)
		if idempotencyRequested {
			requestHash, err = buildTaskAppendRequestHash(canonicalTaskAppendRequest{
				TenantID: tenantID, ProjectID: current.ProjectID, RootTaskID: current.ID,
				OperatorID: operatorID, Targets: requested,
			})
			if err != nil {
				return fmt.Errorf("canonicalize task append request: %w", err)
			}
		}
		requested, _, validationErr = validateTargetsByMode(requested, targetMode)
		if validationErr != nil {
			return validationErr
		}
		if hasExistingIdempotency {
			idempotencyResult, err := db.LookupTaskAppendIdempotencyTx(tx, tenantID, current.ProjectID, current.ID, operatorID, taskAppendIdempotencyOperation, idempotencyKey, requestHash)
			if err != nil {
				return err
			}
			record := idempotencyResult.Record
			result.replayed, result.outcome = true, record.Outcome
			result.configVersion, result.totalChunks, result.totalTargets = record.ConfigVersion, record.TotalChunks, record.TotalTargets
			result.projectScopeAdded, result.projectSeedsAdded = record.ProjectScopeAdded, record.ProjectSeedsAdded
			result.newTargets = make([]string, record.NewTargets)
			result.duplicateTargets = make([]string, record.DuplicateTargets)
			result.dispatched, result.dispatchPending, err = taskAppendReplayDispatchCounts(tx, record)
			if err != nil {
				return err
			}
			result.targetSummary, result.profile, err = taskAppendReplayScanSummary(tx, record)
			return err
		}

		var existingBatches []db.TaskBatch
		if err := tx.Where("root_task_id = ? AND tenant_id = ?", rootTaskID, tenantID).
			Order("sequence asc").Find(&existingBatches).Error; err != nil {
			return err
		}
		existingTargets, err := existingTaskTargetSet(existingBatches)
		if err != nil {
			return err
		}
		originalTargets, err := decodeStoredTargetList(current.OriginalTargets, true)
		if err != nil {
			return err
		}
		for _, target := range normalizeTargetsForMode(originalTargets, targetMode) {
			existingTargets[target] = struct{}{}
		}
		result.newTargets, result.duplicateTargets = filterNewTaskTargets(requested, existingTargets)
		result.totalChunks = current.TotalChunks
		result.totalTargets = current.TotalTargets
		if len(result.newTargets) == 0 {
			result.outcome = "unchanged"
			if idempotencyRequested {
				ruleVersion := current.RuleVersion
				if strings.TrimSpace(ruleVersion) == "" {
					ruleVersion = "_unknown"
				}
				idempotencyResult, err := db.RecordTaskAppendIdempotencyTx(tx, db.TaskAppendIdempotencyDraft{
					TenantID: tenantID, ProjectID: current.ProjectID, RootTaskID: current.ID, OperatorID: operatorID, Operation: taskAppendIdempotencyOperation,
					IdempotencyKey: idempotencyKey, RequestHash: requestHash, Outcome: result.outcome, ConfigVersion: configRevision.Version,
					ConfigHash: configRevision.ConfigHash, RuleVersion: ruleVersion, BeforeStatus: current.Status, AfterStatus: current.Status,
					RequestedTargets: len(requested), DuplicateTargets: len(result.duplicateTargets), TotalChunks: current.TotalChunks, TotalTargets: current.TotalTargets,
				})
				if err != nil {
					return err
				}
				if idempotencyResult.Replayed {
					return errTaskAppendIdempotencyRace
				}
				return nil
			}
			return nil
		}

		_, _, result.targetSummary = classifyTargets(result.newTargets, targetMode)
		userSelector := parseSelectorJSONString(configRevision.AgentSelector)
		userRules := db.ParseSelectorRulesJSON(configRevision.AgentSelectorRules)
		dispatchStrategy := scanpolicy.NormalizeDispatchStrategy(scanpolicy.DispatchStrategy(current.DispatchStrategy), scanpolicy.DefaultDispatchStrategy())
		groups := groupAndBatchTargetsForDispatch(result.newTargets, targetMode, dispatchStrategy, dispatchFreeSlots(userRules))
		result.profile.TotalTargets = len(result.newTargets)
		result.profile.TotalBatches = len(groups)

		var maxSequence int
		if err := tx.Model(&db.TaskBatch{}).
			Select("COALESCE(MAX(sequence), -1)").
			Where("root_task_id = ? AND tenant_id = ?", rootTaskID, tenantID).
			Scan(&maxSequence).Error; err != nil {
			return err
		}
		baseSequence := maxSequence + 1
		ruleVersion := currentRuleVersion()
		if strings.TrimSpace(ruleVersion) == "" {
			ruleVersion = current.RuleVersion
		}
		if strings.TrimSpace(ruleVersion) == "" {
			ruleVersion = "_unknown"
		}

		attemptStatus := subTaskStatusDispatching
		afterStatus := "Running"
		result.dispatch = true
		if db.CanonicalTaskState(current.Status) == db.TaskStatePaused {
			attemptStatus = "Paused"
			afterStatus = "Paused"
			result.dispatch = false
		}
		if routerRuntime().TaskQueue == nil {
			return errTaskAppendQueueUnavailable
		}

		batchIDs := make([]string, 0, len(groups))
		for index, group := range groups {
			chunkJSON, _ := json.Marshal(group.Targets)
			_, _, rulesJSON := effectiveSelectorRules(group.SelectorJSON, userSelector, userRules)
			sequence := baseSequence + index
			batchID := fmt.Sprintf("%s-batch-%d-%s", rootTaskID, sequence, group.TargetType)
			attemptID := fmt.Sprintf("%s-attempt-1", batchID)
			effectiveSelector := mergeAgentSelector(group.SelectorJSON, userSelector)
			result.newTaskBatches = append(result.newTaskBatches, db.TaskBatch{
				ID: batchID, TenantID: tenantID, ProjectID: current.ProjectID, RootTaskID: rootTaskID,
				Sequence: sequence, Kind: "asset_scan", TargetType: group.TargetType,
				Targets: string(chunkJSON), TargetCount: len(group.Targets), Status: attemptStatus,
				ConfigVersion: configRevision.Version, RuleVersion: ruleVersion,
				Priority: configRevision.Priority, TimeoutSec: configRevision.TimeoutSec,
				AgentSelector: effectiveSelector, AgentSelectorRules: rulesJSON,
				CurrentAttemptNo: 1, AttemptCount: 1, LatestAttemptID: attemptID, CreatedBy: operatorID,
			})
			result.newSubTasks = append(result.newSubTasks, db.SubTask{
				ID: attemptID, TenantID: tenantID, ProjectID: current.ProjectID, RootTaskID: rootTaskID,
				BatchID: batchID, AttemptNo: 1, Trigger: db.AttemptTriggerInitial,
				ChunkTargets: string(chunkJSON), Status: attemptStatus, Config: configRevision.Config,
				Priority: configRevision.Priority, TimeoutSec: configRevision.TimeoutSec, MaxRetry: 3,
				ConfigVersion: configRevision.Version, RuleVersion: ruleVersion,
				AgentSelector: effectiveSelector, AgentSelectorRules: rulesJSON,
			})
			batchIDs = append(batchIDs, batchID)
			result.profile.BatchesByType[group.TargetType]++
			if _, exists := result.profile.BatchSize[group.TargetType]; !exists {
				result.profile.BatchSize[group.TargetType] = batchSizeForTargetType(group.TargetType)
			}
		}

		seedTargets, seedAdded, _, err := mergeStoredTargetList(project.SeedTargets, result.newTargets, false)
		if err != nil {
			return err
		}
		scopeTargets, scopeAdded, scopeTotal, err := mergeStoredTargetList(project.Scope, result.newTargets, false)
		if err != nil {
			return err
		}
		originalTargetsJSON, _, _, err := mergeStoredTargetList(current.OriginalTargets, result.newTargets, true)
		if err != nil {
			return err
		}
		result.projectSeedsAdded = len(seedAdded)
		result.projectScopeAdded = len(scopeAdded)

		if err := tx.CreateInBatches(result.newTaskBatches, 100).Error; err != nil {
			return err
		}
		if err := tx.CreateInBatches(result.newSubTasks, 100).Error; err != nil {
			return err
		}
		rootUpdate := tx.Model(&db.RootTask{}).
			Where("id = ? AND tenant_id = ? AND status = ? AND archived_at IS NULL", current.ID, tenantID, current.Status).
			Updates(map[string]interface{}{
				"original_targets": originalTargetsJSON,
				"total_chunks":     current.TotalChunks + len(result.newTaskBatches),
				"total_targets":    current.TotalTargets + len(result.newTargets),
				"rule_version":     ruleVersion,
				"status":           afterStatus,
			})
		if rootUpdate.Error != nil {
			return rootUpdate.Error
		}
		if rootUpdate.RowsAffected != 1 {
			return errTaskStateChanged
		}
		projectUpdate := tx.Model(&db.Project{}).
			Where("id = ? AND tenant_id = ? AND status = ?", project.ID, tenantID, project.Status).
			Updates(map[string]interface{}{
				"seed_targets": seedTargets,
				"scope":        scopeTargets,
				"updated_at":   time.Now(),
			})
		if projectUpdate.Error != nil {
			return projectUpdate.Error
		}
		if projectUpdate.RowsAffected != 1 {
			return errTaskStateChanged
		}

		result.totalChunks = current.TotalChunks + len(result.newTaskBatches)
		result.totalTargets = current.TotalTargets + len(result.newTargets)
		result.outcome = "appended"
		if idempotencyRequested {
			attemptIDs := make([]string, 0, len(result.newSubTasks))
			for _, attempt := range result.newSubTasks {
				attemptIDs = append(attemptIDs, attempt.ID)
			}
			idempotencyResult, err := db.RecordTaskAppendIdempotencyTx(tx, db.TaskAppendIdempotencyDraft{
				TenantID: tenantID, ProjectID: current.ProjectID, RootTaskID: current.ID, OperatorID: operatorID, Operation: taskAppendIdempotencyOperation,
				IdempotencyKey: idempotencyKey, RequestHash: requestHash, Outcome: result.outcome, ConfigVersion: configRevision.Version,
				ConfigHash: configRevision.ConfigHash, RuleVersion: ruleVersion, BeforeStatus: current.Status, AfterStatus: afterStatus,
				BatchIDs: batchIDs, AttemptIDs: attemptIDs, RequestedTargets: len(requested), NewTargets: len(result.newTargets), DuplicateTargets: len(result.duplicateTargets),
				ProjectScopeAdded: result.projectScopeAdded, ProjectSeedsAdded: result.projectSeedsAdded, TotalChunks: result.totalChunks, TotalTargets: result.totalTargets,
			})
			if err != nil {
				return err
			}
			if idempotencyResult.Replayed {
				return errTaskAppendIdempotencyRace
			}
		}
		return recordTaskAudit(tx, current, "batch_append", current.Status, afterStatus, operatorID, map[string]interface{}{
			"batch_ids":                batchIDs,
			"new_targets":              result.newTargets,
			"duplicate_target_count":   len(result.duplicateTargets),
			"config_version":           configRevision.Version,
			"scope_added_targets":      scopeAdded,
			"scope_after_count":        scopeTotal,
			"seed_targets_added_count": len(seedAdded),
		})
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskAppendIdempotencyConflict) {
			c.JSON(http.StatusConflict, gin.H{"code": "idempotency_conflict", "error": "Idempotency-Key was already used for a different task append request"})
			return
		}
		if errors.Is(err, errTaskAppendIdempotencyRace) {
			c.JSON(http.StatusConflict, gin.H{"code": "idempotency_conflict", "error": "Idempotency-Key was committed concurrently; retry the same request"})
			return
		}
		if errors.Is(err, errTaskAppendQueueUnavailable) {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
			return
		}
		if writeTaskMutationError(c, err) {
			return
		}
		if validationErr != nil && errors.Is(err, validationErr) {
			c.JSON(http.StatusBadRequest, gin.H{"error": validationErr.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if result.replayed {
		c.JSON(http.StatusOK, buildTaskAppendResponse(taskAppendResponseInput{
			Outcome: result.outcome, NewBatches: result.profile.TotalBatches, NewTargets: len(result.newTargets), DuplicateTargets: len(result.duplicateTargets),
			ConfigVersion: result.configVersion, TotalChunks: result.totalChunks, TotalTargets: result.totalTargets,
			ProjectScopeAdded: result.projectScopeAdded, ProjectSeedsAdded: result.projectSeedsAdded,
			Dispatched: result.dispatched, DispatchPending: result.dispatchPending, TargetSummary: result.targetSummary, Profile: result.profile, Replayed: true,
		}))
		return
	}

	if len(result.newSubTasks) == 0 {
		c.JSON(http.StatusOK, buildTaskAppendResponse(taskAppendResponseInput{
			Outcome: "unchanged", NewTargets: 0, DuplicateTargets: len(result.duplicateTargets),
			ConfigVersion: result.configVersion, TotalChunks: result.totalChunks, TotalTargets: result.totalTargets,
			Replayed: false,
		}))
		return
	}

	pushedByPriority := map[int]int{}
	dispatchPending := 0
	if result.dispatch {
		pushedByPriority, dispatchPending = dispatchSubTasks(context.Background(), routerRuntime().TaskQueue, result.newSubTasks)
		broadcastDispatchedTasks(pushedByPriority)
		if dispatchPending > 0 {
			log.Printf("[AppendTargets] RootTask %s has %d batches pending dispatch recovery", rootTaskID, dispatchPending)
		}
	}
	pushedCount := totalDispatchedTasks(pushedByPriority)
	log.Printf("[AppendTargets] RootTask %s: appended %d normalized targets into %d batches", rootTaskID, len(result.newTargets), len(result.newSubTasks))

	c.JSON(http.StatusOK, buildTaskAppendResponse(taskAppendResponseInput{
		Outcome: "appended", NewBatches: len(result.newTaskBatches), NewTargets: len(result.newTargets), DuplicateTargets: len(result.duplicateTargets),
		ConfigVersion: result.configVersion, TotalChunks: result.totalChunks, TotalTargets: result.totalTargets,
		ProjectScopeAdded: result.projectScopeAdded, ProjectSeedsAdded: result.projectSeedsAdded,
		Dispatched: pushedCount, DispatchPending: dispatchPending, TargetSummary: result.targetSummary, Profile: result.profile, Replayed: false,
	}))
}
