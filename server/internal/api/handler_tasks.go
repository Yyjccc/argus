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
	"github.com/TokEat/argus/server/internal/subdomainpassive"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
	"github.com/TokEat/argus/shared/proto/go/scanpolicy"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func createTask(c *gin.Context) {
	var req taskCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.ProjectID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "project_id is required"})
		return
	}
	project, ok := requireProjectAccess(c, req.ProjectID)
	if !ok {
		return
	}
	if project.Status != "active" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "project is not active"})
		return
	}
	idempotencyKey, idempotencyRequested, idempotencyErr := parseTaskCreateIdempotencyKey(c.Request.Header)
	if idempotencyErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": "invalid_idempotency_key", "error": idempotencyErr.Error()})
		return
	}

	priority, timeoutSec, err := normalizeTaskScheduling(req.Priority, req.TimeoutSec)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Policy != nil && (len(req.Config) > 0 || len(req.AgentSelector) > 0 || len(req.AgentSelectorRules) > 0) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "policy cannot be combined with raw config or legacy agent selectors"})
		return
	}
	userSelector, err := parseAgentSelector(req.AgentSelector)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	userRules, err := parseAgentSelectorRules(req.AgentSelectorRules)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	configJSON := ""
	targetMode := taskTargetModeDirect
	var effectiveConfig taskScanConfig
	var semanticPlan *scanPolicyPlan
	if req.Policy == nil {
		configJSON, targetMode, err = normalizeTaskConfigPayload(req.Config)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err := json.Unmarshal([]byte(configJSON), &effectiveConfig); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	targetSource := "request"
	if len(strings.TrimSpace(string(req.Targets))) == 0 || strings.TrimSpace(string(req.Targets)) == "null" || strings.TrimSpace(string(req.Targets)) == `""` {
		if targetMode != taskTargetModeDirect {
			c.JSON(http.StatusBadRequest, gin.H{"error": "targets is required for network search modes"})
			return
		}
		projectTargets, projectErr := projectDefaultTargets(project)
		if projectErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": projectErr.Error()})
			return
		}
		if len(projectTargets) > 0 {
			req.Targets, err = json.Marshal(projectTargets)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			targetSource = "project_scope"
		}
	}
	if req.Policy != nil {
		plan, compileErr := compileTaskScanPolicy(c, scanPolicyPlanRequest{ProjectID: req.ProjectID, Targets: req.Targets, Policy: *req.Policy, Priority: req.Priority, TimeoutSec: req.TimeoutSec, SkipUnsupported: req.SkipUnsupported})
		if compileErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": compileErr.Error()})
			return
		}
		if strings.TrimSpace(req.PlanHash) == "" || !strings.EqualFold(strings.TrimSpace(req.PlanHash), plan.PlanHash) {
			c.JSON(http.StatusConflict, gin.H{"code": "scan_plan_changed", "error": "plan_hash does not match the current normalized plan", "current_plan_hash": plan.PlanHash})
			return
		}
		semanticPlan = &plan
		configJSON = plan.ScannerConfig
		if err := json.Unmarshal([]byte(configJSON), &effectiveConfig); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "compiled scanner configuration is invalid"})
			return
		}
		userRules = db.ParseSelectorRulesJSON(plan.SelectorRules)
	}

	var skippedTargets []invalidTarget
	var targets []string
	var targetSummary taskTargetSummary
	if req.SkipUnsupported {
		rawTargets, parseErr := parseTargets(req.Targets)
		if parseErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": parseErr.Error()})
			return
		}
		rawTargets = normalizeTargetsForMode(rawTargets, targetMode)
		targets, skippedTargets, _ = classifyTargets(rawTargets, targetMode)
		if len(targets) > 0 {
			targets, targetSummary, err = validateTargetsByMode(targets, targetMode)
		}
	} else {
		targets, targetSummary, err = parseAndValidateTargetsForMode(req.Targets, targetMode)
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(targets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "targets is empty"})
		return
	}

	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	rootTaskID := fmt.Sprintf("task-%d", time.Now().UnixNano())
	requestedName := strings.TrimSpace(req.Name)
	name := requestedName
	if name == "" {
		name = targets[0]
	}

	// 多租户隔离下钻
	tenantID := c.GetString("tenant")

	// ================================================================
	// 批次聚合入队（激进档）
	//
	// 替代原有"每目标一个SubTask"的原子拆分：
	//   1. 按 target_type 分组
	//   2. 每组按激进档批大小切片生成聚合 SubTask
	//   3. 聚合后 TotalChunks = 批次数（不再等于目标数）
	//   4. TotalTargets 记录原始目标总数用于进度展示
	// ================================================================

	// 调度策略：空值继承全局默认（生产默认 controller_push，可用
	// ARGUS_DISPATCH_STRATEGY_DEFAULT 覆盖；测试可强制 agent_claim）。
	dispatchStrategy := scanpolicy.NormalizeDispatchStrategy(scanpolicy.DispatchStrategy(strings.TrimSpace(req.DispatchStrategy)), scanpolicy.DefaultDispatchStrategy())
	batches := groupAndBatchTargetsForDispatch(targets, targetMode, dispatchStrategy, dispatchFreeSlots(userRules))
	ruleVersion := currentRuleVersionValue()
	operatorID := currentUserID(c)
	selectorJSON := mergeAgentSelector("{}", userSelector)
	selectorRulesJSON := db.SelectorRulesToJSON(userRules)
	requestHash := ""
	if idempotencyRequested {
		// The ledger deliberately does not persist rejected raw inputs. Sort the
		// bounded, sanitized projection so equivalent retries return the same
		// response while legacy requests retain their existing presentation.
		skippedTargets = canonicalTaskCreateSkippedTargets(skippedTargets)
		requestHash, err = buildTaskCreateRequestHash(canonicalTaskCreateRequest{
			TenantID:           tenantID,
			ProjectID:          req.ProjectID,
			OperatorID:         operatorID,
			Name:               requestedName,
			Targets:            targets,
			SkippedTargets:     skippedTargets,
			Config:             configJSON,
			TargetMode:         string(targetMode),
			Priority:           priority,
			TimeoutSec:         timeoutSec,
			AgentSelector:      selectorJSON,
			AgentSelectorRules: canonicalTaskCreateSelectorRules(userRules),
			SkipUnsupported:    req.SkipUnsupported,
			TargetSource:       targetSource,
		})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to canonicalize task creation request"})
			return
		}
	}

	var taskBatches []db.TaskBatch
	var subTasks []db.SubTask
	var passiveJobs []db.SubdomainPassiveJob
	heldAttempts := make(map[string]struct{})
	// Server 端被动收集持有：策略开启被动子域发现且存在满足批次选择器的
	// 能力 Agent 时，域名批次先停留 Queued，收集完成（或超时兜底）后再入队。
	passiveHoldEnabled := subdomainpassive.Enabled() &&
		effectiveConfig.Subdomain && !effectiveConfig.NoSubFinder
	aliveNodes := subdomainpassive.AliveNodes(db.DB)
	profile := batchProfile{
		TotalTargets:  len(targets),
		TotalBatches:  len(batches),
		BatchesByType: make(map[string]int),
		BatchSize:     make(map[string]int),
	}

	for idx, batch := range batches {
		chunkJSON, _ := json.Marshal(batch.Targets)

		batchLegacySelector, batchRules, rulesJSON := effectiveSelectorRules(batch.SelectorJSON, userSelector, userRules)
		batchID := fmt.Sprintf("%s-batch-%d-%s", rootTaskID, idx, batch.TargetType)
		attemptID := fmt.Sprintf("%s-attempt-1", batchID)
		holdPassive := passiveHoldEnabled && subdomainpassive.HoldApplies(
			effectiveConfig.Subdomain, effectiveConfig.NoSubFinder, batch.TargetType,
			subdomainpassive.CapableAgentMatchesSelector(aliveNodes, batchLegacySelector, batchRules))
		initialStatus := subTaskStatusDispatching
		if holdPassive {
			initialStatus = subdomainpassive.HoldStatus
			heldAttempts[attemptID] = struct{}{}
		}
		effectiveSelector := mergeAgentSelector(batch.SelectorJSON, userSelector)
		taskBatches = append(taskBatches, db.TaskBatch{
			ID:                 batchID,
			TenantID:           tenantID,
			ProjectID:          req.ProjectID,
			RootTaskID:         rootTaskID,
			Sequence:           idx,
			Kind:               "asset_scan",
			TargetType:         batch.TargetType,
			Targets:            string(chunkJSON),
			TargetCount:        len(batch.Targets),
			Status:             initialStatus,
			ConfigVersion:      1,
			RuleVersion:        ruleVersion,
			Priority:           priority,
			TimeoutSec:         timeoutSec,
			AgentSelector:      effectiveSelector,
			AgentSelectorRules: rulesJSON,
			DispatchStrategy:   string(dispatchStrategy),
			CurrentAttemptNo:   1,
			AttemptCount:       1,
			LatestAttemptID:    attemptID,
			CreatedBy:          operatorID,
		})
		subTasks = append(subTasks, db.SubTask{
			ID:                 attemptID,
			TenantID:           tenantID,
			ProjectID:          req.ProjectID,
			RootTaskID:         rootTaskID,
			BatchID:            batchID,
			AttemptNo:          1,
			Trigger:            db.AttemptTriggerInitial,
			ChunkTargets:       string(chunkJSON),
			Status:             initialStatus,
			Config:             configJSON,
			Priority:           priority,
			TimeoutSec:         timeoutSec,
			MaxRetry:           3,
			ConfigVersion:      1,
			RuleVersion:        ruleVersion,
			AgentSelector:      effectiveSelector,
			AgentSelectorRules: rulesJSON,
			DispatchStrategy:   string(dispatchStrategy),
		})
		if holdPassive {
			domainsJSON, _ := json.Marshal(subdomainpassive.CollectionDomains(batch.Targets))
			passiveJobs = append(passiveJobs, db.SubdomainPassiveJob{
				ID:         subdomainpassive.PassiveJobID(attemptID),
				TenantID:   tenantID,
				ProjectID:  req.ProjectID,
				RootTaskID: rootTaskID,
				BatchID:    batchID,
				AttemptID:  attemptID,
				Domains:    string(domainsJSON),
				State:      subdomainpassive.JobStatePending,
			})
		}

		profile.BatchesByType[batch.TargetType]++
		if _, ok := profile.BatchSize[batch.TargetType]; !ok {
			profile.BatchSize[batch.TargetType] = batchSizeForTargetType(batch.TargetType)
		}
	}

	rootTask := db.RootTask{
		ID:                   rootTaskID,
		TenantID:             tenantID,
		ProjectID:            req.ProjectID,
		UserID:               operatorID,
		Name:                 name,
		Status:               "Queued",
		OriginalTargets:      string(targetsJSON),
		Config:               configJSON,
		TotalChunks:          len(subTasks),
		CompletedChunks:      0,
		TotalTargets:         len(targets),
		CompletedTargets:     0,
		Priority:             priority,
		TimeoutSec:           timeoutSec,
		RuleVersion:          ruleVersion,
		CurrentConfigVersion: 1,
		DispatchStrategy:     string(dispatchStrategy),
	}
	configRevision := db.NewTaskConfigRevision(rootTask, 1, selectorJSON, selectorRulesJSON, operatorID, "initial configuration")
	var policyIntent *db.ScanPolicyIntent
	if semanticPlan != nil {
		policyIntent, err = newScanPolicyIntent(*semanticPlan, tenantID, req.ProjectID, rootTaskID, operatorID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist normalized scan policy"})
			return
		}
	}

	// 2. Transaction for Root and SubTasks
	var projectScopeAdded, projectSeedsAdded int
	var replayed bool
	var replayDispatched, replayPending int
	var replayTargetSummary taskTargetSummary
	var replayProfile batchProfile
	attemptIDs := make([]string, 0, len(subTasks))
	for _, attempt := range subTasks {
		attemptIDs = append(attemptIDs, attempt.ID)
	}
	err = db.DB.Transaction(func(tx *gorm.DB) error {
		var currentProject db.Project
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND tenant_id = ? AND status = ?", project.ID, tenantID, "active").
			First(&currentProject).Error; err != nil {
			return err
		}
		scopeExpansionTargets := targets
		if targetMode != taskTargetModeDirect {
			scopeExpansionTargets = nil
		}
		seedTargets, seedAdded, _, err := mergeStoredTargetList(currentProject.SeedTargets, scopeExpansionTargets, false)
		if err != nil {
			return err
		}
		scopeTargets, scopeAdded, scopeTotal, err := mergeStoredTargetList(currentProject.Scope, scopeExpansionTargets, false)
		if err != nil {
			return err
		}
		projectSeedsAdded = len(seedAdded)
		projectScopeAdded = len(scopeAdded)
		if idempotencyRequested {
			idempotencyResult, err := db.RecordTaskCreationIdempotencyTx(tx, db.TaskCreationIdempotencyDraft{
				TenantID:          tenantID,
				ProjectID:         req.ProjectID,
				OperatorID:        operatorID,
				Operation:         taskCreateIdempotencyOperation,
				IdempotencyKey:    idempotencyKey,
				RequestHash:       requestHash,
				RootTaskID:        rootTask.ID,
				AttemptIDs:        attemptIDs,
				ProjectScopeAdded: projectScopeAdded,
				ProjectSeedsAdded: projectSeedsAdded,
			})
			if err != nil {
				return err
			}
			if idempotencyResult.Replayed {
				var existingRoot db.RootTask
				if err := tx.Where("id = ? AND tenant_id = ? AND project_id = ?", idempotencyResult.Record.RootTaskID, tenantID, req.ProjectID).First(&existingRoot).Error; err != nil {
					return err
				}
				replayDispatched, replayPending, err = taskCreationReplayDispatchCounts(tx, idempotencyResult.Record)
				if err != nil {
					return err
				}
				replayTargetSummary, replayProfile, err = taskCreationReplayScanSummary(tx, idempotencyResult.Record)
				if err != nil {
					return err
				}
				rootTask.ID = existingRoot.ID
				// A replay returns the immutable creation result. Later task
				// configuration revisions must not rewrite that response.
				rootTask.CurrentConfigVersion = 1
				projectScopeAdded = idempotencyResult.Record.ProjectScopeAdded
				projectSeedsAdded = idempotencyResult.Record.ProjectSeedsAdded
				replayed = true
				return nil
			}
		}
		if routerRuntime().TaskQueue == nil {
			return errTaskCreateQueueUnavailable
		}
		if err := db.CheckTenantTaskCreationQuota(tx, tenantID, time.Now()); err != nil {
			return err
		}
		if err := tx.Model(&db.Project{}).
			Where("id = ? AND tenant_id = ? AND status = ?", currentProject.ID, tenantID, "active").
			Updates(map[string]interface{}{
				"seed_targets": seedTargets,
				"scope":        scopeTargets,
				"updated_at":   time.Now(),
			}).Error; err != nil {
			return err
		}
		if err := tx.Create(&rootTask).Error; err != nil {
			return err
		}
		if err := tx.Create(&configRevision).Error; err != nil {
			return err
		}
		if policyIntent != nil {
			if err := tx.Create(policyIntent).Error; err != nil {
				return err
			}
		}
		if len(taskBatches) > 0 {
			if err := tx.CreateInBatches(taskBatches, 100).Error; err != nil {
				return err
			}
		}
		if len(subTasks) > 0 {
			if err := tx.CreateInBatches(subTasks, 100).Error; err != nil {
				return err
			}
		}
		if len(passiveJobs) > 0 {
			if err := tx.CreateInBatches(passiveJobs, 100).Error; err != nil {
				return err
			}
		}
		return recordTaskAudit(tx, rootTask, "create", "", rootTask.Status, operatorID, map[string]interface{}{
			"profile":                   scanplan.ScenarioExternalMap,
			"target_source":             targetSource,
			"target_count":              len(targets),
			"batch_count":               len(taskBatches),
			"project_scope_added_count": len(scopeAdded),
			"project_scope_after_count": scopeTotal,
			"project_seeds_added_count": len(seedAdded),
			"poc_enabled":               !effectiveConfig.NoPoc,
			"scan_policy_hash": func() string {
				if semanticPlan != nil {
					return semanticPlan.PolicyHash
				}
				return ""
			}(),
			"scan_plan_hash": func() string {
				if semanticPlan != nil {
					return semanticPlan.PlanHash
				}
				return ""
			}(),
		})
	})

	if err != nil {
		if errors.Is(err, db.ErrTaskCreationIdempotencyConflict) {
			c.JSON(http.StatusConflict, gin.H{"code": "idempotency_conflict", "error": "Idempotency-Key was already used for a different task creation request"})
			return
		}
		if errors.Is(err, errTaskCreateQueueUnavailable) {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "task queue not initialized"})
			return
		}
		if writeTenantQuotaError(c, err) {
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if replayed {
		response := buildTaskCreateResponse(taskCreateResponseInput{
			TaskID:            rootTask.ID,
			ConfigVersion:     rootTask.CurrentConfigVersion,
			TargetSummary:     replayTargetSummary,
			Dispatched:        replayDispatched,
			DispatchPending:   replayPending,
			Profile:           replayProfile,
			TargetSource:      targetSource,
			ProjectScopeAdded: projectScopeAdded,
			ProjectSeedsAdded: projectSeedsAdded,
			SkippedTargets:    skippedTargets,
			Replayed:          true,
		})
		decorateTaskCreateResponse(response, semanticPlan)
		c.JSON(http.StatusOK, response)
		return
	}

	// 3. Dispatch to Queue（闭环保证：失败任务保留 Dispatching，守护协程会继续补投）
	// 被动收集持有的域名批次跳过立即入队，由 collector 完成收集（或超时兜底）后释放。
	dispatchableSubTasks := make([]db.SubTask, 0, len(subTasks))
	for _, st := range subTasks {
		if _, held := heldAttempts[st.ID]; !held {
			dispatchableSubTasks = append(dispatchableSubTasks, st)
		}
	}
	pushedByPriority, dispatchPending := dispatchSubTasks(context.Background(), routerRuntime().TaskQueue, dispatchableSubTasks)
	pushedCount := totalDispatchedTasks(pushedByPriority)
	broadcastDispatchedTasks(pushedByPriority)
	if dispatchPending > 0 {
		log.Printf("[CreateTask] RootTask %s has %d batches pending dispatch recovery", rootTask.ID, dispatchPending)
	}

	log.Printf("[CreateTask] RootTask %s: %d targets → %d batches (profile: %v)",
		rootTask.ID, len(targets), len(subTasks), profile.BatchesByType)

	response := buildTaskCreateResponse(taskCreateResponseInput{
		TaskID:            rootTask.ID,
		ConfigVersion:     rootTask.CurrentConfigVersion,
		TargetSummary:     targetSummary,
		Dispatched:        pushedCount,
		DispatchPending:   dispatchPending,
		Profile:           profile,
		TargetSource:      targetSource,
		ProjectScopeAdded: projectScopeAdded,
		ProjectSeedsAdded: projectSeedsAdded,
		SkippedTargets:    skippedTargets,
	})
	decorateTaskCreateResponse(response, semanticPlan)
	c.JSON(http.StatusOK, response)
}
