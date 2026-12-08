package cloud

import (
	"context"
	"log"

	"github.com/TokEat/argus/server/internal/db"
)

const defaultEstimatedAgentWorkers = int64(4)

type scaleDemand struct {
	PendingAttempts int64
	PendingTargets  int64
	FreeSlots       int64
}

// queryScaleDemandByTenant measures schedulable Attempts, not just input
// targets. Only each stable batch's latest Attempt contributes to the queue.
func (as *AutoScaler) queryScaleDemandByTenant() map[string]scaleDemand {
	out := make(map[string]scaleDemand)
	type queueRow struct {
		TenantID        string
		PendingAttempts int64
		PendingTargets  int64
	}
	var queueRows []queueRow
	if err := as.db.Raw(`
		SELECT st.tenant_id,
			COUNT(*) AS pending_attempts,
			COALESCE(SUM(jsonb_array_length(st.chunk_targets::jsonb)), 0) AS pending_targets
		FROM sub_tasks st
		LEFT JOIN task_batches tb ON tb.id = st.batch_id AND tb.tenant_id = st.tenant_id AND tb.archived_at IS NULL
		WHERE st.status IN ('Pending', 'Dispatching', 'Recovered')
			AND (tb.latest_attempt_id IS NULL OR tb.latest_attempt_id = st.id)
		GROUP BY st.tenant_id
	`).Scan(&queueRows).Error; err != nil {
		log.Printf("[AutoScaler] Failed to query pending attempts: %v", err)
	}
	for _, row := range queueRows {
		demand := out[row.TenantID]
		demand.PendingAttempts = row.PendingAttempts
		demand.PendingTargets = row.PendingTargets
		out[row.TenantID] = demand
	}

	var nodes []db.Node
	if err := as.db.Where("status = ?", "Alive").Find(&nodes).Error; err != nil {
		log.Printf("[AutoScaler] Failed to query agent capacity: %v", err)
		return out
	}
	for _, node := range nodes {
		capacity := node.Capacity
		if capacity < 1 {
			capacity = 1
		}
		free := int64(capacity - node.RunningTasks)
		if free <= 0 {
			continue
		}
		demand := out[node.TenantID]
		demand.FreeSlots += free
		out[node.TenantID] = demand
	}
	return out
}

func (as *AutoScaler) evaluatePolicyWithDemand(ctx context.Context, policy *db.CloudScalingPolicy, demand scaleDemand) {
	var activeInstances int64
	as.db.Model(&db.CloudInstance{}).
		Where("policy_id = ? AND status IN ?", policy.ID, []string{
			db.CloudStatusProvisioning, db.CloudStatusWaitingReady, db.CloudStatusRunning,
		}).Count(&activeInstances)
	var inFlightInstances int64
	as.db.Model(&db.CloudInstance{}).
		Where("policy_id = ? AND status IN ?", policy.ID, []string{
			db.CloudStatusProvisioning, db.CloudStatusWaitingReady, db.CloudStatusRebooting,
		}).Count(&inFlightInstances)
	var aliveAgents int64
	as.db.Model(&db.Node{}).
		Where("tenant_id = ? AND status = ?", policy.TenantID, "Alive").Count(&aliveAgents)

	if needed, reason := calculateScaleUpDecisionForDemand(policy, demand, activeInstances, inFlightInstances, aliveAgents); needed > 0 {
		if policyInCooldown(policy) {
			return
		}
		allowed := capAutomaticScaleUpCount(needed)
		log.Printf("[AutoScaler] Scale UP: policy=%s reason=%s pending_attempts=%d pending_targets=%d free_slots=%d threshold=%d active_instances=%d alive_agents=%d max=%d requested=%d allowed=%d",
			policy.Name, reason, demand.PendingAttempts, demand.PendingTargets, demand.FreeSlots, policy.ScaleUpThreshold,
			activeInstances, aliveAgents, policy.MaxInstances, needed, allowed)
		as.executeScaleUp(ctx, policy, int(allowed), "", "")
		return
	}
	if policyInCooldown(policy) {
		return
	}
	if demand.PendingTargets <= int64(policy.ScaleDownThreshold) && activeInstances > int64(policy.MinInstances) {
		as.scaleDown(ctx, policy, activeInstances)
	}
}

func calculateScaleUpDecisionForDemand(policy *db.CloudScalingPolicy, demand scaleDemand, activeInstances, inFlightInstances, aliveAgents int64) (int64, scaleUpReason) {
	maxInstances := int64(policy.MaxInstances)
	available := maxInstances - activeInstances
	if maxInstances <= 0 || available <= 0 {
		return 0, scaleUpReasonNone
	}
	minInstances := int64(policy.MinInstances)
	if minInstances < 0 {
		minInstances = 0
	}
	if activeInstances < minInstances {
		needed := minInstances - activeInstances
		if needed > available {
			needed = available
		}
		return needed, scaleUpReasonMinCapacity
	}
	if demand.PendingAttempts > 0 && aliveAgents == 0 && inFlightInstances == 0 {
		return 1, scaleUpReasonColdStart
	}

	shortage := demand.PendingAttempts - demand.FreeSlots
	if shortage <= 0 {
		return 0, scaleUpReasonNone
	}
	threshold := int64(policy.ScaleUpThreshold)
	if threshold < 0 {
		threshold = 0
	}
	// A saturated fleet always gets relief, even below the target-depth
	// threshold. When slots are still free, the configured threshold acts as a
	// cost guard against unnecessary cloud spending.
	if demand.PendingTargets <= threshold && demand.FreeSlots > 0 {
		return 0, scaleUpReasonNone
	}
	workers := int64(policy.AgentWorkers)
	if workers <= 0 {
		workers = defaultEstimatedAgentWorkers
	}
	needed := (shortage + workers - 1) / workers
	if needed > available {
		needed = available
	}
	if needed > 0 {
		return needed, scaleUpReasonCapacityShortage
	}
	return 0, scaleUpReasonNone
}
