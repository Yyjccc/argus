package dispatch

import (
	"context"
	"encoding/json"
	"log"

	"github.com/TokEat/argus/server/internal/db"
	"github.com/TokEat/argus/shared/proto/go/scanpolicy"
)

const maxDynamicBatchesPerPass = 64

// rebalanceDispatching subdivides only unrouted/unstarted work when compatible
// free slots exceed the current ready-attempt supply. It runs before routing,
// so newly online/cloud agents immediately translate into useful parallelism.
func (c *Controller) rebalanceDispatching(ctx context.Context) error {
	var subs []db.SubTask
	if err := c.db.WithContext(ctx).
		Where("status = ? AND routed_agent_id = ? AND (next_eligible_at IS NULL OR next_eligible_at <= ?)", "Dispatching", "", c.now().UTC()).
		Order("priority ASC, created_at ASC").Limit(reconcileBatchLimit).Find(&subs).Error; err != nil {
		return err
	}
	if len(subs) == 0 {
		return nil
	}
	inflight := c.inflightPerAgent()
	ready := make(map[string]int)
	for i := range subs {
		sub := &subs[i]
		if c.effectiveStrategy(sub) == scanpolicy.DispatchStrategyControllerPush {
			ready[sub.AgentSelector+"\x00"+sub.AgentSelectorRules]++
		}
	}
	createdTotal := 0
	for i := range subs {
		sub := &subs[i]
		if c.effectiveStrategy(sub) != scanpolicy.DispatchStrategyControllerPush {
			continue
		}
		var targets []string
		if json.Unmarshal([]byte(sub.ChunkTargets), &targets) != nil || len(targets) < 2 {
			continue
		}
		key := sub.AgentSelector + "\x00" + sub.AgentSelectorRules
		spare := c.freeSlotsForSub(sub, inflight) - ready[key]
		if spare < 0 || createdTotal >= maxDynamicBatchesPerPass {
			continue
		}
		desiredBatches := spare + 1 // current attempt plus newly supplied work
		if desiredBatches > len(targets) {
			desiredBatches = len(targets)
		}
		if remaining := maxDynamicBatchesPerPass - createdTotal + 1; desiredBatches > remaining {
			desiredBatches = remaining
		}
		if desiredBatches < 2 {
			continue
		}
		targetSize := (len(targets) + desiredBatches - 1) / desiredBatches
		_, count, changed, err := db.RebatchDispatchingSubTask(c.db, sub, targetSize)
		if err != nil {
			log.Printf("[DispatchCtl] dynamic rebatch %s failed: %v", sub.ID, err)
			continue
		}
		if changed {
			createdTotal += count - 1
			ready[key] += count - 1
			log.Printf("[DispatchCtl] dynamically split %s into %d batches (target_size=%d)", sub.ID, count, targetSize)
		}
	}
	return nil
}

func (c *Controller) freeSlotsForSub(sub *db.SubTask, inflight map[string]int64) int {
	var nodes []db.Node
	if err := c.db.Where("status = ?", "Alive").Find(&nodes).Error; err != nil {
		return 0
	}
	selectorMap := parseLegacySelector(sub.AgentSelector)
	rules := db.ParseSelectorRulesJSON(sub.AgentSelectorRules)
	nowMilli := c.now().UnixMilli()
	freeSlots := 0
	for i := range nodes {
		n := &nodes[i]
		fresh := nowMilli-n.LastBeat < agentLivenessWindowMillis
		if c.notifier != nil {
			if !c.notifier.IsAgentOnline(n.AgentID) {
				continue
			}
		} else if !fresh {
			continue
		}
		matched, _ := db.NodeMatchesSelectorRules(selectorMap, rules, n.Tags)
		if !matched {
			continue
		}
		capacity := n.Capacity
		if capacity < 1 {
			capacity = 1
		}
		if free := int64(capacity) - int64(n.RunningTasks) - inflight[n.AgentID]; free > 0 {
			freeSlots += int(free)
		}
	}
	return freeSlots
}
