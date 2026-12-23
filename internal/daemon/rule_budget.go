package daemon

import "flowgate/internal/policy"

// Caller holds e.mu. Calculate the persisted size once per published inventory.
// An edit replaces its own document. It cannot consume another rule's space.
func (e *Engine) checkRuleBudgetLocked(changes ...policy.Rule) error {
	if e.ruleBytes == 0 && len(e.rules) != 0 {
		n, err := policy.InventoryBytes(e.rules)
		if err != nil {
			return mutationError("capacity", err.Error())
		}
		e.ruleBytes = n
	}
	total := e.ruleBytes
	for _, r := range changes {
		doc, err := policy.RuleDocument(r)
		if err != nil {
			return mutationError("capacity", err.Error())
		}
		total += len(doc)
		if old := e.ruleLocked(r.ID); old != nil {
			previous, err := policy.RuleDocument(*old)
			if err != nil {
				return mutationError("capacity", err.Error())
			}
			total -= len(previous)
		}
	}
	if total > policy.MaxInventoryBytes {
		return mutationError("capacity", policy.ErrInventorySize.Error())
	}
	return nil
}
