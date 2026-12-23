package policy

import (
	"encoding/json"
	"errors"
)

// Keep the former worst-case storage budget (256 documents of 16 KiB)
// without reserving the maximum size for every small rule.
const (
	MaxRuleBytes      = 16 << 10
	MaxInventoryBytes = 4 << 20
)

var ErrInventorySize = errors.New("saved rules exceed the 4 MiB storage budget")

func RuleDocument(r Rule) ([]byte, error) {
	doc, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(doc) > MaxRuleBytes {
		return nil, errors.New("stored rule exceeds 16 KiB")
	}
	return doc, nil
}

func InventoryBytes(rules []Rule) (int, error) {
	total := 0
	for i := range rules {
		doc, err := RuleDocument(rules[i])
		if err != nil {
			return 0, err
		}
		total += len(doc)
		if total > MaxInventoryBytes {
			return 0, ErrInventorySize
		}
	}
	return total, nil
}
