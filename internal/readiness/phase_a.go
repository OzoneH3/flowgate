package readiness

import (
	"context"
	"encoding/json"
	"fmt"
)

// The UDP gate uses skb priority only between queue admission and the final
// socket hook. No packet mark is borrowed, even briefly. Connection marks are
// independent and include the quarantine bit as well as approved/preserved.
const guestCTMask uint32 = flowGateMarkMask | 0x08000000

func markSource(v any, name string) bool {
	x, ok := v.(map[string]any)
	if !ok || len(x) != 1 {
		return false
	}
	m, ok := x[name].(map[string]any)
	return ok && len(m) == 1 && m["key"] == "mark"
}

// Native packet-only reads/writes. Do not admit a full-width copy to or from
// conntrack, arbitrary mark maps or opaque writers as benign policy routing.
func packetValue(v any, depth int) bool {
	if depth > 8 {
		return false
	}
	if _, ok := markNumber(v); ok {
		return true
	}
	if markSource(v, "meta") {
		return true
	}
	x, ok := v.(map[string]any)
	if !ok || len(x) != 1 {
		return false
	}
	for _, op := range []string{"&", "|", "^"} {
		if a, ok := x[op].([]any); ok && len(a) == 2 {
			return packetValue(a[0], depth+1) && packetValue(a[1], depth+1)
		}
	}
	return false
}

func desktopMark(stmt map[string]any) bool {
	if len(stmt) != 1 {
		return false
	}
	if m, ok := stmt["mangle"].(map[string]any); ok && len(m) == 2 {
		if markSource(m["key"], "meta") {
			return packetValue(m["value"], 0)
		}
		// A bounded foreign ct-mark write must preserve all three owned bits.
		if !markSource(m["key"], "ct") {
			return false
		}
		expr, ok := m["value"].(map[string]any)
		if !ok || len(expr) != 1 {
			return false
		}
		for _, op := range []string{"&", "|", "^"} {
			args, ok := expr[op].([]any)
			if !ok || len(args) != 2 || !markSource(args[0], "ct") {
				continue
			}
			v, ok := markNumber(args[1])
			if !ok {
				return false
			}
			if op == "&" {
				return v&guestCTMask == guestCTMask
			}
			return v&guestCTMask == 0
		}
		return false
	}
	m, ok := stmt["match"].(map[string]any)
	if !ok || len(m) != 3 || (m["op"] != "==" && m["op"] != "!=") {
		return false
	}
	if _, ok := markNumber(m["right"]); !ok {
		return false
	}
	if packetValue(m["left"], 0) {
		return true
	}
	left, _ := m["left"].(map[string]any)
	expr, _ := left["&"].([]any)
	if len(left) != 1 || len(expr) != 2 || !markSource(expr[0], "ct") {
		return false
	}
	mask, ok := markNumber(expr[1])
	return ok && mask != 0 && mask&guestCTMask == 0
}

func priorityUse(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if m, ok := x["meta"].(map[string]any); ok && m["key"] == "priority" {
			return true
		}
		for _, y := range x {
			if priorityUse(y) {
				return true
			}
		}
	case []any:
		for _, y := range x {
			if priorityUse(y) {
				return true
			}
		}
	}
	return false
}

func PhaseACompatibility(ctx context.Context, boundary string) error {
	b, err := Run(ctx, "nft", "-j", "list", "ruleset")
	if err != nil {
		return err
	}
	// Keep the native path independent of xt and the extra inspection.
	if err = guestRules(b, boundary); err != needMarkProof {
		return err
	}
	return checkOpaqueRules(ctx, boundary)
}

func guestRules(b []byte, boundary string) error {
	return inspectGuestRules(b, boundary, nil)
}

func inspectGuestRules(b []byte, boundary string, prove func(markRule) error) error {
	var list struct {
		Nftables []struct {
			Rule *struct {
				Family, Table, Chain string
				Handle               uint64
				Expr                 []map[string]any
			}
		}
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	if list.Nftables == nil {
		return fmt.Errorf("phase-a missing ruleset")
	}
	for _, item := range list.Nftables {
		r := item.Rule
		if r == nil || r.Family == "inet" && (r.Table == boundary || r.Table == Table) {
			continue
		}
		owner := markRule{family: r.Family, table: r.Table, chain: r.Chain, handle: r.Handle}
		for _, stmt := range r.Expr {
			if priorityUse(stmt) {
				return fmt.Errorf("phase-a skb priority in use by %s", r.Table)
			}
			if xt, ok := stmt["xt"].(map[string]any); ok {
				switch xt["name"] {
				case "CONNMARK", "connmark":
					if len(stmt) != 1 || len(xt) != 2 || (xt["type"] != "match" || xt["name"] != "connmark") &&
						(xt["type"] != "target" || xt["name"] != "CONNMARK") {
						return fmt.Errorf("phase-a malformed mark owner in %s", r.Table)
					}
					owner.names = append(owner.names, xt["name"].(string))
				case "CLASSIFY":
					return fmt.Errorf("phase-a opaque owner %s", r.Table)
				}
			}
			if hasMark(stmt) && !desktopMark(stmt) {
				return fmt.Errorf("phase-a overlapping or unproved mark use in %s", r.Table)
			}
		}
		if len(owner.names) > 0 {
			if prove == nil {
				return needMarkProof
			}
			if err := prove(owner); err != nil {
				return fmt.Errorf("phase-a opaque owner %s: %w", r.Table, err)
			}
		}
	}
	return nil
}
