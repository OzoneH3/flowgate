package hostfirewall

import (
	"context"
	"encoding/json"
	"flowgate/internal/readiness"
	"fmt"
	"strings"
	"time"
)

// Re-run foreign-configuration readiness without mistaking our verified exact
// table and own queue for foreign conflicts. A digest check of our table occurs
// separately every second. Unknown/new foreign configuration fails closed.
func (m *Evaluation) auditEnvironment(parent context.Context, profile string, env readiness.Environment) ([]readiness.Check, error) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	checks := readiness.FirewallFor(ctx, foreignEnvironment(env, true, true), profile, m.e.AdministratorUID != nil)
	if err := blocked(checks); err != nil {
		return checks, fmt.Errorf("runtime check %s failed: %w", err.Check.ID, err)
	}
	return nil, nil
}

func (m *Evaluation) recordAuditFailure(err error, checks []readiness.Check) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Publish the failing inspection with the state transition. A failed
	// digest or bootstrap check has no replacement firewall inspection.
	if checks != nil {
		m.setChecksLocked(checks)
	}
	m.status.State = "degraded"
	m.status.ReasonCode = "runtime_compatibility_failed"
	m.status.Reason = err.Error()
	m.status.Cleanup = "unconfirmed"
}

func foreignEnvironment(env readiness.Environment, host, guard bool) readiness.Environment {
	run, read := env.Run, env.Read
	env.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		b, err := run(ctx, name, args...)
		if err != nil {
			return b, err
		}
		if name == "nft" && strings.Join(args, " ") == "-j list ruleset" {
			var v map[string][]map[string]json.RawMessage
			if err = json.Unmarshal(b, &v); err != nil {
				return nil, err
			}
			filtered := v["nftables"][:0]
			for _, o := range v["nftables"] {
				own := false
				for _, raw := range o {
					var p struct {
						Table  string
						Name   string
						Family string
					}
					json.Unmarshal(raw, &p)
					if p.Family == "inet" && ((host && (p.Table == Table || p.Name == Table)) || (guard && (p.Table == GuardTable || p.Name == GuardTable))) {
						own = true
					}
				}
				if !own {
					filtered = append(filtered, o)
				}
			}
			v["nftables"] = filtered
			return json.Marshal(v)
		}
		return b, nil
	}
	env.Read = func(path string) ([]byte, error) {
		b, err := read(path)
		if host && strings.HasSuffix(path, "/nfnetlink_queue") && err == nil {
			lines := []string{}
			for _, l := range strings.Split(string(b), "\n") {
				f := strings.Fields(l)
				if len(f) == 0 || f[0] != "101" {
					lines = append(lines, l)
				}
			}
			b = []byte(strings.Join(lines, "\n"))
		}
		return b, err
	}
	return env
}
