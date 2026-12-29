package daemon

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"flowgate/internal/identity"
)

const BlockGroupCapability = "grouped-block-once-v1"
const maxBlockGroup = 256 // existing list bound, also fits the 16 KiB request frame

// This describes equivalence, never ownership. Each signed event ID still
// identifies a different attempt, with its own deadline, tuple, socket cookie,
// fingerprint, and retained packets. In particular a request_group is not a
// block scope. Do not copy display hints or ancestry into the scope.
type blockScope struct {
	Flow    identity.Flow
	Output  uint32
	Owner   identity.Process
	Rule    string
	Ask     *RuleVersionRef
	Matches []string
	Epoch   uint64
	Effects DecisionEffects
}

// Caller holds e.mu. Compute from live, unprojected evidence, including the
// output-interface witness that is deliberately lost on JSON round trips.
func (e *Engine) blockScopeLocked(v *Event, a identity.Attribution) string {
	if v.blockEpoch != e.QueuePolicyEpoch() || v.State != "awaiting-decision" || v.LocalPeer != nil || v.DecisionEffects == nil ||
		a.ReportedWine != nil || a.Association != nil || a.Table != nil || a.DescriptorReadFailure != nil ||
		a.Fingerprint == "" || len(a.Sockets) != 1 || a.Sockets[0].Cookie == "" || a.Sockets[0].Inode == 0 {
		return ""
	}
	p, err := leaseOwner(a)
	if err != nil || p.NetNS == "" || p.NetNS != v.Flow.NetNS || p.MountNS == "" || p.PIDNS == "" ||
		a.Sockets[0].NetNS != p.NetNS || a.Sockets[0].UID != p.UID || a.Sockets[0].Protocol != v.Flow.Protocol ||
		p.ExecutableRevision == "" || p.Executable == "" || p.Application.Hosted != nil || a.Application.Hosted != nil {
		return ""
	}
	app := p.Application
	if !utf8.ValidString(p.Cgroup) || !utf8.ValidString(app.Key) || app.Key != a.Application.Key || app.Revision != a.Application.Revision || app.Kind != a.Application.Kind ||
		app.HostExecutable != a.Application.HostExecutable || !utf8.ValidString(app.HostExecutable) ||
		app.Prefix != a.Application.Prefix || app.Runtime != a.Application.Runtime || app.Executable != a.Application.Executable ||
		!utf8.ValidString(app.Prefix) || !utf8.ValidString(app.Runtime) || !utf8.ValidString(app.Executable) || !utf8.ValidString(p.Executable) {
		return ""
	}
	if !(app.Kind == "native" && a.Status == "directly-associated" ||
		app.Kind == "wine" && a.Status == "corroborated" && app.Prefix != "" && app.Runtime != "") {
		return ""
	}
	f := v.Flow
	if (f.Protocol != "tcp" && f.Protocol != "udp") || !f.Local.IsValid() || !f.Remote.IsValid() ||
		f.Local.Port() == 0 || f.Remote.Port() == 0 || f.NetworkScope.Revision == "" {
		return ""
	}
	switch f.Direction {
	case "outgoing":
		f.Local = netip.AddrPortFrom(f.Local.Addr(), 0)
	case "incoming":
		f.Remote = netip.AddrPortFrom(f.Remote.Addr(), 0)
	default:
		return ""
	}
	if v.AskRule != nil {
		r := e.ruleLocked(v.Rule)
		if r == nil || r.Action != "ask" || r.ID != v.AskRule.ID || r.Version != v.AskRule.Version ||
			r.Disabled || !r.Expires.IsZero() && !e.Now().Before(r.Expires) {
			return ""
		}
	} else if v.Rule != "default-ask" {
		return ""
	}
	p.Parent, p.Provenance = 0, nil
	p.Application = identity.Application{Key: app.Key, Revision: app.Revision, Kind: app.Kind, Executable: app.Executable,
		HostExecutable: app.HostExecutable, Runtime: app.Runtime, Prefix: app.Prefix}
	output, _ := f.QueueOutputInterface()
	return e.blockMAC("scope", blockScope{f, output, p, v.Rule, v.AskRule, v.Conflicts, e.QueuePolicyEpoch(), *v.DecisionEffects})
}

// Stateless, session-local authentication. Keep the scope available even
// after some (or all) of the live requests have been retired.
func (e *Engine) blockMAC(domain string, value any) string {
	b, err := json.Marshal(value)
	if err != nil || e.blockGroupKey == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(e.blockGroupKey))
	mac.Write([]byte(BlockGroupCapability + "/" + domain + "\x00"))
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

func (e *Engine) blockToken(scope string, ids []string, uid uint32, admin bool) string {
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	return scope + e.blockMAC("members", struct {
		Generation, Scope string
		UID               uint32
		Admin             bool
		IDs               []string
	}{e.Generation, scope, uid, admin, sorted})
}

func (e *Engine) reviewedBlockScope(token string, ids []string, uid uint32, admin bool) (string, error) {
	if len(ids) < 2 || len(ids) > maxBlockGroup || len(token) != 128 {
		return "", mutationError("invalid_request", "Expected a reviewed group of 2 to 256 requests")
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if len(id) != 32 || strings.ToLower(id) != id || seen[id] {
			return "", mutationError("invalid_request", "Expected distinct request IDs")
		}
		if _, err := hex.DecodeString(id); err != nil {
			return "", mutationError("invalid_request", "Invalid request ID")
		}
		seen[id] = true
	}
	scope := token[:64]
	if !hmac.Equal([]byte(token), []byte(e.blockToken(scope, ids, uid, admin))) {
		return "", mutationError("stale_decision", "Refresh the reviewed group before deciding")
	}
	return scope, nil
}
