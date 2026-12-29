package daemon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ScopedTemporaryCapability = "scoped-temporary-v1"
	scopedPreview             = "scoped-temporary-preview"
	scopedConfirm             = "scoped-temporary-confirm"
	scopedRevoke              = "scoped-temporary-revoke"
	scopedScope               = "scoped-temporary"
)

var scopedDurations = []int64{15, 30, 60, 300, 600, 1800, 3600}

type TemporaryMatch struct {
	Identity string `json:"identity"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     string `json:"port"`
	Network  string `json:"network"`
}

type TemporaryOffer struct {
	Identities []string `json:"identities"`
	Protocols  []string `json:"protocols"`
	Addresses  []string `json:"addresses"`
	Ports      []string `json:"ports"`
	Networks   []string `json:"networks"`
	Reason     string   `json:"reason,omitempty"`
}

func (m TemporaryMatch) supports(protocol string) bool {
	return m.Protocol == "current" || m.Protocol == protocol || m.Protocol == "both"
}

func (m TemporaryMatch) valid() bool {
	return (m.Identity == "process" || m.Identity == "application") && m.Network == "current" &&
		(m.Protocol == "current" || m.Protocol == "udp" || m.Protocol == "tcp" || m.Protocol == "both") &&
		validSessionMatch(&SessionMatch{Address: m.Address, Port: m.Port})
}

// Require every named choice exactly once. encoding/json alone accepts
// repeated keys and case-insensitive aliases. Never merge partial matches.
func exactObject(raw []byte, keys ...string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if !ok || err != nil {
			return false
		}
		i := slices.Index(keys, name)
		if i < 0 {
			return false
		}
		keys = slices.Delete(keys, i, i+1)
		var value json.RawMessage
		if d.Decode(&value) != nil || string(value) == "null" {
			return false
		}
		if name == "temporary_match" && !exactObject(value, "identity", "protocol", "address", "port", "network") {
			return false
		}
	}
	end, err := d.Token()
	return len(keys) == 0 && err == nil && end == json.Delim('}')
}

func validTemporaryDocument(raw []byte, q Request) bool {
	keys := []string{"operation", "version", "generation", "id"}
	if len(q.ID) != 32 {
		return false
	}
	switch q.Operation {
	case scopedPreview, scopedConfirm:
		if (q.Action != "allow" && q.Action != "block") || q.TemporaryMatch == nil || !q.TemporaryMatch.valid() || !slices.Contains(scopedDurations, q.DurationSeconds) {
			return false
		}
		keys = append(keys, "action", "duration_seconds", "temporary_match")
		if q.Operation == scopedConfirm {
			if len(q.PreviewToken) != 64 {
				return false
			}
			keys = append(keys, "preview_token")
		}
	case scopedRevoke:
	default:
		return false
	}
	return exactObject(raw, keys...)
}

// CLOCK_BOOTTIME includes sleep. A read failure invalidates this permission
// permanently, including on asynchronous verdict retries outside the lock.
func bootTimeNS() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0
	}
	return ts.Nano()
}

type temporaryLimit struct {
	match                     TemporaryMatch
	clock                     func() int64
	reviewEnd, policyEnd, end int64
	ended                     atomic.Bool
}

func (t *temporaryLimit) remaining() time.Duration {
	if t.ended.Load() {
		return 0
	}
	now := t.clock()
	if now <= 0 || now >= t.end {
		t.ended.Store(true)
		return 0
	}
	return time.Duration(t.end - now)
}

func (t *temporaryLimit) live() bool { return t.remaining() > 0 }
func (s *sessionBinding) application() bool {
	return s.temporary != nil && s.temporary.match.Identity == "application"
}
func (s *sessionBinding) protocol(p string) bool {
	return s.view.Protocol == p || s.view.Protocol == "both" && (p == "tcp" || p == "udp")
}
func (s *sessionBinding) auditScope() string {
	if s.temporary != nil {
		return scopedScope
	}
	return sessionScope
}

func (s *sessionBinding) describeTemporary(m TemporaryMatch, seconds int64) {
	v := &s.view
	v.Lifetime, v.IdentityScope, v.DurationSeconds = "fixed", m.Identity, seconds
	if m.Protocol != "current" {
		v.Protocol = m.Protocol
	}
	who := fmt.Sprintf("Only this process (PID %d). Ends if it exits.", v.PID)
	if s.windows() {
		who = fmt.Sprintf("Only this %s Windows PID %d, created %s. Ends if it exits.", v.WineExecution.Runtime, v.WineExecution.WindowsPID, v.WineExecution.CreationTime)
	}
	if s.application() {
		who = "This application revision, including other verified instances and later launches during the timer."
		if s.windows() {
			who += " Only within this prefix and verified server instance."
		}
	}
	service := "any service port"
	if v.ServicePort != 0 {
		service = fmt.Sprintf("service port %d", v.ServicePort)
	}
	address := "remote " + v.RemoteAddress
	if v.RemoteAddress == "*" {
		address = "any remote address in this address family"
	}
	protocols := v.Protocol
	if protocols == "both" {
		protocols = "tcp and udp"
	}
	v.Description = fmt.Sprintf("%s %s %s for %s from confirmation. %s Local %s, %s, %s, %s network on interface %d. Covers matching pending and future requests under the same Ask policy. Configured rules take precedence. No saved rule. No renewal.", v.Action, v.Direction, protocols, durationText(time.Duration(seconds)*time.Second), who, v.LocalAddress, address, service, v.NetworkZone, v.Interface)
	if s.windows() {
		v.Description += " Verified server and Windows handle required. Snapshot checks cannot prevent hostile same-user transfers."
	}
}
