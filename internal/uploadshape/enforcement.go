package uploadshape

import (
	"encoding/json"
	"flowgate/internal/identity"
	"fmt"
	"strings"
	"time"
)

// Enforcement is a point-in-time join of discovered sockets and a single
// controller health observation. No row or counter authorizes a packet.
type Enforcement struct {
	UID         uint32   `json:"uid"`
	Application string   `json:"application"`
	Scope       string   `json:"scope"`
	Direction   string   `json:"direction"`
	State       string   `json:"state"`
	Reason      string   `json:"reason,omitempty"`
	Configured  uint64   `json:"configured_bps"`
	Effective   uint64   `json:"class_ceiling_bps,omitempty"`
	Eligible    int      `json:"known_eligible"`
	Covered     int      `json:"covered"`
	Pending     int      `json:"pending"`
	Outside     int      `json:"uncovered"`
	Unsupported int      `json:"unsupported"`
	Percent     *float64 `json:"connection_percent,omitempty"`
}
type CoverageReport struct {
	CurrentState  string        `json:"current_state,omitempty"`
	CurrentReason string        `json:"current_reason,omitempty"`
	Version       int           `json:"version"`
	ValidMS       int64         `json:"valid_for_ms"`
	ReconcileMS   int64         `json:"reconcile_ms"`
	Unidentified  int           `json:"unidentified_candidates"`
	Used          int           `json:"used"`
	Available     int           `json:"available"`
	PerApp        int           `json:"per_app_capacity,omitempty"`
	Reserved      int           `json:"reserved_per_app,omitempty"`
	Priorities    []Enforcement `json:"priorities,omitempty"`
	Rows          []Enforcement `json:"limits"`
}
type observation struct {
	app, protocol, zone, refusal string
}
type tracking struct {
	winePending        int
	wineUnknown        bool
	known              map[string]observation
	started, completed time.Time
	duration           int64
	unidentified       int
	lost               bool
	sweeping           bool
	previousGap        bool
}

// Keep evidence through a retry. Drop retired cookies only after an entire
// successful dump, never when identification or the dump itself failed.
func (m *Manager) beginSweep(rows []identity.Socket, version uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snap.Version != version {
		return
	}
	tr := &m.tracking
	tr.previousGap = tr.lost || tr.unidentified > 0
	tr.sweeping = true
	tr.started = time.Now()
	tr.unidentified = 0
	tr.wineUnknown = false
	tr.lost = false
	kept := map[string]observation{}
	for _, s := range rows {
		// TIME_WAIT may retain a cookie after the file and all holders are gone.
		if o, ok := tr.known[s.Cookie]; ok && s.Inode != 0 {
			kept[s.Cookie] = o
		}
	}
	tr.known = kept
}

// An acknowledged publication becomes kernel evidence. Do not retain it
// as a pending request if the socket later closes. A new hint or census
// can only re-admit the generation through another complete proof.
func (m *Manager) settleBindings(bindings []Binding) {
	for _, b := range bindings {
		if b.Covered {
			delete(m.tracking.known, b.Cookie)
		}
	}
}

func (m *Manager) completeSweep(version uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snap.Version != version {
		return
	}
	tr := &m.tracking
	if tr.sweeping {
		tr.completed = time.Now()
		tr.duration = tr.completed.Sub(tr.started).Milliseconds()
		tr.sweeping = false
		tr.previousGap = false
	}
}
func (m *Manager) note(q map[string]any, version uint64, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if version != m.snap.Version {
		return
	}
	if reason == "" {
		if o := m.tracking.known[q["expected_cookie"].(string)]; o.refusal != "" && o.app == q["expected_app"] {
			m.snap.Discovery.Retries++
		}
	}
	zone, _ := q["zone"].(string)
	m.remember(q["expected_cookie"].(string), observation{q["expected_app"].(string), q["protocol"].(string), zone, reason})
}
func (m *Manager) remember(cookie string, o observation) {
	tr := &m.tracking
	if tr.known == nil {
		tr.known = map[string]observation{}
	}
	if _, ok := tr.known[cookie]; !ok && len(tr.known) >= DiscoveryCapacity {
		tr.lost = true
		return
	}
	// A retry is not recovery. Keep the known gap until a new
	// result arrives, or a full census retires the socket.
	if prev, ok := tr.known[cookie]; ok && prev.app == o.app && o.refusal == "" {
		o.refusal = prev.refusal
	}
	tr.known[cookie] = o
}

func (m *Manager) report(s *Snapshot, now time.Time) *CoverageReport {
	k := s.Kernel
	tr := &m.tracking
	r := &CoverageReport{Version: 1, ReconcileMS: tr.duration, Unidentified: tr.unidentified, Rows: []Enforcement{}}
	if k != nil {
		r.PerApp, r.Reserved = k.PerAppCapacity, k.ReservedPerApp
		r.Used = len(k.Bindings)
		r.Available = max(0, k.BindingCapacity-r.Used)
		if s.VerificationAgeMillis != nil && !s.CoverageExpired && s.Verification == "fresh" && !tr.completed.IsZero() {
			r.ValidMS = max(0, min(s.CoverageValidMillis, 1000-*s.VerificationAgeMillis, 2500-now.Sub(tr.completed).Milliseconds()))
		}
	}
	var scheduler struct {
		Applied map[string]uint64 `json:"applied_budgets"`
	}
	if k != nil {
		if err := json.Unmarshal(k.TrafficPriority, &scheduler); err != nil {
			scheduler.Applied = nil
		}
	}
	for _, c := range s.Caps {
		for _, dir := range []string{"upload", "download"} {
			down := dir == "download"
			rate := c.BitsPerSecond
			if down {
				rate = c.DownloadBitsPerSecond
			}
			limit := rate
			budget := s.UploadBudget
			if down {
				budget = s.DownloadBudget
			}
			if rate == 0 && c.TrafficPriority != "" {
				rate = budget
			}
			if rate == 0 {
				continue
			}
			e := Enforcement{UID: c.UID, Application: c.Application, Scope: c.Scope, Direction: dir, Configured: rate}
			app := c.key()
			unknownZone := false
			if k != nil && !c.StoredOnly {
				for _, b := range k.Bindings {
					if b.App != app {
						continue
					}
					// A covered binding replaces the pending observation. Its
					// application can be verified before its scope is known.
					if c.Scope != "" && b.Zone == "" {
						unknownZone = true
						continue
					}
					if c.Scope != "" && c.Scope != b.Zone {
						continue
					}
					if down && b.Protocol != "tcp" {
						e.Unsupported++
						continue
					}
					e.Eligible++
					if b.Covered && (down && b.Download && b.DownloadClass || !down && b.UploadClass) {
						e.Covered++
					}
				}
				for cookie, o := range tr.known {
					if o.app != app || m.boundCookies[cookie] || c.Scope != "" && o.zone != "" && c.Scope != o.zone {
						continue
					}
					if o.zone == "" && c.Scope != "" {
						unknownZone = true
						continue
					}
					if down && o.protocol != "tcp" {
						e.Unsupported++
						continue
					}
					e.Eligible++
					if o.refusal != "" {
						e.Reason = o.refusal
					} else {
						e.Pending++
					}
				}
				if rates := k.Ceilings[app][c.Scope]; len(rates) == 2 {
					e.Effective = rates[0]
					if down {
						e.Effective = rates[1]
					}
				}
			}
			e.Outside = e.Eligible - e.Covered
			switch {
			case c.StoredOnly || s.InterfacePending:
				e.State = "Unavailable"
				e.Reason = "No supported active binding path"
				if s.InterfacePending && s.LastError != "" {
					e.Reason = s.LastError
				}
			case s.Status == "Unsupported":
				e.State = "Error"
				e.Reason = s.LastError
				if strings.Contains(s.LastError, "cleanup refused") {
					e.Reason = "Cleanup needs operator review. " + s.LastError
				}
			case s.Status == "Applying" || s.Version != s.AppliedVersion:
				e.State = "Applying"
				e.Reason = "Preparing traffic classes and verifying the adapter."
				if s.Recovering {
					e.Reason = recoveryReason(s)
				}
			case !s.Enabled || s.Status == "Disabled":
				e.State = "Off"
			case k == nil || k.ProofBatch == 0:
				e.State = "Unknown"
				e.Reason = "No coverage evidence"
			case s.CoverageExpired:
				e.State = "Unknown"
				e.Reason = "Binding observation expired"
			case e.Outside > e.Pending || e.Unsupported > 0:
				e.State = "Partial"
				if e.Reason == "" {
					e.Reason = "Socket outside verified class or unsupported direction"
				}
			case unknownZone:
				e.State = "Unknown"
				e.Reason = "Connection zone not established"
			case s.DiscoverySnapshot.Overloaded:
				e.State = "Unknown"
				e.Reason = "Socket discovery overloaded. Some traffic may exceed the limit. Retrying automatically."
			case tr.previousGap || tr.lost || s.DiscoverySnapshot.Incomplete:
				e.State = "Unknown"
				e.Reason = "Incomplete socket discovery. Some traffic may exceed the limit."
			case tr.winePending > 0:
				e.State = "Applying"
				e.Reason = fmt.Sprintf("Waiting for Windows socket verification (%d candidates).", tr.winePending)
			case tr.completed.IsZero() || e.Pending > 0:
				e.State = "Applying"
				e.Reason = "Checking connection ownership."
				if e.Pending > 0 {
					e.Reason = fmt.Sprintf("Waiting for verified binding publication (%d pending).", e.Pending)
				}
			case s.Verification != "fresh" || now.Sub(tr.completed) > 2500*time.Millisecond:
				e.State = "Unknown"
				e.Reason = "Verification or discovery stale"
			case tr.unidentified > 0:
				e.State = "Unknown"
				e.Reason = "Unidentified socket candidates"
				if tr.wineUnknown {
					e.Reason = "Wine socket ownership is unconfirmed. Check the runtime, prefix and Windows handle owner."
				}
			case e.Eligible == 0:
				e.State = "Idle"
				e.Reason = "No known eligible connections"
			case e.Effective == 0 || e.Effective > rate || r.ValidMS == 0:
				e.State = "Unknown"
				e.Reason = "Class ceiling unverified"
			default:
				e.State = "Active"
			}
			if e.State == "Unknown" || e.State == "Applying" || e.State == "Error" || e.State == "Off" || e.State == "Unavailable" {
				e.Effective = 0
			}
			if e.Eligible > 0 && (e.State == "Active" || e.State == "Partial") && !s.CoverageExpired {
				p := 100 * float64(e.Covered) / float64(e.Eligible)
				e.Percent = &p
			}
			if limit != 0 {
				r.Rows = append(r.Rows, e)
			}
			// Report only an explicit priority under a directional budget. Applied
			// configuration, scheduler budget and class membership must agree.
			if c.TrafficPriority != "" && budget != 0 {
				e.Configured = budget
				if e.State == "Active" && (scheduler.Applied[dir] != budget || e.Effective > budget) {
					e.State, e.Reason, e.Percent, e.Effective = "Unknown", "Scheduler budget unverified", nil, 0
				}
				r.Priorities = append(r.Priorities, e)
			}
		}
	}
	r.CurrentState, r.CurrentReason = r.current(s, tr, scheduler.Applied)
	return r
}

// current summarizes the requested classes on known connections only.
// The legacy interface-wide Partial includes cumulative misses, including
// packets before binding. Never turn it into an application-wide guarantee.
func (r *CoverageReport) current(s *Snapshot, tr *tracking, budgets map[string]uint64) (string, string) {
	k := s.Kernel
	switch {
	case s.Recovering:
		return "Recovering", recoveryReason(s)
	case s.InterfacePending:
		return "Unavailable", "Waiting for the selected adapter"
	case s.Status == "Unsupported" || k != nil && (k.Fault != "" || k.Status == "Unsupported"):
		return "Error", "Controller verification failed. Check the adapter and recovery journal"
	case s.Status == "Applying" || s.Enabled && s.Version != s.AppliedVersion:
		return "Applying", "Reconciling traffic settings"
	case !s.Enabled || s.Status == "Disabled":
		return "Disabled", ""
	case k == nil || k.ProofBatch == 0 || s.CoverageExpired:
		return "Unknown", "No live controller observation"
	}
	active, pending, unknown := false, false, false
	for _, rows := range [][]Enforcement{r.Rows, r.Priorities} {
		for _, e := range rows {
			switch e.State {
			case "Partial", "Unavailable", "Error":
				return e.State, e.Reason
			case "Applying":
				pending = true
			case "Active":
				active = true
			case "Idle":
			default:
				unknown = true
			}
		}
	}
	switch {
	case s.DiscoverySnapshot.Overloaded || s.DiscoverySnapshot.Incomplete || tr.lost || tr.previousGap || r.Unidentified > 0:
		return "Unknown", "Socket discovery incomplete or ownership unresolved"
	case tr.completed.IsZero() && len(s.Caps) > 0 || pending || tr.winePending > 0:
		return "Discovering", "Verifying ownership and publishing bindings"
	case unknown || s.Verification != "fresh" || s.LastError != "":
		return "Unknown", "Check the directional rows and the last controller error"
	case k.Covered != len(k.Bindings):
		return "Partial", "One or more controller bindings lack live kernel coverage"
	case budgets["upload"] != s.UploadBudget || budgets["download"] != s.DownloadBudget:
		return "Unknown", "Directional budget differs from the scheduler"
	case !active:
		return "Idle", "No active application class. Priority needs a directional budget and eligible traffic"
	case r.ValidMS <= 0 || k.Covered == 0:
		return "Unknown", "Binding observation expired"
	default:
		return "Active", "Known connections only. Initial packets and undiscovered sockets can escape"
	}
}

func recoveryReason(s *Snapshot) string {
	if s.RecoveryAttempts > 0 && s.RecoveryCause != "" {
		return fmt.Sprintf("Recovery attempt %d. %s", s.RecoveryAttempts, s.RecoveryCause)
	}
	return "Checking ownership of the previous adapter and queues."
}

func isCapacity(err string) bool { return strings.Contains(err, "binding capacity") }
