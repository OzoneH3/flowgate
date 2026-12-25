// Package uploadshape publishes shaping-only socket bindings. It is never a
// firewall authority. No goroutine, polling or helper exists while disabled.
package uploadshape

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"flowgate/internal/identity"
)

// MaxCaps is the shared class-node capacity: one legacy or four zoned nodes.
const MaxCaps = 16
const MaxStoredCaps = 1024

type Cap struct {
	StoredOnly            bool   `json:"stored_only,omitempty"`
	Scope                 string `json:"scope,omitempty"`
	UID                   uint32 `json:"uid"`
	Application           string `json:"application"`
	BitsPerSecond         uint64 `json:"bits_per_second"`
	DownloadBitsPerSecond uint64 `json:"download_bits_per_second,omitempty"`
	// One priority for both directions. Omitted is Normal at all scope and
	// inheritance at a specific scope; explicit zone Normal overrides inheritance.
	// Shaping only, unrelated to firewall rule priority.
	TrafficPriority string `json:"traffic_priority,omitempty"`
}

func (c Cap) key() string { return strconv.FormatUint(uint64(c.UID), 10) + ":" + c.Application }

type Config struct {
	Enabled bool  `json:"enabled"`
	Caps    []Cap `json:"caps"`
	// Schema 4 preserves saved-only entries and optionally edits one exact key
	// and scope. A zero-rate entry with no priority deletes that saved setting.
	StoredEdit *Cap `json:"stored_edit,omitempty"`
	// Schema >=2 protects priority/budgets; schema 3 protects zone scopes in
	// either requested or stored state from older full-replacement clients.
	Schema         int    `json:"schema,omitempty"`
	UploadBudget   uint64 `json:"upload_budget_bits_per_second,omitempty"`
	DownloadBudget uint64 `json:"download_budget_bits_per_second,omitempty"`
}

// Preferences is the durable desired policy. It carries neither API revisions
// nor controller state, and an application key is not evidence of socket ownership.
type Preferences struct {
	Enabled        bool   `json:"enabled"`
	Caps           []Cap  `json:"caps"`
	UploadBudget   uint64 `json:"upload_budget_bits_per_second,omitempty"`
	DownloadBudget uint64 `json:"download_budget_bits_per_second,omitempty"`
}

var ErrSavePreferences = errors.New("could not save shaping preferences")

// Provisional traffic-priority constants, mirrored from the controller's
// allocate(); validated in the isolated guest only (not NetLimiter behaviour).
const (
	MinBudget = 16_000_000
	MaxBudget = 10_000_000_000
	minFloor  = 256_000
)

var floorPercent = map[string]uint64{"low": 10, "": 15, "normal": 15, "high": 20}

func advanced(c Config) bool {
	if c.UploadBudget != 0 || c.DownloadBudget != 0 {
		return true
	}
	for _, v := range c.Caps {
		if v.TrafficPriority != "" {
			return true
		}
	}
	return false
}

// allocationAdmitted repeats the controller's integer floor allocation for one
// direction so an unadmittable configuration is refused at CAS time instead of
// faulting the worker. The controller remains authoritative and re-checks.
func allocationAdmitted(budget uint64, caps []Cap, download bool) bool {
	if budget == 0 {
		return true
	}
	type entry struct {
		prio string
		cap  uint64
	}
	entries := []entry{{"", 0}}
	for _, c := range caps {
		limit := c.BitsPerSecond
		if download {
			limit = c.DownloadBitsPerSecond
		}
		if limit != 0 || c.TrafficPriority != "" {
			entries = append(entries, entry{c.TrafficPriority, limit})
		}
	}
	var total uint64
	nominal := make([]uint64, len(entries))
	for i, e := range entries {
		n := budget * floorPercent[e.prio] / 100
		if e.cap != 0 && e.cap < n {
			n = e.cap
		}
		nominal[i] = n
		total += n
	}
	pool := budget * 3 / 5
	for _, n := range nominal {
		floor := n
		if total > pool {
			floor = n * pool / total
		}
		if floor < minFloor {
			return false
		}
	}
	return true
}

type Binding struct {
	Protocol   string `json:"protocol,omitempty"`
	Wine       bool   `json:"wine,omitempty"`
	Zone       string `json:"zone"`
	Descriptor struct {
		Local     string `json:"local"`
		Remote    string `json:"remote"`
		NetNS     string `json:"netns"`
		Interface int    `json:"interface_index"`
	} `json:"descriptor"`
	App      string `json:"app"`
	Cookie   string `json:"cookie"`
	Covered  bool   `json:"covered"`
	Download bool   `json:"download"`
	// Direction eligibility of the applied class (cap or budgeted priority);
	// AND with Covered and snapshot expiry before reporting enforcement.
	UploadClass   bool `json:"upload_class"`
	DownloadClass bool `json:"download_class"`
}

// ServiceDrainSample records a final queue observation after the bounded
// drain timed out. A packet present here can still drain before deletion.
type ServiceDrainSample struct {
	Sequence     uint64 `json:"sequence"`
	Timeout      uint64 `json:"timeout"`
	MonotonicNS  uint64 `json:"t_ns"`
	Device       string `json:"device"`
	ClassID      string `json:"classid"`
	QueueLength  uint64 `json:"qlen"`
	BacklogBytes uint64 `json:"backlog_bytes"`
}

type KernelStatus struct {
	RecoverReaders       bool                           `json:"recover_readers,omitempty"`
	ReaderRestarts       uint64                         `json:"reader_restarts,omitempty"`
	LastReader           string                         `json:"last_reader,omitempty"`
	StableLeaves         bool                           `json:"stable_leaves,omitempty"`
	ServiceDrainTimeouts uint64                         `json:"service_drain_timeouts,omitempty"`
	ServiceDrainSamples  []ServiceDrainSample           `json:"service_drain_samples,omitempty"`
	UploadDeferred       bool                           `json:"upload_deferred,omitempty"`
	TCX                  bool                           `json:"tcx,omitempty"`
	DirectLinks          bool                           `json:"direct_link_queries,omitempty"`
	Quiesce              bool                           `json:"quiesce,omitempty"`
	WineGroup            int                            `json:"wine_group,omitempty"`
	Ceilings             map[string]map[string][]uint64 `json:"ceilings,omitempty"`
	BindingCapacity      int                            `json:"binding_capacity,omitempty"`
	PerAppCapacity       int                            `json:"per_app_capacity,omitempty"`
	ReservedPerApp       int                            `json:"reserved_per_app,omitempty"`
	ExpiredBindings      *int                           `json:"expired_bindings,omitempty"`
	NewBindings          *uint64                        `json:"new_bindings,omitempty"`
	Retarget             bool                           `json:"retarget,omitempty"`
	NativeProofSource    string                         `json:"native_proof_source,omitempty"`
	NativeProofTables    map[string]uint64              `json:"native_proof_tables,omitempty"`
	ProofBatch           int                            `json:"proof_batch,omitempty"`

	Compatibility json.RawMessage `json:"compatibility,omitempty"`
	Download      json.RawMessage `json:"download,omitempty"`
	// Observation of the controller's last successful verification, measured by
	// the controller at report time (age since the verification STARTED).
	VerifiedAgeMillis        *int64                     `json:"verified_age_ms"`
	Verification             string                     `json:"verification,omitempty"`
	Verifications            uint64                     `json:"verifications,omitempty"`
	StatusReports            uint64                     `json:"status_reports,omitempty"`
	ExistencePassMillis      *int64                     `json:"existence_pass_ms,omitempty"`
	MaintenanceCycles        uint64                     `json:"maintenance_cycles"`
	MaxMaintenancePassMillis int64                      `json:"max_maintenance_pass_ms"`
	MaxCompletionGapMillis   int64                      `json:"max_completion_gap_ms"`
	MaxRenewalSpanMillis     int64                      `json:"max_renewal_span_ms"`
	MaintenancePassMillis    *int64                     `json:"maintenance_pass_ms,omitempty"`
	ExistenceQueries         int                        `json:"existence_queries"`
	Segmentation             json.RawMessage            `json:"segmentation,omitempty"`
	TrafficPriority          json.RawMessage            `json:"traffic_priority,omitempty"`
	ValidForMillis           int64                      `json:"valid_for_ms"`
	Fault                    string                     `json:"fault,omitempty"`
	Limitations              []string                   `json:"limitations,omitempty"`
	Status                   string                     `json:"status"`
	Covered                  int                        `json:"covered_bindings"`
	Bindings                 []Binding                  `json:"bindings"`
	Apps                     map[string]json.RawMessage `json:"apps"`
	NextMinor                uint32                     `json:"next_minor"`
	Counters                 []struct {
		Packets uint64 `json:"packets"`
		Bytes   uint64 `json:"bytes"`
	} `json:"counters"`
}

// Clone the published tables without a JSON round trip under the manager
// lock. API callers can redact or expire the result independently.
func (k *KernelStatus) clone() *KernelStatus {
	if k == nil {
		return nil
	}
	out := *k
	out.ServiceDrainSamples = slices.Clone(k.ServiceDrainSamples)
	out.Bindings = slices.Clone(k.Bindings)
	out.Limitations = slices.Clone(k.Limitations)
	out.Counters = slices.Clone(k.Counters)
	if k.ExpiredBindings != nil {
		n := *k.ExpiredBindings
		out.ExpiredBindings = &n
	}
	if k.NewBindings != nil {
		n := *k.NewBindings
		out.NewBindings = &n
	}
	out.NativeProofTables = maps.Clone(k.NativeProofTables)
	out.Compatibility = slices.Clone(k.Compatibility)
	out.Download = slices.Clone(k.Download)
	out.Segmentation = slices.Clone(k.Segmentation)
	out.TrafficPriority = slices.Clone(k.TrafficPriority)
	out.Apps = maps.Clone(k.Apps)
	for app, b := range out.Apps {
		out.Apps[app] = slices.Clone(b)
	}
	out.Ceilings = maps.Clone(k.Ceilings)
	for key, rates := range k.Ceilings {
		out.Ceilings[key] = maps.Clone(rates)
		for zone, pair := range rates {
			out.Ceilings[key][zone] = slices.Clone(pair)
		}
	}
	for _, p := range []**int64{&out.VerifiedAgeMillis, &out.ExistencePassMillis, &out.MaintenancePassMillis} {
		if *p != nil {
			value := **p
			*p = &value
		}
	}
	return &out
}

type Snapshot struct {
	// Optional aggregate counters for administrator status requests only.
	Runtime             map[string]uint64 `json:"daemon_runtime,omitempty"`
	RecoveryAttempts    int               `json:"recovery_attempts,omitempty"`
	RecoveryCause       string            `json:"recovery_cause,omitempty"`
	FailureAgeMS        *int64            `json:"failure_age_ms,omitempty"`
	Recovering          bool              `json:"recovering,omitempty"`
	Enforcement         *CoverageReport   `json:"enforcement,omitempty"`
	DeploymentMode      string            `json:"deployment_mode"`
	InterfacePending    bool              `json:"interface_pending,omitempty"`
	VerifiedUntil       time.Time         `json:"verified_until"`
	CoverageValidMillis int64             `json:"coverage_valid_for_ms"`
	CoverageExpired     bool              `json:"coverage_snapshot_expired"`
	// Reader-side view of the controller's last successful verification: the
	// controller-observed age plus the time this snapshot has been held, derived
	// at read time; "unknown" is a sentinel, never upgraded.
	VerificationAgeMinMillis *int64            `json:"verification_age_min_ms,omitempty"`
	ObservationHeldMillis    *int64            `json:"observation_held_ms,omitempty"`
	ObservationRPCMillis     *int64            `json:"observation_rpc_ms,omitempty"`
	VerificationAgeMillis    *int64            `json:"verification_age_ms,omitempty"`
	Verification             string            `json:"verification,omitempty"`
	Version                  uint64            `json:"version"`
	AppliedVersion           uint64            `json:"applied_version"`
	Enabled                  bool              `json:"enabled"`
	Interface                string            `json:"interface"`
	Status                   string            `json:"status"`
	Caps                     []Cap             `json:"configured_caps"`
	UploadBudget             uint64            `json:"upload_budget_bits_per_second"`
	DownloadBudget           uint64            `json:"download_budget_bits_per_second"`
	Kernel                   *KernelStatus     `json:"kernel,omitempty"`
	ApplicationWide          bool              `json:"application_wide_guarantee"`
	Gaps                     map[string]uint64 `json:"known_gaps"`
	Discovery                DiscoveryStats    `json:"discovery"`
	DiscoverySnapshot        DiscoveryProgress `json:"discovery_snapshot"`
	Priority                 PriorityProgress  `json:"priority_discovery"`
	LastError                string            `json:"last_error,omitempty"`
	Updated                  time.Time         `json:"updated"`
	Coverage                 string            `json:"coverage"`
}

// DiscoveryStats are monotonic activity counters for the census-driven discovery
// path. They describe work performed, never uncovered traffic, and are kept
// apart from known_gaps for that reason.
type DiscoveryStats struct {
	// Manager lifetime. Queue entries and accepted command rows are separate
	// from the kernel's sampled live bindings and classified packet counters.
	Nominations        uint64 `json:"nominations"`
	Queued             uint64 `json:"queued"`
	PendingCookie      uint64 `json:"pending_cookie"`
	BoundCookie        uint64 `json:"bound_cookie"`
	ExactDuplicates    uint64 `json:"exact_duplicates"`
	QueueDepth         int    `json:"queue_depth"`
	Invalidated        uint64 `json:"invalidated"`
	ExpiredProofs      uint64 `json:"expired_proofs"`
	Retries            uint64 `json:"retries"`
	Published          uint64 `json:"published"`
	FailedRows         uint64 `json:"failed_rows"`
	Unconfirmed        uint64 `json:"unconfirmed"`
	WineGroupCalls     uint64 `json:"wine_group_calls"`
	WineGroupFlows     uint64 `json:"wine_group_flows"`
	WineGroupMisses    uint64 `json:"wine_group_misses"`
	WineDecisionOffers uint64 `json:"wine_decision_offers"`
	WineDecisionQueued uint64 `json:"wine_decision_queued"`
	WineIndependent    uint64 `json:"wine_independent"`

	CensusAttempts     uint64 `json:"census_attempts"`     // ticks that asked for a socket census
	CensusErrors       uint64 `json:"census_errors"`       // census calls that returned an error (partial rows unused)
	CensusPasses       uint64 `json:"census_passes"`       // successful complete censuses, including empty ones
	RowsVisited        uint64 `json:"rows_visited"`        // rows examined, skipped ones included (<= 512 per turn)
	SkippedUnusable    uint64 `json:"skipped_unusable"`    // rows without an inode
	SkippedBound       uint64 `json:"skipped_bound"`       // rows already bound in the kernel
	SkippedUID         uint64 `json:"skipped_uid"`         // rows of a UID without any cap
	SkippedUnconnected uint64 `json:"skipped_unconnected"` // unconnected/wildcard rows
	CandidateRows      uint64 `json:"candidate_rows"`      // rows handed to the shared resolution
	SharedResolutions  uint64 `json:"shared_resolutions"`  // ResolveBatch calls (each may census twice on retry)
	FlowsResolved      uint64 `json:"flows_resolved"`      // attributions returned by those calls
	EligibleCandidates uint64 `json:"eligible_candidates"` // candidates whose attribution was eligible (capped or not)
	BindRequests       uint64 `json:"bind_requests"`       // controller bind RPCs actually issued
	StaleBatches       uint64 `json:"stale_batches"`       // batches discarded because the configuration changed meanwhile
}

type Options struct {
	WineBatch                              func([]identity.Flow) []identity.Attribution
	Interface, Helpers, State, ParentNetNS string
	Zones                                  func() identity.NetworkZones
	HostTrial                              bool
	WineResolve                            func(identity.Flow) identity.Attribution
}
type transport interface {
	Call(map[string]any) (json.RawMessage, error)
	Close() error
}
type hint struct {
	nominated   uint64 // configuration at enqueue, never ownership evidence
	flow        identity.Flow
	app, cookie string
	wine        *wineProof
}
type Manager struct {
	tracking        tracking
	mu              sync.Mutex
	opts            Options
	cfg             Config
	snap            Snapshot
	running, closed bool
	dirty           bool
	sampleStart     time.Time // monotonic request anchor of the published kernel status
	sampleReceived  time.Time // monotonic response receipt; bounds observation timing
	wake            chan struct{}
	done            chan struct{}
	hints           chan hint
	coalesce        bool
	pending         map[string]bool
	boundCookies    map[string]bool
	start           func() (transport, error)
	resume          func(string) (transport, error)
	lastCrash       time.Time
	sockets         func() ([]identity.Socket, error)
	cleanup         func() error
	resolve         func(identity.Flow) identity.Attribution
	resolveBatch    func([]identity.Flow) []identity.Attribution
	priorityHints   func([]Cap) priorityHints
	savePreferences func(Preferences) error
}

func New(o Options, preferences Preferences, save func(Preferences) error) (*Manager, error) {
	if err := validateOptions(o); err != nil {
		return nil, err
	}
	m := newManager(o)
	m.savePreferences = save
	m.start = func() (transport, error) { return startProcess(o) }
	m.resume = func(generation string) (transport, error) { return startProcessMode(o, false, generation) }
	m.cleanup = func() error { return cleanupProcess(o) }
	if _, err := os.Lstat(filepath.Join(o.State, "owner.json")); err == nil {
		m.dirty = true
		m.snap.Status = "Unsupported"
		m.snap.LastError = "Owned journal remains; explicit configuration required for verified reconciliation"
	}
	if err := m.restorePreferences(preferences); err != nil {
		return nil, fmt.Errorf("stored shaping preferences: %w", err)
	}
	return m, nil
}

func (m *Manager) restorePreferences(p Preferences) error {
	c := Config{Enabled: p.Enabled, Caps: p.Caps, UploadBudget: p.UploadBudget, DownloadBudget: p.DownloadBudget}
	if err := validateConfig(c); err != nil {
		return err
	}
	m.cfg = kernelConfig(c)
	m.snap.Enabled = c.Enabled
	m.snap.Caps = append([]Cap{}, c.Caps...)
	m.snap.UploadBudget, m.snap.DownloadBudget = c.UploadBudget, c.DownloadBudget
	if c.Enabled {
		m.snap.Status = "Applying"
		m.snap.LastError = ""
	} else if !m.dirty {
		m.snap.AppliedVersion = m.snap.Version
	}
	return nil
}

// Resume starts normal discovery after the daemon has initialized its other
// services. An old controller journal is reconciled before new bindings.
func (m *Manager) Resume() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Enabled && !m.running && !m.closed {
		m.startWorkerLocked()
	}
}
func newManager(o Options) *Manager {
	m := &Manager{opts: o, wake: make(chan struct{}, 1), hints: make(chan hint, 4*identity.MaxShapingBatch), pending: map[string]bool{}, sockets: func() ([]identity.Socket, error) { return identity.ShapingCandidates(DiscoveryCapacity, nil) }, resolve: identity.Resolve, resolveBatch: identity.ResolveBatch, priorityHints: nativePriorityHints}
	m.coalesce = !o.HostTrial && os.Getenv("FLOWGATE_EXPERIMENTAL_SHAPING_QUEUE") == "1"
	mode := "isolated"
	if o.HostTrial {
		mode = "host-trial"
	}
	m.snap = Snapshot{DeploymentMode: mode, Version: 1, Interface: o.Interface, Status: "Disabled", Caps: []Cap{}, Gaps: map[string]uint64{}, Coverage: "verified socket bindings only; first packets and unobserved sockets may escape; never application-wide"}
	return m
}
func (m *Manager) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked()
}

func (m *Manager) HasWineResolver() bool { return m.opts.WineResolve != nil }
func (m *Manager) snapshotLocked() Snapshot {
	now := time.Now()
	// Deep copy keeps API serialization independent from worker publication.
	s := m.snap
	s.Discovery.QueueDepth = len(m.hints)
	if !m.lastCrash.IsZero() {
		age := now.Sub(m.lastCrash).Milliseconds()
		s.FailureAgeMS = &age
	}
	s.Gaps = maps.Clone(s.Gaps)
	s.Caps = slices.Clone(s.Caps)
	s.Kernel = s.Kernel.clone()
	if s.Kernel != nil && now.After(m.snap.VerifiedUntil) {
		s.Kernel.Covered = 0
		if s.Status == "Active" {
			s.Status = "Partial"
		}
		s.CoverageExpired = true
	}
	if s.Kernel != nil && (s.CoverageExpired || s.Status == "Unsupported" || s.Status == "Disabled" || s.Kernel.Status == "Unsupported" || s.Kernel.Fault != "") {
		s.Kernel.Covered = 0
		for i := range s.Kernel.Bindings {
			s.Kernel.Bindings[i].Covered = false
		}
	}
	if s.Kernel != nil {
		s.VerificationAgeMinMillis, s.VerificationAgeMillis, s.ObservationHeldMillis, s.ObservationRPCMillis = verificationInterval(m.snap.Kernel, m.sampleStart, m.sampleReceived, now)
		k := *m.snap.Kernel
		k.VerifiedAgeMillis = s.VerificationAgeMillis
		_, s.Verification = verificationView(&k, time.Time{}, now)
		// Stale/unknown verification can only downgrade Active; Applying and
		// Unsupported are preserved as published.
		if s.Status == "Active" && s.Verification != "fresh" {
			s.Status = "Partial"
		}
	}
	// Remaining lifetime at this read, not the immutable controller TTL. A UI
	// may anchor this conservative floor at its request start; rereads cannot
	// resurrect an old observation. It is reporting only, never authority.
	if s.Kernel != nil && s.Kernel.Covered > 0 && !s.CoverageExpired {
		s.CoverageValidMillis = m.snap.VerifiedUntil.Sub(now).Milliseconds()
		if s.CoverageValidMillis < 0 {
			s.CoverageValidMillis = 0
		}
		if s.CoverageValidMillis > 5000 {
			s.CoverageValidMillis = 5000
		}
	}
	s.Enforcement = m.report(&s, now)
	return s
}

// verificationInterval brackets the age since verification START. The controller
// floors its age to milliseconds at an instant between request and receipt.
// Keep transit uncertainty explicit; neither bound is controller/lease health.
func verificationInterval(k *KernelStatus, start, received, now time.Time) (lower, upper, held, rpc *int64) {
	if k == nil || k.VerifiedAgeMillis == nil || *k.VerifiedAgeMillis < 0 || start.IsZero() || received.IsZero() || received.Before(start) || now.Before(received) {
		return
	}
	base := *k.VerifiedAgeMillis
	// A controller report is bounded by its RPC deadline; reject corrupt ages
	// instead of wrapping arithmetic into apparently fresh evidence.
	const maxMillis = int64(1 << 62)
	if base > maxMillis {
		return
	}
	h := now.Sub(received).Milliseconds()
	r := (received.Sub(start) + time.Millisecond - 1) / time.Millisecond
	l := base + h
	u := base + 1 + int64((now.Sub(start)+time.Millisecond-1)/time.Millisecond)
	rr := int64(r)
	return &l, &u, &h, &rr
}

// verificationView ages the controller-observed verification by the time the
// snapshot has been held (monotonic anchor), and labels it with the controller's
// own thresholds: fresh <= 1 s, stale <= 2 s, otherwise unknown. A controller
// that reported no observation (older controller, or never verified) stays
// unknown with no age; a label is never upgraded beyond what the controller said.
func verificationView(k *KernelStatus, sampleStart, now time.Time) (*int64, string) {
	if k == nil || k.VerifiedAgeMillis == nil {
		return nil, "unknown"
	}
	age := *k.VerifiedAgeMillis
	if !sampleStart.IsZero() && now.After(sampleStart) {
		age += now.Sub(sampleStart).Milliseconds()
	}
	label := "unknown"
	if k.Verification == "fresh" || k.Verification == "stale" {
		switch {
		case age <= 1000:
			label = "fresh"
		case age <= 2000:
			label = "stale"
		}
		if k.Verification == "stale" && label == "fresh" {
			label = "stale"
		}
	}
	return &age, label
}

func validateConfig(c Config) error {
	if len(c.Caps) > MaxStoredCaps+MaxCaps*3 {
		return fmt.Errorf("too many saved shaping entries")
	}
	for _, b := range []uint64{c.UploadBudget, c.DownloadBudget} {
		if b != 0 && (b < MinBudget || b > MaxBudget) {
			return fmt.Errorf("invalid budget (16..10000Mbit/s, or 0 for none)")
		}
	}
	seen := map[string]bool{}
	for _, v := range c.Caps {
		if (v.Scope != "" && v.Scope != "local" && v.Scope != "internet") || len(v.Application) == 0 || len(v.Application) > 512 || strings.ContainsAny(v.Application, "\x00\r\n") || (v.TrafficPriority != "" && v.TrafficPriority != "low" && v.TrafficPriority != "high" && !(v.Scope != "" && v.TrafficPriority == "normal")) || (v.BitsPerSecond == 0 && v.DownloadBitsPerSecond == 0 && v.TrafficPriority == "") || (v.BitsPerSecond != 0 && (v.BitsPerSecond < 1_000_000 || v.BitsPerSecond > 1_000_000_000)) || (v.DownloadBitsPerSecond != 0 && (v.DownloadBitsPerSecond < 1_000_000 || v.DownloadBitsPerSecond > 1_000_000_000)) {
			return fmt.Errorf("invalid native application cap or rate (1..1000Mbit/s)")
		}
		if seen[v.key()+"\x00"+v.Scope] {
			return fmt.Errorf("duplicate application cap")
		}
		seen[v.key()+"\x00"+v.Scope] = true
	}
	active := kernelConfig(c)
	if len(c.Caps)-len(active.Caps) > MaxStoredCaps || len(active.Caps) > MaxCaps*3 {
		return fmt.Errorf("too many shaping entries")
	}
	if !c.Enabled && (len(active.Caps) != 0 || c.UploadBudget != 0 || c.DownloadBudget != 0) {
		return fmt.Errorf("disabled configuration must have no enforceable caps or budgets")
	}
	if err := validateZones(active); err != nil {
		return err
	}
	if !allocationAdmitted(c.UploadBudget, aggregateCaps(active.Caps, c.UploadBudget, false), false) || !allocationAdmitted(c.DownloadBudget, aggregateCaps(active.Caps, c.DownloadBudget, true), true) {
		return fmt.Errorf("allocation_below_minimum")
	}
	return nil
}

func kernelConfig(c Config) Config {
	all := c.Caps
	c.Caps = nil
	for _, cap := range all {
		if !cap.StoredOnly {
			c.Caps = append(c.Caps, cap)
		}
	}
	return c
}

func hasStoredOnly(caps []Cap) bool {
	for _, cap := range caps {
		if cap.StoredOnly {
			return true
		}
	}
	return false
}

// Configure accepts desired state, not a claim that kernel changes completed.
// CAS makes lost acknowledgements reconcilable by reading version/configuration.
func (m *Manager) Configure(expected uint64, c Config) (Snapshot, error) {
	c.Caps = append([]Cap(nil), c.Caps...)
	for i := range c.Caps {
		if c.Caps[i].Scope == "all" {
			c.Caps[i].Scope = ""
		}
		if c.Caps[i].TrafficPriority == "normal" && c.Caps[i].Scope == "" {
			c.Caps[i].TrafficPriority = "" // explicit Normal is the default
		}
	}
	if err := validateConfig(c); err != nil {
		return Snapshot{}, err
	}
	if hasStoredOnly(c.Caps) || (c.StoredEdit != nil && c.Schema != 4) {
		return Snapshot{}, fmt.Errorf("schema_upgrade_required")
	}
	active := kernelConfig(c)
	active.StoredEdit = nil
	m.mu.Lock()
	if (hasStoredOnly(m.snap.Caps) && c.Schema != 4) ||
		((zoned(c) || zoned(m.cfg)) && c.Schema != 3 && c.Schema != 4) ||
		((advanced(c) || advanced(m.cfg)) && c.Schema != 2 && c.Schema != 3 && c.Schema != 4) {
		m.mu.Unlock()
		return Snapshot{}, fmt.Errorf("schema_upgrade_required")
	}
	if m.closed {
		m.mu.Unlock()
		return Snapshot{}, fmt.Errorf("controller closed")
	}
	if expected != m.snap.Version {
		m.mu.Unlock()
		return Snapshot{}, fmt.Errorf("stale_version")
	}
	if c.Schema == 4 {
		edit := c.StoredEdit
		if edit != nil {
			copy := *edit
			if copy.Scope == "all" {
				copy.Scope = ""
			}
			copy.StoredOnly = true
			edit = &copy
		}
		for _, cap := range m.snap.Caps {
			if cap.StoredOnly && (edit == nil || cap.key() != edit.key() || cap.Scope != edit.Scope) {
				c.Caps = append(c.Caps, cap)
			}
		}
		if edit != nil && (edit.BitsPerSecond != 0 || edit.DownloadBitsPerSecond != 0 || edit.TrafficPriority != "") {
			c.Caps = append(c.Caps, *edit)
		}
		if err := validateConfig(c); err != nil {
			m.mu.Unlock()
			return Snapshot{}, err
		}
	}
	// Leave a full policy generation of headroom for in-flight discovery. The
	// worker rotates its owned generation before consuming the reserved tail.
	if !sameKernelPolicy(active, m.cfg) && len(active.Caps) > 0 && m.snap.Kernel != nil && m.snap.Kernel.NextMinor > 0xffef-2*MaxCaps {
		m.mu.Unlock()
		return Snapshot{}, fmt.Errorf("class_generation_exhausted: wait for owned generation rotation")
	}
	if m.savePreferences != nil {
		p := Preferences{Enabled: c.Enabled, Caps: c.Caps, UploadBudget: c.UploadBudget, DownloadBudget: c.DownloadBudget}
		if err := m.savePreferences(p); err != nil {
			m.mu.Unlock()
			return Snapshot{}, fmt.Errorf("%w: %v", ErrSavePreferences, err)
		}
	}
	m.cfg = active
	m.tracking = tracking{}
	m.snap.Version++
	m.snap.Enabled = c.Enabled
	m.snap.Caps = append([]Cap{}, c.Caps...)
	m.snap.UploadBudget, m.snap.DownloadBudget = c.UploadBudget, c.DownloadBudget
	m.snap.Status = "Applying"
	m.snap.LastError = ""
	m.snap.Updated = time.Now()
	if !m.running && (c.Enabled || m.dirty) {
		m.startWorkerLocked()
	}
	if !m.running {
		m.snap.Status = "Disabled"
		m.snap.AppliedVersion = m.snap.Version
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
	accepted := m.snapshotLocked()
	m.mu.Unlock()
	return accepted, nil
}

func (m *Manager) startWorkerLocked() {
	m.running = true
	m.done = make(chan struct{})
	go m.run()
}

func sameKernelPolicy(a, b Config) bool {
	return a.Enabled == b.Enabled && a.UploadBudget == b.UploadBudget &&
		a.DownloadBudget == b.DownloadBudget && slices.Equal(a.Caps, b.Caps)
}
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.cfg = Config{}
	done := m.done
	running := m.running
	select {
	case m.wake <- struct{}{}:
	default:
	}
	m.mu.Unlock()
	if running {
		<-done
	}
}
func (m *Manager) gap(reason string) { m.mu.Lock(); m.snap.Gaps[reason]++; m.mu.Unlock() }
func (m *Manager) discovered(d DiscoveryStats) {
	m.mu.Lock()
	s := &m.snap.Discovery
	s.CensusAttempts += d.CensusAttempts
	s.CensusErrors += d.CensusErrors
	s.CensusPasses += d.CensusPasses
	s.RowsVisited += d.RowsVisited
	s.SkippedUnusable += d.SkippedUnusable
	s.SkippedBound += d.SkippedBound
	s.SkippedUID += d.SkippedUID
	s.SkippedUnconnected += d.SkippedUnconnected
	s.CandidateRows += d.CandidateRows
	s.SharedResolutions += d.SharedResolutions
	s.FlowsResolved += d.FlowsResolved
	s.EligibleCandidates += d.EligibleCandidates
	s.BindRequests += d.BindRequests
	s.StaleBatches += d.StaleBatches
	m.mu.Unlock()
}
func eligible(a identity.Attribution) (string, string) {
	if !a.VisibilityComplete || a.Status != "directly-associated" || len(a.Owners) != 1 || len(a.Sockets) != 1 || a.Application == nil {
		return "", ""
	}
	p := a.Owners[0]
	if p.PID != p.ThreadGroup || p.HolderWitness != "" || p.Application.Kind != "native" || p.Application.Hosted != nil || identity.RuntimeRuleBlocked(&p.Application) != "" {
		return "", ""
	}
	return strconv.FormatUint(uint64(p.UID), 10) + ":" + p.Application.Key, a.Sockets[0].Cookie
}

// Offer never takes a verdict. Native nominations require a full helper
// proof. A fresh Wine lease still needs the controller publication checks.
func (m *Manager) Offer(f identity.Flow, a identity.Attribution) {
	if f.Direction != "outgoing" {
		return
	}
	app, cookie := eligible(a)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cfg.Enabled || !m.running {
		return
	}
	var proof *wineProof
	if app == "" && m.opts.WineResolve != nil && a.Table != nil && f.Protocol == "tcp" {
		m.snap.Discovery.WineDecisionOffers++
		if start := a.TakeWineTCPStart(f); start > 0 {
			app, proof = wineLease(f, a, start)
			if proof != nil {
				cookie = proof.Socket.Cookie
			}
		}
	}
	if app == "" {
		m.snap.Gaps["unsupported_or_shared_observation"]++
		return
	}
	wanted := false
	for _, c := range m.cfg.Caps {
		if c.key() == app {
			wanted = true
			break
		}
	}
	if !wanted {
		return
	}
	m.snap.Discovery.Nominations++
	if m.pending[cookie] {
		m.snap.Discovery.PendingCookie++
		return
	}
	if m.boundCookies[cookie] {
		m.snap.Discovery.BoundCookie++
		return
	}
	select {
	case m.hints <- hint{nominated: m.snap.Version, flow: f, app: app, cookie: cookie, wine: proof}:
		if proof != nil {
			m.snap.Discovery.WineDecisionQueued++
		}
		m.pending[cookie] = true
		m.snap.Discovery.Queued++
		m.remember(cookie, observation{app: app, protocol: f.Protocol})
	default:
		m.snap.Gaps["hint_capacity"]++
		m.tracking.lost = true
	}
}
func (m *Manager) current() (Config, uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg, m.snap.Version, m.closed
}
func (m *Manager) fail(err error) {
	m.mu.Lock()
	m.snap.Status = "Unsupported"
	m.snap.Recovering = false
	if m.snap.LastError != "" {
		m.snap.LastError += "; " + err.Error()
	} else {
		m.snap.LastError = err.Error()
	}
	m.snap.Kernel = nil
	m.snap.Updated = time.Now()
	m.mu.Unlock()
}
func call(t transport, q map[string]any) (json.RawMessage, error) { return t.Call(q) }
func quiesce(t transport) error {
	raw, err := call(t, map[string]any{"op": "quiesce"})
	if err != nil {
		return err
	}
	var reply struct{ Quiesced bool }
	if json.Unmarshal(raw, &reply) != nil || !reply.Quiesced {
		return errors.New("shaping controller did not confirm withdrawal")
	}
	return nil
}

// Grafting or detaching root and clsact can temporarily deactivate the
// transmit queue. Keep only the neutral, owned topology across a quick
// reversal. Remain Applying until Close has confirmed full cleanup. Neither
// stale wakeups nor repeated disable requests extend this deadline.
func (m *Manager) reenableDuringDrain() bool {
	deadline := time.NewTimer(650 * time.Millisecond)
	defer deadline.Stop()
	for {
		cfg, _, closed := m.current()
		if closed || cfg.Enabled {
			return !closed && cfg.Enabled
		}
		select {
		case <-m.wake:
		case <-deadline.C:
			return false
		}
	}
}

func (m *Manager) run() {
	ctx := pprof.WithLabels(context.Background(), pprof.Labels("flowgate_work", "shaping"))
	pprof.SetGoroutineLabels(ctx)
	// One worker serializes configuration and all helper commands; no IO under
	// daemon policy lock or Manager.mu. No automatic restart after an unknown fault.
	restartOnEnable := false
	var attemptedVersion uint64
	defer func() {
		m.mu.Lock()
		m.running = false
		close(m.done)
		if (restartOnEnable || m.snap.Version != attemptedVersion) && (m.cfg.Enabled || m.dirty) && !m.closed {
			m.startWorkerLocked()
		}
		m.mu.Unlock()
	}()
	var token string
	for {
		restartOnEnable, token = m.session(token, &attemptedVersion)
		if token == "" {
			return
		}
		m.mu.Lock()
		delay := m.planRecovery(time.Now())
		m.mu.Unlock()
		if delay == 0 {
			return
		}
		// Serial ownership spans reaping, backoff and the replacement worker.
		// Consume edits only after re-reading the latest desired version.
		time.Sleep(delay)
	}
}

func (m *Manager) planRecovery(now time.Time) time.Duration {
	if m.closed || !m.cfg.Enabled || m.resume == nil {
		return 0
	}
	if now.Sub(m.lastCrash) > time.Minute {
		m.snap.RecoveryAttempts = 0
	}
	m.lastCrash = now
	m.snap.RecoveryCause = "Controller process killed. Rechecking the adapter, journal and bindings."
	if m.snap.RecoveryAttempts >= 2 {
		m.snap.LastError = "Repeated controller failure. Inspect the adapter and recovery journal before retrying."
		m.snap.Status = "Unsupported"
		m.snap.Recovering = false
		return 0
	}
	m.snap.RecoveryAttempts++
	m.snap.Recovering = true
	m.snap.Status = "Applying"
	m.snap.LastError = ""
	m.snap.AppliedVersion = 0
	m.snap.Kernel = nil
	m.snap.VerifiedUntil = time.Time{}
	m.tracking = tracking{}
	m.boundCookies = nil
	m.pending = map[string]bool{}
	for len(m.hints) > 0 {
		<-m.hints
	}
	return time.Duration(m.snap.RecoveryAttempts) * 250 * time.Millisecond
}

func (m *Manager) session(resume string, attemptedVersion *uint64) (restartOnEnable bool, next string) {
	tick := time.NewTimer(0)
	var urgent, scaled, canPause bool
	var nextCensus time.Time
	var nextWine time.Time
	var renewals []Binding
	var cursor renewalCursor
	fair := m.coalesce
	var windows wineDiscovery
	defer tick.Stop()
	var t transport
	var applied uint64
	var bound = map[string]bool{}
	var discovery discoverySnapshot
	var priority priorityQueue
	previousCaps := map[string]Cap{}
	var previousConfig Config
	discovery.reset()
	defer func() {
		if t != nil {
			if err := t.Close(); err != nil {
				m.fail(err)
				if crashed, ok := t.(interface{ lostGeneration(error) string }); ok {
					next = crashed.lostGeneration(err)
				}
			} else {
				m.mu.Lock()
				m.dirty = false
				m.mu.Unlock()
			}
		}
	}()
	for {
		cfg, version, closed := m.current()
		*attemptedVersion = version
		if !cfg.Enabled || closed {
			discovery.reset()
			m.publishDiscovery(&discovery)
			m.mu.Lock()
			dirty := m.dirty
			m.mu.Unlock()
			if t == nil && dirty && m.cleanup != nil {
				if err := m.cleanup(); err != nil {
					m.fail(err)
					return
				}
			}
			if t != nil && !closed && canPause {
				if err := quiesce(t); err != nil {
					m.fail(err)
					return
				}
				m.mu.Lock()
				m.snap.Kernel = nil
				m.pending = map[string]bool{}
				m.boundCookies = nil
				for len(m.hints) > 0 {
					<-m.hints
				}
				m.mu.Unlock()
				if m.reenableDuringDrain() {
					applied, previousConfig, previousCaps = 0, Config{}, nil
					bound = map[string]bool{}
					priority, windows, renewals = priorityQueue{}, nil, nil
					cursor = renewalCursor{}
					nextCensus = time.Time{}
					continue
				}
			}
			if t != nil {
				err := t.Close()
				t = nil
				if err != nil {
					m.fail(err)
					return
				}
			}
			m.mu.Lock()
			m.dirty = false
			// An enable arriving during cleanup must be processed by this same worker.
			if m.cfg.Enabled && !m.closed {
				m.mu.Unlock()
				continue
			}
			m.snap.Status = "Disabled"
			m.snap.Recovering = false
			m.snap.Kernel = nil
			m.snap.AppliedVersion = m.snap.Version
			m.pending = map[string]bool{}
			m.boundCookies = nil
			for len(m.hints) > 0 {
				<-m.hints
			}
			restartOnEnable = true
			m.mu.Unlock()
			return
		}
		if t == nil {
			var err error
			m.mu.Lock()
			m.snap.Recovering = m.dirty
			m.dirty = true
			m.mu.Unlock()
			if resume != "" {
				t, err = m.resume(resume)
				resume = ""
			} else {
				t, err = m.start()
			}
			m.mu.Lock()
			m.snap.Recovering = false
			m.mu.Unlock()
			if err != nil {
				m.fail(err)
				return
			}
			m.gap("first_packet_binding_race")
			// Re-read the current policy after potentially slow reconciliation.
			continue
		}
		if applied != version && (applied == 0 || !sameKernelPolicy(cfg, previousConfig)) {
			// One full desired policy: configured population, budgets and
			// priorities. The controller removes instantiated applications that
			// are no longer configured and applies an ordered class batch.
			// A flat policy need not observe changing scopes. Refresh the
			// actual descriptor set before selecting any scoped leaves.
			if applied != 0 && scaled && m.opts.Zones != nil && zoned(cfg) && m.stableLayout() {
				if err := m.refreshScopes(t); err != nil {
					m.fail(err)
					return
				}
				if _, v, closed := m.current(); closed || v != version {
					continue
				}
			}
			apps := zonePolicy(cfg.Caps)
			if _, err := call(t, map[string]any{"op": "policy", "upload_budget": cfg.UploadBudget, "download_budget": cfg.DownloadBudget, "apps": apps}); err != nil {
				m.fail(err)
				return
			}
			var changed []Cap
			for _, c := range cfg.Caps {
				if previousCaps[c.key()+"\x00"+c.Scope] != c {
					changed = append(changed, c)
				}
			}
			previousCaps = map[string]Cap{}
			for _, c := range cfg.Caps {
				previousCaps[c.key()+"\x00"+c.Scope] = c
			}
			priority = priorityQueue{}
			if len(changed) > 0 {
				priority.hints = m.priorityHints(changed)
			}
			priority.hints.view.Version = version
			m.publishPriority(&priority)
			previousConfig = cfg
			discovery.clearRetry() // cap edits may request a fresh attempt, never reset progress
			bound = map[string]bool{}
		}
		if applied != version {
			urgent = true
			renewals = nil
			nextWine = time.Time{}
			applied = version
			m.mu.Lock()
			m.snap.AppliedVersion = version
			m.mu.Unlock()
		}
		// Refresh the published kernel truth before accepting more hints. An expired
		// lease or missing map entry is never presented as Active by userspace alone.
		sampleStart := time.Now()
		readOp := "status"
		if scaled {
			readOp = "observe"
		}
		raw, err := call(t, map[string]any{"op": readOp})
		sampleReceived := time.Now()
		if err != nil {
			m.fail(err)
			return
		}
		var ks KernelStatus
		if err = json.Unmarshal(raw, &ks); err != nil {
			m.fail(err)
			return
		}
		if ks.Status == "Unsupported" || ks.Fault != "" {
			m.fail(fmt.Errorf("controller unsupported: %s", ks.Fault))
			return
		}
		if ks.NextMinor > 0xffef-2*MaxCaps { // application ids exclude reserved budget/bypass/default
			if err = t.Close(); err != nil {
				m.fail(err)
				return
			}
			t = nil
			cursor = renewalCursor{}
			canPause = false
			scaled = false
			applied = 0
			bound = map[string]bool{}
			m.gap("class_generation_rotation")
			continue
		}
		if m.opts.Zones != nil && zoned(cfg) {
			changes := m.zoneChanges(ks.Bindings)
			if len(changes) > 0 {
				if _, err := call(t, map[string]any{"op": "rezone", "bindings": changes}); err != nil {
					m.fail(err)
					return
				}
				continue
			}
		}
		bound = map[string]bool{}
		for _, b := range ks.Bindings {
			bound[b.Cookie] = true
		}
		m.mu.Lock()
		m.boundCookies = bound
		m.settleBindings(ks.Bindings)
		m.snap.Kernel = &ks
		m.sampleStart = sampleStart
		m.sampleReceived = sampleReceived
		m.snap.VerifiedUntil = sampleStart.Add(time.Duration(ks.ValidForMillis) * time.Millisecond)
		m.snap.Status = "Partial"
		m.snap.Updated = time.Now()
		if isCapacity(m.snap.LastError) && !m.tracking.sweeping {
			resolved := true
			for cookie, o := range m.tracking.known {
				if isCapacity(o.refusal) && !bound[cookie] {
					resolved = false
					break
				}
			}
			if resolved {
				m.snap.LastError = ""
			}
		}
		// Automatic discovery cannot enumerate every new/unconnected socket before
		// first traffic; retain Partial even if the requested subset is fully bound.
		if m.snap.Version != applied {
			m.snap.Status = "Applying"
		}
		m.mu.Unlock()
		canPause = ks.Quiesce
		scaled = ks.ProofBatch == identity.MaxShapingBatch
		width := identity.MaxResolveBatch
		pause := time.Second
		if scaled {
			width = identity.MaxShapingBatch
			// Drain the frozen population without waiting a second per batch.
			// Keep normal census frequency once the backlog is clear.
			pause = min(500*time.Millisecond, time.Until(nextCensus))
			if urgent || discovery.view.Pending > 0 || len(priority.rows) > 0 {
				pause = 0
			}
		}
		if len(renewals) > 0 || len(windows) > 0 {
			pause = 0
		}
		tick.Reset(pause)
		select {
		case <-m.wake:
			continue
		case h := <-m.hints:
			m.publishOffers(t, h, version, width, scaled, bound)
		case <-tick.C:
			if len(renewals) == 0 && time.Now().After(nextWine) {
				for _, b := range ks.Bindings {
					if b.Wine {
						renewals = append(renewals, b)
					}
				}
				if fair {
					cursor.order(renewals)
				} else if ks.WineGroup == identity.MaxRuntimeObservationFlows && m.opts.WineBatch != nil {
					groupRenewals(renewals)
				}
				nextWine = time.Now().Add(time.Second)
			}
			if len(renewals) > 0 {
				n, err := m.renewWine(t, renewals, version, ks.WineGroup)
				if err != nil {
					m.fail(err)
					return
				}
				if fair && n > 0 {
					cursor = renewalKey(renewals[n-1])
				}
				renewals = renewals[n:]
				// One expensive discovery per renewal doubles the revisit time
				// under overload. Finish a slow, finite renewal round first.
				// Still observe kernel state and service edits between groups.
				if renewalDebt(len(renewals), time.Until(nextWine)) {
					continue
				}
			}
			// Give policy edits, kernel observations and expiring leases a turn
			// between Windows groups. Never restart at the first eight sockets.
			if len(windows) > 0 {
				m.discoverWine(t, &windows, version, width, bound)
				if len(windows) == 0 && discovery.view.Pending == 0 && !discovery.view.Incomplete {
					m.completeSweep(version)
				}
				continue
			}
			if scaled && discovery.view.Pending == 0 && !urgent && time.Now().Before(nextCensus) {
				continue
			}
			urgent = false
			if discovery.view.Pending == 0 {
				nextCensus = time.Now().Add(time.Second)
			}
			if len(cfg.Caps) == 0 {
				discovery.reset()
				m.publishDiscovery(&discovery)
				continue
			}
			if discovery.view.Pending == 0 {
				if time.Now().Before(discovery.view.NextRetry) {
					continue
				}
				m.discovered(DiscoveryStats{CensusAttempts: 1})
				start := time.Now()
				rows, er := m.sockets()
				er = discovery.load(rows, er, start)
				if er != nil {
					m.discovered(DiscoveryStats{CensusErrors: 1})
					m.gap("discovery_failed")
					if discovery.view.Overloaded {
						m.gap("discovery_overloaded")
					}
					if scaled {
						// Leave at least one second between failed dumps, including
						// when settings or hints arrive during the previous attempt.
						discovery.view.NextRetry = time.Now().Add(time.Second)
						nextCensus = discovery.view.NextRetry
					}
					m.publishDiscovery(&discovery)
					if !scaled || !discovery.view.Overloaded {
						continue
					}
					h := nativeHints(cfg.Caps, DiscoveryCapacity)
					if len(h.inodes) == 0 || !discovery.target(identity.ShapingCandidates(DiscoveryCapacity, h.inodes)) {
						continue
					}
				} else {
					m.discovered(DiscoveryStats{CensusPasses: 1})
					m.beginSweep(rows, version)
				}
				m.publishDiscovery(&discovery)
			}
			// Retained rows are hints only. Advance even across cap edits;
			// fresh resolution and the version guard still precede binding.
			priority.selectRows(&discovery)
			seen := map[string]bool{}
			var candidates []identity.Socket
			var flows []identity.Flow
			stats := DiscoveryStats{}
			stop := false
			for i := 0; i < DiscoveryScanBudget && len(candidates) < width; i++ {
				var s identity.Socket
				var ok bool
				// Use at most half the width for hints. The remainder advances
				// background discovery, including during repeated configuration edits.
				if i < width/2 {
					s, ok = priority.next()
				}
				if !ok {
					s, ok = discovery.next()
				}
				if !ok {
					break
				}
				_, v, closed := m.current()
				if closed || v != version {
					stop = true
					break
				}
				stats.RowsVisited++
				if seen[s.Cookie] {
					continue
				}
				seen[s.Cookie] = true
				if s.Inode == 0 {
					stats.SkippedUnusable++
					continue
				}
				if bound[s.Cookie] {
					stats.SkippedBound++
					continue
				}
				uidWanted := false
				for _, c := range cfg.Caps {
					if c.UID == s.UID {
						uidWanted = true
						break
					}
				}
				if !uidWanted {
					stats.SkippedUID++
					continue
				}
				if !s.Remote.IsValid() || s.Remote.Port() == 0 || s.Remote.Addr().IsUnspecified() || !s.Local.IsValid() || s.Local.Addr().IsUnspecified() {
					stats.SkippedUnconnected++
					m.gap("unconnected_or_listener_needs_observed_peer")
					continue
				}
				candidates = append(candidates, s)
				flows = append(flows, identity.Flow{Protocol: s.Protocol, Direction: "outgoing", Local: s.Local, Remote: s.Remote, NetNS: s.NetNS, Interface: s.Interface})
			}
			m.publishDiscovery(&discovery)
			m.publishPriority(&priority)
			stats.CandidateRows = uint64(len(candidates))
			if stop || len(candidates) == 0 {
				if !stop && discovery.view.Pending == 0 && !discovery.view.Incomplete {
					m.completeSweep(version)
				}
				m.discovered(stats)
				continue
			}
			stats.SharedResolutions = 1
			resolve := m.resolveBatch
			if scaled {
				resolve = identity.ResolveShapingBatch
			}
			attributions := resolve(flows)
			stats.FlowsResolved = uint64(len(attributions))
			if len(attributions) != len(flows) {
				// Resolver contract violation: treat as a failed pass, never index past it.
				m.gap("discovery_failed")
				m.discovered(stats)
				continue
			}
			// The configuration may have changed while the census ran: never act on,
			// or publish as current, results obtained under an older version.
			if _, v, closed := m.current(); closed || v != version {
				stats.StaleBatches = 1
				m.discovered(stats)
				continue
			}
			var batch []hint

			for i, s := range candidates {
				app, cookie := eligible(attributions[i])
				if app == "" && flows[i].Protocol == "tcp" && m.opts.WineResolve != nil && maybeWine(attributions[i]) {
					windows = append(windows, wineCandidate{flow: flows[i], cookie: s.Cookie})
					continue
				}
				if app == "" {
					m.mu.Lock()
					if flows[i].Protocol == "tcp" && maybeWine(attributions[i]) {
						m.tracking.wineUnknown = true
					}
					m.tracking.unidentified++
					m.mu.Unlock()
					m.gap("unsupported_or_shared_discovery")
					continue
				}
				if cookie != s.Cookie {
					m.mu.Lock()
					m.tracking.lost = true
					m.mu.Unlock()
					m.gap("discovery_generation_changed")
					continue
				}
				stats.EligibleCandidates++
				batch = append(batch, hint{flow: flows[i], app: app, cookie: cookie})
			}
			stats.BindRequests += uint64(m.bindGroup(t, batch, version, width))
			m.mu.Lock()
			m.tracking.winePending = len(windows)
			m.mu.Unlock()
			if len(windows) == 0 && discovery.view.Pending == 0 && !discovery.view.Incomplete {
				m.completeSweep(version)
			}
			m.discovered(stats)
		}
	}
}

// Drain a replacement wave before the next full status round trip. The
// queue contains nominations only. Never widen one proof, hold up edits
// between commands, or take an extra item on the last iteration.
func (m *Manager) publishOffers(t transport, h hint, version uint64, width int, scaled bool, bound map[string]bool) {
	start := time.Now()
	for pass := 0; pass < 4; pass++ {
		group := []hint{h}
		if scaled {
			for len(group) < width && len(m.hints) > 0 {
				group = append(group, <-m.hints)
			}
		}
		if scaled {
			requests := group
			if m.coalesce && len(bound) > 0 {
				requests = m.filterPublished(group, version, bound)
				if n := len(group) - len(requests); n > 0 {
					m.mu.Lock()
					m.snap.Discovery.ExactDuplicates += uint64(n)
					m.mu.Unlock()
				}
			}
			m.bindGroup(t, requests, version, width)
		} else if !bound[h.cookie] {
			m.bind(t, h, version)
		}
		m.mu.Lock()
		for _, row := range group {
			delete(m.pending, row.cookie)
		}
		m.mu.Unlock()
		if !scaled || pass == 3 || len(m.hints) == 0 || time.Since(start) >= 40*time.Millisecond {
			break
		}
		if _, v, closed := m.current(); closed || v != version {
			break
		}
		h = <-m.hints
	}
}

func (m *Manager) bindingRequest(h hint, version uint64) map[string]any {
	cfg, v, closed := m.current()
	if v != version || closed || !cfg.Enabled {
		m.mu.Lock()
		m.snap.Discovery.Invalidated++
		m.mu.Unlock()
		return nil
	}
	var rate, downloadRate uint64
	var prio string
	wanted := false
	for _, c := range cfg.Caps {
		if c.key() == h.app {
			wanted = true
			if c.Scope != "" {
				continue
			}
			rate = c.BitsPerSecond
			downloadRate = c.DownloadBitsPerSecond
			prio = c.TrafficPriority
		}
	}
	if !wanted {
		return nil
	}
	if !validFlow(h.flow) {
		m.gap("unsupported_flow")
		return nil
	}
	zone := ""
	if m.opts.Zones != nil {
		zone = knownZone(m.opts.Zones().ClassifyFlow(h.flow))
	}
	req := map[string]any{"zone": zone, "op": "bind", "protocol": h.flow.Protocol, "local": h.flow.Local.String(), "remote": h.flow.Remote.String(), "rate": rate, "download_rate": downloadRate, "priority": prio, "expected_app": h.app, "expected_cookie": h.cookie}
	if h.wine != nil {
		if now := monotonicNS(); now <= 0 || h.wine.Until <= now {
			m.mu.Lock()
			m.snap.Discovery.ExpiredProofs++
			m.mu.Unlock()
			return nil
		}
		req["wine_proof"] = h.wine
	}
	return req
}
func (m *Manager) bindingError(err error) {
	if err == nil {
		return
	}
	m.gap("binding_refused")
	m.mu.Lock()
	m.snap.LastError = err.Error()
	m.mu.Unlock()
}

// bind reports whether the controller received a request for one socket.
func (m *Manager) bind(t transport, h hint, version uint64) bool {
	q := m.bindingRequest(h, version)
	if q == nil {
		return false
	}
	_, err := call(t, q)
	m.recordPublication(1, 0, err)
	m.bindingError(err)
	return true
}

// Legacy controllers accept eight rows. New controllers advertise a bounded
// proof group and still check each identity, cookie and route independently.
func (m *Manager) bindMany(t transport, hints []hint, version uint64) int {
	return m.bindGroup(t, hints, version, identity.MaxResolveBatch)
}
func (m *Manager) bindGroup(t transport, hints []hint, version uint64, width int) int {
	if len(hints) > width || width > identity.MaxShapingBatch {
		m.gap("binding_batch_overflow")
		return 0
	}
	rows := []map[string]any{}
	for _, h := range hints {
		if q := m.bindingRequest(h, version); q != nil {
			m.note(q, version, "")
			rows = append(rows, q)
		}
	}
	if len(rows) == 0 {
		return 0
	}
	if _, v, closed := m.current(); closed || v != version {
		return 0
	}
	op := "bind_many"
	if width == identity.MaxShapingBatch {
		op = "bind_group"
	}
	failed := 0
	raw, err := call(t, map[string]any{"op": op, "bindings": rows})
	if err == nil {
		var reply struct {
			Bindings []struct {
				Cookie string `json:"cookie"`
				Error  string `json:"error"`
			} `json:"bindings"`
		}
		if err = json.Unmarshal(raw, &reply); err == nil {
			if len(reply.Bindings) != len(rows) {
				err = fmt.Errorf("incomplete binding batch reply")
			} else {
				for i, r := range reply.Bindings {
					if r.Cookie != rows[i]["expected_cookie"] {
						err = fmt.Errorf("binding batch cookie mismatch")
						break
					}
					if r.Error != "" {
						failed++
						m.note(rows[i], version, r.Error)
						m.bindingError(fmt.Errorf("%s", r.Error))
					}
				}
			}
		}
	}
	if err != nil {
		for _, q := range rows {
			m.note(q, version, err.Error())
		}
	}
	m.recordPublication(len(rows), failed, err)
	m.bindingError(err)
	return len(rows)
}

func validFlow(f identity.Flow) bool {
	return (f.Protocol == "tcp" || f.Protocol == "udp") && f.Local.IsValid() && f.Remote.IsValid() && f.Remote.Port() != 0 && !f.Remote.Addr().IsUnspecified()
}

// A malformed or interrupted reply proves neither acceptance nor refusal.
// Even acknowledged rows are not evidence of packet delivery.
func (m *Manager) recordPublication(issued, failed int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.snap.Discovery.Unconfirmed += uint64(issued)
		return
	}
	m.snap.Discovery.Published += uint64(issued - failed)
	m.snap.Discovery.FailedRows += uint64(failed)
}

func (m *Manager) zoneChanges(bindings []Binding) map[string]string {
	z := m.opts.Zones()
	changes := map[string]string{}
	for _, b := range bindings {
		f, ok := bindingFlow(b)
		if !ok {
			if b.Zone != "" {
				changes[b.Cookie] = ""
			}
			m.gap("zone_descriptor_unavailable")
			continue
		}
		scope := z.ClassifyFlow(f)
		zone := knownZone(scope)
		if zone != b.Zone {
			changes[b.Cookie] = zone
		}
	}

	return changes
}

// Only the session goroutine can publish between these calls. Observe
// again because the last status may predate an entire wave of openings.
func (m *Manager) refreshScopes(t transport) error {
	raw, err := call(t, map[string]any{"op": "observe"})
	if err != nil {
		return err
	}
	var ks KernelStatus
	if err = json.Unmarshal(raw, &ks); err != nil {
		return err
	}
	if ks.Status == "Unsupported" || ks.Fault != "" {
		return fmt.Errorf("controller scope refresh failed: %s", ks.Fault)
	}
	if ks.StableLeaves {
		if changes := m.zoneChanges(ks.Bindings); len(changes) > 0 {
			_, err = call(t, map[string]any{"op": "rezone", "bindings": changes})
		}
	}
	return err
}

func (m *Manager) stableLayout() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snap.Kernel != nil && m.snap.Kernel.StableLeaves
}
