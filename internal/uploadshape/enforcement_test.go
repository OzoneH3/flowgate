package uploadshape

import (
	"testing"
	"time"
)

func TestCoverageNeedsLiveClassAndCompleteDiscovery(t *testing.T) {
	m := newManager(Options{})
	now := time.Now()
	zero := int64(0)
	k := &KernelStatus{Verification: "fresh", VerifiedAgeMillis: &zero, ProofBatch: 128, BindingCapacity: 2048, Covered: 1,
		Bindings: []Binding{{App: "1:a", Cookie: "aa", Protocol: "tcp", Covered: true, Download: true, DownloadClass: true}},
		Ceilings: map[string]map[string][]uint64{"1:a": {"": {0, 8000000}}}}
	m.snap = Snapshot{Kernel: k, Version: 2, AppliedVersion: 2, Enabled: true, VerifiedUntil: now.Add(4 * time.Second), Status: "Partial", Caps: []Cap{{UID: 1, Application: "a", DownloadBitsPerSecond: 8000000}}}
	m.sampleStart = now
	m.sampleReceived = now
	check := func(state string) Enforcement {
		t.Helper()
		e := m.Snapshot().Enforcement.Rows[0]
		if e.State != state {
			t.Fatalf("want %s, got %+v", state, e)
		}
		return e
	}
	check("Applying")
	m.tracking.completed = now
	m.snap.DiscoverySnapshot.Overloaded = true
	if check("Unknown").Reason == "" {
		t.Fatal("overload not explained")
	}
	m.snap.DiscoverySnapshot.Overloaded = false
	check("Active")
	m.remember("bb", observation{app: "1:a", protocol: "tcp"})
	check("Applying")
	m.remember("bb", observation{app: "1:a", protocol: "tcp", refusal: "binding capacity reached"})
	e := check("Partial")
	if e.Covered != 1 || e.Outside != 1 || e.Eligible != 2 || *e.Percent != 50 || e.Reason != "binding capacity reached" {
		t.Fatal(e)
	}
	delete(m.tracking.known, "bb")
	check("Active")
	m.tracking.lost = true
	check("Unknown")
	m.tracking.lost = false
	k.Verification = "stale"
	check("Unknown")
	k.Verification = "fresh"
	k.Bindings[0].Protocol = "udp"
	if check("Partial").Unsupported != 1 {
		t.Fatal("UDP download")
	}
	k.Bindings[0].Protocol = "tcp"
	k.Bindings[0].Download = false
	check("Partial")
	k.Bindings = nil
	k.Covered = 0
	check("Idle")
	m.snap.Version++
	check("Applying")
	m.snap.Status = "Unsupported"
	check("Error")
	m.snap.InterfacePending = true
	check("Unavailable")
}

func TestRetirementDoesNotResurrectPendingRequests(t *testing.T) {
	m := newManager(Options{})
	rows := censusRows(3)
	for _, s := range rows {
		m.remember(s.Cookie, observation{app: "0:a", protocol: "tcp"})
	}
	m.settleBindings([]Binding{{Cookie: rows[0].Cookie, Covered: true}})
	rows[1].Inode = 0
	m.beginSweep(rows, 1)
	if len(m.tracking.known) != 1 || m.tracking.known[rows[2].Cookie].app != "0:a" {
		t.Fatal(m.tracking.known)
	}
}

func TestRetryPreservesKnownCapacityGap(t *testing.T) {
	m := newManager(Options{})
	m.remember("1", observation{app: "0:a", refusal: "binding capacity reached"})
	m.remember("1", observation{app: "0:a"})
	if !isCapacity(m.tracking.known["1"].refusal) {
		t.Fatal("retry cleared refusal before publication")
	}
	m.settleBindings([]Binding{{Cookie: "1", Covered: true}})
	if len(m.tracking.known) > 0 {
		t.Fatal("successful publication did not clear gap")
	}
}

func TestIndependentStatusTables(t *testing.T) {
	age := int64(10)
	k := &KernelStatus{Bindings: []Binding{{Covered: true}}, VerifiedAgeMillis: &age,
		Ceilings: map[string]map[string][]uint64{"a": {"": {1, 2}}}}
	x := k.clone()
	x.Ceilings["a"][""][0] = 9
	*x.VerifiedAgeMillis = 11
	x.Bindings[0].Covered = false
	if !k.Bindings[0].Covered || age != 10 || k.Ceilings["a"][""][0] != 1 {
		t.Fatal("snapshot aliases published status")
	}
}

func TestNewSweepCannotClearPriorGapUntilCompletion(t *testing.T) {
	m := newManager(Options{})
	m.tracking.unidentified = 1
	m.beginSweep(nil, 1)
	if !m.tracking.previousGap {
		t.Fatal("gap cleared on start")
	}
	m.completeSweep(1)
	if m.tracking.previousGap {
		t.Fatal("gap persisted after successful census")
	}
}

func TestPriorityEvidenceRequiresMatchingDirectionalScheduler(t *testing.T) {
	m := newManager(Options{})
	now := time.Now()
	zero := int64(0)
	k := &KernelStatus{Verification: "fresh", VerifiedAgeMillis: &zero, ProofBatch: 128, BindingCapacity: 2048, Covered: 1,
		Bindings: []Binding{{App: "1:a", Cookie: "aa", Protocol: "tcp", Wine: true, Covered: true, Download: true, DownloadClass: true}},
		Ceilings: map[string]map[string][]uint64{"1:a": {"": {0, 8000000}}}}
	m.snap = Snapshot{Kernel: k, Version: 2, AppliedVersion: 2, Enabled: true, VerifiedUntil: now.Add(4 * time.Second), Status: "Partial", Caps: []Cap{{UID: 1, Application: "a", TrafficPriority: "high"}}}
	m.sampleStart, m.sampleReceived, m.tracking.completed = now, now, now
	if len(m.Snapshot().Enforcement.Priorities) != 0 {
		t.Fatal("no budget")
	}
	m.snap.DownloadBudget = 32000000
	check := func(want string) {
		t.Helper()
		r := m.Snapshot().Enforcement
		if len(r.Rows) != 0 || len(r.Priorities) != 1 || r.Priorities[0].Direction != "download" || r.Priorities[0].State != want {
			t.Fatalf("want %s, got %+v", want, r)
		}
	}
	check("Unknown")
	k.TrafficPriority = []byte(`{"applied_budgets":{"download":32000000}}`)
	check("Active")
	k.Bindings[0].DownloadClass = false
	check("Partial")
	k.Bindings[0].DownloadClass = true
	m.tracking.unidentified = 1
	check("Unknown")
}

func TestCurrentScopeDoesNotInheritHistoricalGapsOrSingleDirection(t *testing.T) {
	k := &KernelStatus{ProofBatch: 128, Covered: 1, Bindings: []Binding{{Covered: true}}, Status: "Partial", Limitations: []string{"restart reconciled; fresh bindings required"}}
	s := &Snapshot{Kernel: k, Status: "Partial", Enabled: true, Verification: "fresh", Version: 4, AppliedVersion: 4}
	r := &CoverageReport{ValidMS: 10, Rows: []Enforcement{{State: "Active"}, {State: "Idle"}}}
	tr := &tracking{completed: time.Now()}
	check := func(expected string) {
		t.Helper()
		got, _ := r.current(s, tr, nil)
		if got != expected || s.Status != "Partial" {
			t.Fatalf("current=%s, want %s, legacy=%s", got, expected, s.Status)
		}
	}
	check("Active")
	r.Priorities = []Enforcement{{State: "Partial"}}
	check("Partial")
	r.Priorities[0].State = "Applying"
	check("Discovering")
	r.Priorities = nil
	k.Covered = 0
	check("Partial")
	k.Covered = 1
	s.UploadBudget = 4000000
	check("Unknown")
	s.UploadBudget = 0
	tr.lost = true
	check("Unknown")
	tr.lost = false
	r.ValidMS = 0
	check("Unknown")
	s.Recovering = true
	check("Recovering")
	s.Recovering = false
	k.Fault = "worker exited"
	check("Error")
}

func TestLostWineRenewalNeedsAnotherCensus(t *testing.T) {
	for _, group := range []int{1, 8} {
		m := newManager(Options{})
		now := time.Now()
		zero := int64(0)
		m.snap.Kernel = &KernelStatus{
			Verification: "fresh", VerifiedAgeMillis: &zero, ProofBatch: 128, Covered: 1,
			Bindings: []Binding{{App: "1:a", Cookie: "aa", Protocol: "tcp", Covered: true, Download: true, DownloadClass: true}},
			Ceilings: map[string]map[string][]uint64{"1:a": {"": {0, 8000000}}},
		}
		m.snap.Caps = []Cap{{UID: 1, Application: "a", DownloadBitsPerSecond: 8000000}, {UID: 1, Application: "b", DownloadBitsPerSecond: 8000000}}
		m.snap.Enabled = true
		m.snap.AppliedVersion = m.snap.Version
		m.snap.Status = "Partial"
		m.snap.VerifiedUntil = now.Add(4 * time.Second)
		m.sampleStart, m.sampleReceived, m.tracking.completed = now, now, now
		v := m.snap.Version
		tr := &directionTransport{}
		b := []Binding{{Wine: true, App: "1:b", Cookie: "bb"}}
		check := func(want string) {
			t.Helper()
			r := m.Snapshot().Enforcement
			if r.CurrentState != want || want == "Unknown" && (r.Rows[1].State != "Unknown" || r.Rows[1].Percent != nil) {
				t.Fatalf("group=%d expected %s, got %+v", group, want, r)
			}
		}
		check("Active")
		m.renewWine(tr, b, v+1, group)
		check("Active")
		if _, err := m.renewWine(tr, b, v, group); err != nil || len(tr.calls) != 1 {
			t.Fatalf("renewal calls %v error %v", tr.calls, err)
		}
		row := tr.calls[0]
		if group == 8 {
			row = row["rows"].([]map[string]any)[0]
		}
		if row["cookie"] != "bb" || row["proof"] != (*wineProof)(nil) {
			t.Fatalf("expected revocation: %v", row)
		}
		check("Unknown")
		m.beginSweep(nil, v)
		check("Unknown")
		m.completeSweep(v)
		check("Active")
	}
}

func TestScopedCoverageRequiresResolvedBindingZones(t *testing.T) {
	m := newManager(Options{})
	now := time.Now()
	age := int64(0)
	k := &KernelStatus{
		Verification: "fresh", VerifiedAgeMillis: &age, ProofBatch: 128, BindingCapacity: 2048,
		Ceilings: map[string]map[string][]uint64{"1:a": {"internet": {8000000, 8000000}}},
	}
	m.snap = Snapshot{Kernel: k, Version: 2, AppliedVersion: 2, Enabled: true,
		VerifiedUntil: now.Add(4 * time.Second), Status: "Partial",
		Caps: []Cap{{UID: 1, Application: "a", Scope: "internet", BitsPerSecond: 8000000, DownloadBitsPerSecond: 8000000}}}
	m.sampleStart, m.sampleReceived, m.tracking.completed = now, now, now
	check := func(want string, known int) {
		t.Helper()
		rows := m.Snapshot().Enforcement.Rows
		if len(rows) != 2 {
			t.Fatalf("expected both directions, got %+v", rows)
		}
		for _, row := range rows {
			if row.State != want || row.Eligible != known || row.Covered != known {
				t.Fatalf("want %s, %d known, got %+v", want, known, row)
			}
			if want == "Unknown" && (row.Percent != nil || row.Effective != 0 || row.Reason == "") {
				t.Fatalf("unresolved zone reported as verified: %+v", row)
			}
		}
	}
	m.remember("aa", observation{app: "1:a", protocol: "tcp"})
	check("Unknown", 0)
	b := Binding{App: "1:a", Cookie: "aa", Protocol: "tcp", Covered: true, UploadClass: true, Download: true, DownloadClass: true}
	k.Bindings = []Binding{b}
	k.Covered = 1
	m.settleBindings(k.Bindings)
	check("Unknown", 0)
	b.Cookie, b.Zone = "bb", "internet"
	k.Bindings = append(k.Bindings, b)
	k.Covered = 2
	check("Unknown", 1)
	k.Bindings[0].Zone = "local"
	check("Active", 1)
	k.Bindings[0].Zone = "internet"
	check("Active", 2)
	k.Bindings[0].App, k.Bindings[0].Zone = "2:a", ""
	check("Active", 1)
}
