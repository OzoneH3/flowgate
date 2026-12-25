package uploadshape

import (
	"testing"
	"time"

	"flowgate/internal/identity"
)

func TestCoveredOfferAfterConcurrentDiscovery(t *testing.T) {
	t.Setenv("FLOWGATE_EXPERIMENTAL_SHAPING_QUEUE", "1")
	m := newManager(Options{})
	if !m.coalesce || newManager(Options{HostTrial: true}).coalesce {
		t.Fatal("wrong deployment gate")
	}
	t.Setenv("FLOWGATE_EXPERIMENTAL_SHAPING_QUEUE", "")
	if newManager(Options{}).coalesce {
		t.Fatal("experimental queue active by default")
	}
	m.cfg = Config{Enabled: true, Caps: []Cap{{Application: "app", DownloadBitsPerSecond: 33554432}}}
	s := censusRows(1)[0]
	h := hint{nominated: 1, app: "0:app", cookie: s.Cookie, flow: identity.Flow{Protocol: s.Protocol, Local: s.Local, Remote: s.Remote, NetNS: s.NetNS}}
	b := Binding{Cookie: s.Cookie, App: h.app, Protocol: s.Protocol, Covered: true, Download: true, DownloadClass: true}
	b.Descriptor.Local, b.Descriptor.Remote, b.Descriptor.NetNS = s.Local.String(), s.Remote.String(), s.NetNS
	zero := int64(0)
	k := &KernelStatus{Verification: "fresh", VerifiedAgeMillis: &zero, Covered: 1, Bindings: []Binding{b}}
	m.snap.Kernel = k
	m.snap.AppliedVersion, m.snap.Status = 1, "Partial"
	m.sampleStart = time.Now()
	m.snap.VerifiedUntil = m.sampleStart.Add(4 * time.Second)
	bound := map[string]bool{s.Cookie: true}
	group := []hint{h, h, h}
	group[0].cookie = "first"
	group[2].cookie = "last"
	if got := m.filterPublished(group, 1, bound); len(got) != 2 || got[0].cookie != "first" || got[1].cookie != "last" || group[1].cookie != h.cookie {
		t.Fatal(got)
	}
	m.pending[h.cookie] = true
	tr := &batchTransport{}
	m.publishOffers(tr, h, 1, 128, true, bound)
	if len(tr.calls) != 0 || len(m.pending) != 0 || m.Snapshot().Discovery.ExactDuplicates != 1 {
		t.Fatal("duplicate sent or pending lost")
	}
	for _, change := range []func(*Binding){
		func(b *Binding) { b.App = "1:app" }, func(b *Binding) { b.Wine = true }, func(b *Binding) { b.Covered = false },
		func(b *Binding) { b.DownloadClass = false }, func(b *Binding) { b.Download = false },
		func(b *Binding) { b.Descriptor.NetNS = "other" }, func(b *Binding) { b.Descriptor.Remote = "10.0.0.1:99" },
	} {
		k.Bindings[0] = b
		change(&k.Bindings[0])
		if len(m.filterPublished([]hint{h}, 1, bound)) != 1 {
			t.Fatal(k.Bindings[0])
		}
	}
	k.Bindings[0] = b
	for _, status := range []string{"Applying", "Disabled", "Error"} {
		m.snap.Status = status
		if m.alreadyPublished(h, 1) {
			t.Fatalf("reused coverage during %s", status)
		}
	}
	m.snap.Status = "Partial"
	k.Fault = "lost kernel worker"
	if m.alreadyPublished(h, 1) {
		t.Fatal("reused faulted sample")
	}
	k.Fault = ""
	m.cfg.Caps[0].Scope = "internet"
	if m.alreadyPublished(h, 1) {
		t.Fatal("reused zoned sample")
	}
	m.cfg.Caps[0] = Cap{Application: "app", TrafficPriority: "high"}
	m.cfg.UploadBudget = 8388608
	if m.alreadyPublished(h, 1) {
		t.Fatal("missing priority class")
	}
	k.Bindings[0].UploadClass = true
	if !m.alreadyPublished(h, 1) {
		t.Fatal("budgeted priority class was present")
	}
	windows, udp := h, h
	windows.wine = &wineProof{}
	udp.flow.Protocol = "udp"
	if got := m.filterPublished([]hint{windows, udp}, 1, bound); len(got) != 2 {
		t.Fatal("dropped a Windows or UDP nomination")
	}
	h.nominated = 2
	if len(m.filterPublished([]hint{h}, 1, bound)) != 1 {
		t.Fatal("generation mismatch")
	}
	h.nominated = 1
	m.snap.VerifiedUntil = time.Now()
	if len(m.filterPublished([]hint{h}, 1, bound)) != 1 {
		t.Fatal("expired coverage")
	}
}
