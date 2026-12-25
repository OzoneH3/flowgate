package uploadshape

import (
	"testing"

	"flowgate/internal/identity"
)

func TestPublicationCountersAreNotCoverage(t *testing.T) {
	m := newManager(Options{})
	m.running = true
	m.cfg = Config{Enabled: true, Caps: []Cap{{Application: "fixture", DownloadBitsPerSecond: 4_000_000}}}
	app := identity.Application{Kind: "native", Key: "fixture"}
	sock := censusRows(1)[0]
	flow := identity.Flow{Protocol: sock.Protocol, Direction: "outgoing", Local: sock.Local, Remote: sock.Remote, NetNS: sock.NetNS}
	a := identity.Attribution{VisibilityComplete: true, Status: "directly-associated", Application: &app, Owners: []identity.Process{{PID: 7, ThreadGroup: 7, Application: app}}, Sockets: []identity.Socket{sock}}
	m.Offer(flow, a)
	m.Offer(flow, a)
	if d := m.Snapshot().Discovery; d.Nominations != 2 || d.Queued != 1 || d.PendingCookie != 1 || d.QueueDepth != 1 || d.Published != 0 {
		t.Fatal(d)
	}
	tr := &batchTransport{}
	h := <-m.hints
	m.publishOffers(tr, h, 1, 128, true, nil)
	m.boundCookies = map[string]bool{sock.Cookie: true}
	m.Offer(flow, a)
	tr.corrupt = true
	m.bindMany(tr, []hint{h}, 1)
	m.bindMany(tr, []hint{h}, 1)
	m.bindMany(tr, []hint{h}, 2)
	s := m.Snapshot()
	d := s.Discovery
	if d.QueueDepth != 0 || d.Published != 1 || d.Unconfirmed != 2 || d.Retries != 1 || d.Invalidated != 1 || d.BoundCookie != 1 || s.Kernel != nil {
		t.Fatalf("unverified acknowledgement or lost refusal: %+v", d)
	}
}

func TestExpirySampleIsOptionalAndIndependent(t *testing.T) {
	empty := (&KernelStatus{}).clone()
	if empty.ExpiredBindings != nil || empty.NewBindings != nil {
		t.Fatal("old controller produced measured zero")
	}
	n, c := 1, uint64(7)
	k := &KernelStatus{ExpiredBindings: &n, NewBindings: &c}
	snapshot := k.clone()
	*snapshot.ExpiredBindings = 0
	*snapshot.NewBindings = 0
	if n != 1 || c != 7 {
		t.Fatal("status aliased the live sample")
	}
}

func TestServiceDrainSamplesAreIndependent(t *testing.T) {
	k := &KernelStatus{StableLeaves: true, ServiceDrainTimeouts: 1, ServiceDrainSamples: []ServiceDrainSample{{Sequence: 1, QueueLength: 2, BacklogBytes: 4200}}}
	copy := k.clone()
	copy.ServiceDrainSamples[0].BacklogBytes = 0
	if k.ServiceDrainSamples[0].BacklogBytes != 4200 || !copy.StableLeaves || copy.ServiceDrainTimeouts != 1 {
		t.Fatal("lost or shared drain sample")
	}
}
