package tui

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func linkMessage(t *testing.T, index uint32, name string, rx, tx uint64) netlink.Message {
	t.Helper()
	data := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(data[4:], index)
	stats := make([]byte, 32)
	binary.NativeEndian.PutUint64(stats[16:], rx)
	binary.NativeEndian.PutUint64(stats[24:], tx)
	a, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.IFLA_IFNAME, Data: []byte(name + "\x00")},
		{Type: unix.IFLA_STATS64, Data: stats},
	})
	if err != nil {
		t.Fatal(err)
	}
	return netlink.Message{Header: netlink.Header{Type: unix.RTM_NEWLINK}, Data: append(data, a...)}
}

func TestLinkCountersAndContinuity(t *testing.T) {
	now := time.Now()
	const base = 1 << 54
	var v linkView
	v.update(parseLinks([]netlink.Message{
		linkMessage(t, 3, "vpn0", base, base),
		linkMessage(t, 2, "eth0", 128, 16),
		linkMessage(t, 4, "bad\x1b[0m", 0, 0),
	}, now))
	if len(v.devices) != 2 || v.devices[0].id.name != "eth0" {
		t.Fatal("unexpected interface list", v.devices)
	}
	v.cycle(false)
	if d := v.current(); d == nil || d.id.name != "vpn0" || len(d.history) != 0 {
		t.Fatal("first observation must only establish a baseline")
	}
	// The sort position changes. Match the same kernel device and subtract
	// the high counters before converting the small delta to a rate.
	v.update(parseLinks([]netlink.Message{linkMessage(t, 3, "vpn0", base+3, base+100)}, now.Add(2*time.Second)))
	if d := v.current(); d == nil || len(d.history) != 1 || d.history[0].rate != (rate{1.5, 50, true}) {
		t.Fatal("wrong interface sample", v)
	}
	v.update(parseLinks([]netlink.Message{linkMessage(t, 3, "vpn0", 1, 1)}, now.Add(3*time.Second)))
	if d := v.current(); d == nil || len(d.history) != 0 {
		t.Fatal("counter reset affected history", v)
	}
	v.update(parseLinks([]netlink.Message{linkMessage(t, 4, "vpn0", 2, 2)}, now.Add(4*time.Second)))
	if v.current() != nil || len(v.devices[0].history) != 0 {
		t.Fatal("interface replacement inherited selection or history")
	}
	interrupted := linkMessage(t, 4, "vpn0", 5, 6)
	interrupted.Header.Flags = netlink.DumpInterrupted
	v.cycle(true)
	v.update(parseLinks([]netlink.Message{interrupted}, now))
	if v.current() != nil || len(v.devices) != 0 {
		t.Fatal("interrupted dump left stale device data")
	}
}

func TestLinkSamplerDiscardsOutdatedResults(t *testing.T) {
	now := time.Now()
	for _, change := range []string{"user", "namespace", "access", "epoch", "generation", "stale", "offline"} {
		t.Run(change, func(t *testing.T) {
			m := model{live: true, generation: "g"}
			m.readAccess(daemon.Response{Permissions: &daemon.Permissions{Role: "administrator", ObservationScope: "machine", CanViewMeasurements: true}}, now)
			m.activity = &identity.ActivitySnapshot{Rows: []identity.ActivityRow{{Socket: identity.Socket{NetNS: "n"}}}}
			m.meter.previous = sample(now, "123", "456")
			data := parseLinks([]netlink.Message{linkMessage(t, 2, "eth0", 10, 20)}, now)
			m.links.update(data)
			m.links.cycle(true)
			pending := make(chan linkSnapshot, 1)
			pending <- data
			p := linkSampler{namespace: "n", generation: "g", epoch: m.meter.previous.Epoch, pending: pending, next: now.Add(time.Hour)}
			switch change {
			case "user":
				m.meter.previous.Scope = "user"
			case "namespace":
				p.namespace = "other"
			case "access":
				m.readAccess(daemon.Response{Permissions: &daemon.Permissions{Role: "administrator", ObservationScope: "machine"}}, now)
			case "epoch":
				m.meter.previous.Epoch = "new"
			case "generation":
				m.generation = "new"
			case "stale":
				then := now.Add(-time.Minute)
				m.meter.previous.SampledAt = &then
			case "offline":
				m.live = false
			}
			if !p.poll(&m, now) || p.pending != nil || len(m.links.devices) != 0 || m.links.current() != nil {
				t.Fatal("stale device result survived", change)
			}
		})
	}
}

func TestInterfaceControlsOnlyChangeGraph(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	aggregate, app, selected := m.meter.current(), m.currentRow().rate, m.currentRow().id
	m.links.devices[0].id.name = "abcdefghijklmno"
	m.key("]", now, false)
	s, _ := m.render(80, 24, now)
	v := plain(s)
	if !strings.Contains(v, "[abcdefghijklmno]") || !strings.Contains(v, "Link bytes") || !strings.Contains(v, "g Auto") {
		t.Fatal(v)
	}
	if m.meter.current() != aggregate || m.currentRow().rate != app || m.currentRow().id != selected ||
		m.links.current().history.window(29).current == aggregate {
		t.Fatal("graph source changed application counters or selection")
	}
	m.key("[", now, false)
	if m.links.current() != nil {
		t.Fatal("failed to restore aggregate")
	}
	m.links = linkView{}
	s, _ = m.render(144, 36, now)
	for _, hit := range s.hits {
		if hit.kind == "key" && (hit.id == "[" || hit.id == "]") {
			t.Fatal("unavailable device control was clickable")
		}
	}
}
