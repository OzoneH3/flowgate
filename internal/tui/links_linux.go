package tui

import (
	"encoding/binary"
	"slices"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Kernel device counters are a separate graph source. They cannot be
// attributed to an application or summed across VPNs and their carriers.
type linkID struct {
	index uint32
	name  string
}

type linkReading struct {
	id     linkID
	rx, tx uint64
}

type linkSnapshot struct {
	at       time.Time
	readings []linkReading
}

type linkSeries struct {
	linkReading
	history rateHistory
}

type linkView struct {
	at       time.Time
	devices  []linkSeries
	selected linkID // zero selects the original FlowGate accounting graph
}

func (v *linkView) current() *linkSeries {
	for i := range v.devices {
		if v.devices[i].id == v.selected {
			return &v.devices[i]
		}
	}
	return nil
}

func (v *linkView) cycle(forward bool) {
	i := slices.IndexFunc(v.devices, func(d linkSeries) bool { return d.id == v.selected })
	if forward {
		i++
	} else {
		i--
	}
	if i < -1 {
		i = len(v.devices) - 1
	}
	v.selected = linkID{}
	if i >= 0 && i < len(v.devices) {
		v.selected = v.devices[i].id
	}
}

func (v *linkView) update(s linkSnapshot) {
	dt := s.at.Sub(v.at)
	old := make(map[linkID]linkSeries, len(v.devices))
	if dt > 0 && dt <= 10*time.Second {
		for _, d := range v.devices {
			old[d.id] = d
		}
	}
	devices := make([]linkSeries, 0, len(s.readings))
	for _, current := range s.readings {
		d := linkSeries{linkReading: current}
		if prev, ok := old[d.id]; ok && d.rx >= prev.rx && d.tx >= prev.tx {
			d.history = prev.history
			r := rate{float64(d.rx-prev.rx) / dt.Seconds(), float64(d.tx-prev.tx) / dt.Seconds(), true}
			d.history.add(rateSample{r, v.at, s.at})
		}
		devices = append(devices, d)
	}
	v.at, v.devices = s.at, devices
	if v.current() == nil {
		v.selected = linkID{}
	}
}

// Read at most once per second off the UI loop. A prior generation's
// buffered result is abandoned on a disconnect or a change in scope.
type linkSampler struct {
	namespace, generation, epoch string
	next                         time.Time
	pending                      <-chan linkSnapshot
}

func (p *linkSampler) poll(m *model, now time.Time) bool {
	s := m.meter.previous
	if !m.live || m.demo || !m.canViewLinks || s == nil || s.Scope != "machine" || s.SampledAt == nil ||
		now.Sub(*s.SampledAt) > 10*time.Second || p.namespace == "" || m.activity == nil || m.activity.Error != "" ||
		len(m.activity.Rows) == 0 || m.activity.Rows[0].Socket.NetNS != p.namespace {
		changed := len(m.links.devices) != 0
		m.links = linkView{}
		p.pending = nil
		return changed
	}
	changed := false
	if p.generation != m.generation || p.epoch != s.Epoch {
		p.generation, p.epoch, p.pending = m.generation, s.Epoch, nil
		m.links = linkView{}
		changed = true
	}
	select {
	case data := <-p.pending:
		p.pending = nil
		m.links.update(data)
		changed = true
	default:
	}
	if p.pending == nil && !now.Before(p.next) {
		p.next = now.Add(time.Second)
		ch := make(chan linkSnapshot, 1)
		p.pending = ch
		go func() { ch <- readLinkStats() }()
	}
	return changed
}

func readLinkStats() linkSnapshot {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return linkSnapshot{}
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return linkSnapshot{}
	}
	rows, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request | netlink.Dump},
		Data:   make([]byte, unix.SizeofIfInfomsg),
	})
	if err != nil {
		return linkSnapshot{}
	}
	return parseLinks(rows, time.Now())
}

func parseLinks(rows []netlink.Message, at time.Time) linkSnapshot {
	// Bound both work and retained history on hosts with many virtual links.
	if len(rows) > 128 {
		return linkSnapshot{}
	}
	s := linkSnapshot{at: at}
	for _, row := range rows {
		b := row.Data
		if row.Header.Type != unix.RTM_NEWLINK || row.Header.Flags&netlink.DumpInterrupted != 0 || len(b) < unix.SizeofIfInfomsg {
			return linkSnapshot{}
		}
		attrs, err := netlink.UnmarshalAttributes(b[unix.SizeofIfInfomsg:])
		if err != nil {
			return linkSnapshot{}
		}
		id := linkID{index: binary.NativeEndian.Uint32(b[4:8])}
		var stats []byte
		for _, a := range attrs {
			switch a.Type & 0x3fff {
			case unix.IFLA_IFNAME:
				id.name = strings.TrimSuffix(string(a.Data), "\x00")
			case unix.IFLA_STATS64:
				stats = a.Data
			}
		}
		// rtnl_link_stats64 starts with RX/TX packets then RX/TX bytes.
		if id.index == 0 || id.name == "" || len(id.name) >= unix.IFNAMSIZ || clean(id.name) != id.name || len(stats) < 32 {
			continue
		}
		s.readings = append(s.readings, linkReading{id, binary.NativeEndian.Uint64(stats[16:24]), binary.NativeEndian.Uint64(stats[24:32])})
	}
	slices.SortFunc(s.readings, func(a, b linkReading) int { return strings.Compare(a.id.name, b.id.name) })
	return s
}
