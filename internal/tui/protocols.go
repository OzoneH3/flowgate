package tui

import (
	"slices"
	"strconv"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
)

func (a *appRow) partialRate() bool {
	return len(a.protocols) == 2 && a.protocols[0].rate.known != a.protocols[1].rate.known
}

func (a *appRow) rateText(value float64, w int) string {
	if a.partialRate() {
		return rateLabel(value, true, w-1) + "+"
	}
	return rateLabel(value, a.rate.known, w)
}

// Keep the app's settings on the parent. Its edit witness must come from
// one real socket. A sampled counter cannot supply a process or target.
func joinProtocols(a, b appRow) appRow {
	tcp, udp := a, b
	if tcp.proto == "UDP" {
		tcp, udp = udp, tcp
	}
	parent := tcp
	if tcp.sockets == 0 || tcp.target.RowID == "" && udp.target.RowID != "" {
		parent = udp
	}
	parent.id, parent.proto = a.id, "Both"
	parent.protocols = []*appRow{&tcp, &udp}
	parent.sockets = tcp.sockets + udp.sockets
	parent.wineSetting = tcp.wineSetting || udp.wineSetting
	parent.rate = rate{tcp.rate.down + udp.rate.down, tcp.rate.up + udp.rate.up, tcp.rate.known || udp.rate.known}
	switch {
	case tcp.state == "Active" || udp.state == "Active":
		parent.state = "Active"
	case tcp.state == "Open" || udp.state == "Open":
		parent.state = "Open"
	case tcp.state == "Listening":
		parent.state = "Listening"
	}
	parent.pids = slices.Concat(tcp.pids, udp.pids)
	slices.Sort(parent.pids)
	parent.pids = slices.Compact(parent.pids)
	parent.endpoints = make([]string, 0, parent.sockets)
	parent.fast = udp.fast
	parent.usage = combinedUsage(tcp.usage, udp.usage)
	for _, child := range parent.protocols {
		child.kind = protocolRow
		child.id = parent.id + "/" + child.proto
		child.target = daemon.ObservedTarget{}
		for _, line := range child.endpoints {
			parent.endpoints = append(parent.endpoints, child.proto+"  "+line)
		}
	}
	return parent
}

// The sum is for display only. Do not invent a zero for missing counters
// or wrap an exact byte count when the two sources exceed uint64.
func combinedUsage(a, b *accounting.Entry) *accounting.Entry {
	if a == nil || b == nil {
		return nil
	}
	sum := func(x, y string) string {
		u, err1 := strconv.ParseUint(x, 10, 64)
		v, err2 := strconv.ParseUint(y, 10, 64)
		if err1 != nil || err2 != nil || u+v < u {
			return ""
		}
		return strconv.FormatUint(u+v, 10)
	}
	return &accounting.Entry{Downloaded: sum(a.Downloaded, b.Downloaded), Uploaded: sum(a.Uploaded, b.Uploaded)}
}
