package identity

import (
	"encoding/binary"
	"encoding/json"
	"log"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// This exchange runs under the table lock. Its output goes only to the daemon
// journal. It does not construct an Attribution or populate the policy cache.
func (w *WineTable) observeDeniedTuple(f Flow, s Socket, broker *Process, serverValid func(*Process) bool) {
	start := time.Now()
	status := "session_unavailable"
	var snap tableSnapshot
	defer func() {
		record := map[string]any{"start": start, "end": time.Now(), "generation": w.generation, "broker_pid": broker.PID, "broker_start": broker.Start, "uid": broker.UID, "prefix": w.prefix, "local": f.Local, "remote": f.Remote, "cookie": s.Cookie, "status": status, "rows": snap.Rows, "table_error": snap.Error, "unrelated_rows_skipped": snap.Skipped}
		data, err := json.Marshal(record)
		if err == nil {
			log.Printf("wine_denied_tuple %s", data)
		}
	}()
	if w.dead || w.session == nil || broker.Application.Prefix != w.prefix || s.Cookie == "" || !w.session.current() || !serverValid(broker) {
		return
	}
	family := 4
	if s.Family == unix.AF_INET6 {
		family = 6
	} else if s.Family != unix.AF_INET {
		return
	}
	req := []byte{'o', byte('0' + family)}
	for _, ep := range []netip.AddrPort{f.Local, f.Remote} {
		if !ep.IsValid() || ep.Addr().Zone() != "" {
			return
		}
		if family == 4 {
			if !ep.Addr().Unmap().Is4() {
				return
			}
			a := ep.Addr().As4()
			req = append(req, a[:]...)
		} else {
			a := ep.Addr().As16()
			req = append(req, a[:]...)
		}
	}
	req = binary.BigEndian.AppendUint16(req, f.Local.Port())
	req = binary.BigEndian.AppendUint16(req, f.Remote.Port())
	req = append(req, '\n')
	if _, err := w.input.Write(req); err != nil {
		status = "observer_write_failed"
		w.stop()
		return
	}
	select {
	case raw, ok := <-w.output:
		if !ok || w.lost.Load() || json.Unmarshal(raw, &snap) != nil || snap.Kind != "tuple-observation" || snap.Family != family || snap.Schema != 3 || snap.Version != w.version || len(snap.Rows) > 4096 {
			status = "observer_protocol_failed"
			w.stop()
			return
		}
	case <-time.After(2 * time.Second):
		status = "observer_timeout"
		w.stop()
		return
	}
	if !w.session.current() || !serverValid(broker) {
		status = "session_changed"
		return
	}
	if !snap.Complete || snap.Error != 0 {
		status = "table_query_failed"
		if snap.Error == 5 {
			status = "observer_access_denied"
		}
		return
	}
	status = "no_matching_row"
	if len(snap.Rows) == 1 {
		status = "one_matching_row"
	} else if len(snap.Rows) > 1 {
		status = "multiple_matching_rows"
	}
	for _, r := range snap.Rows {
		local, e := netip.ParseAddr(r.Address)
		remote, e2 := netip.ParseAddr(r.RemoteAddress)
		if e != nil || e2 != nil || local.Unmap() != f.Local.Addr().Unmap() || remote.Unmap() != f.Remote.Addr().Unmap() || r.Port != f.Local.Port() || r.RemotePort != f.Remote.Port() {
			status = "tuple_mismatch"
			return
		}
		if r.DetailError != 0 || r.Created == 0 || r.Image == "" {
			status = "matching_details_unresolved"
			if r.DetailError == 5 {
				status = "matching_details_access_denied"
			}
		}
	}
}
