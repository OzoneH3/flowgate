package identity

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type WineConnectionReport struct {
	// The loaded image was not corroborated. Only explicit consent that
	// includes this evidence class can cover the socket. The flag alone
	// never offers a decision or establishes ownership.
	ExistingConsentOnly   bool `json:"existing_consent_only,omitempty"`
	UnreadableHolderTable bool `json:"unreadable_holder_table,omitempty"`
	TemporaryOnly         bool `json:"temporary_only,omitempty"`
	// ConnectionOnly preserves older decision-log entries and their scope.
	ConnectionOnly bool         `json:"connection_only,omitempty"`
	Application    Application  `json:"application"`
	UID            uint32       `json:"uid"`
	BrokerPID      int          `json:"broker_pid"`
	BrokerStart    string       `json:"broker_start"`
	Generation     string       `json:"generation"`
	Row            WindowsOwner `json:"row"`
	Cookie         string       `json:"cookie"`
}

// The table lock serializes request/reply exchange. This report can identify a
// requester for explicit Wine consent. It cannot certify exclusive ownership.
func (w *WineTable) observeDeniedTuple(f Flow, s Socket, broker *Process, serverValid func(*Process) bool) (report *WineConnectionReport) {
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
	if status != "one_matching_row" {
		return nil
	}
	return w.reportTCPRow(f, s, broker, snap.Rows[0])
}

// A fresh Linux SYN and its Wine owner row must name the same connection.
// Neither the TCP row nor a matching cookie by itself proves an application.
func (row WindowsOwner) matchesOpeningTCP(f Flow, s Socket, uid uint32) bool {
	local, err := netip.ParseAddr(row.Address)
	remote, err2 := netip.ParseAddr(row.RemoteAddress)
	if f.Protocol != "tcp" || f.Direction != "outgoing" || s.Protocol != "tcp" ||
		err != nil || err2 != nil || local.Unmap() != f.Local.Addr().Unmap() || remote.Unmap() != f.Remote.Addr().Unmap() ||
		row.Port != f.Local.Port() || row.RemotePort != f.Remote.Port() ||
		row.State != 3 || row.DetailError != 0 || row.PID == 0 || row.Created == 0 || row.Scope != 0 ||
		!((s.Family == unix.AF_INET && row.Family == 4) || (s.Family == unix.AF_INET6 && row.Family == 6)) ||
		s.Local != netip.AddrPortFrom(f.Local.Addr().Unmap(), f.Local.Port()) || s.Remote != netip.AddrPortFrom(f.Remote.Addr().Unmap(), f.Remote.Port()) ||
		s.State != 2 || directionKey(s) == "" || s.Inode == 0 || s.NetNS != f.NetNS || s.UID != uid {
		return false
	}
	return true
}

// ValidWineProcessReport checks the current binding when the loaded image
// was unavailable. A single broker and a bookended owner row are required.
// The report never creates an ordinary application principal.
func (a *Attribution) ValidWineProcessReport(f Flow) bool {
	r, table := a.ReportedWine, a.Table
	if r == nil || !r.ExistingConsentOnly || r.ConnectionOnly || r.TemporaryOnly || r.UnreadableHolderTable ||
		!a.VisibilityComplete || a.DescriptorReadFailure != nil || a.Application != nil || a.Fingerprint == "" ||
		len(a.Sockets) != 1 || len(a.Owners) != 1 || table == nil || len(table.Owners) != 1 {
		return false
	}
	b, s := a.Owners[0], a.Sockets[0]
	return r.BrokerPID > 0 && b.PID == r.BrokerPID && table.BrokerPID == b.PID &&
		b.Start != "" && b.Start == r.BrokerStart && table.BrokerStart == b.Start &&
		b.UID == r.UID && table.UID == b.UID && b.NetNS == f.NetNS &&
		r.Generation != "" && table.Generation == r.Generation &&
		r.Application.Kind == "wine" && r.Application.Prefix != "" && r.Application.Revision != "" &&
		r.Application.Executable != "" && r.Application.Key == ApplicationKey(r.UID, r.Application) &&
		table.Prefix == r.Application.Prefix && b.Application.Prefix == table.Prefix &&
		s.Cookie == r.Cookie && table.SocketCookie == s.Cookie &&
		r.Row.Image != "" && table.Owners[0] == r.Row && r.Row.matchesOpeningTCP(f, s, r.UID)
}

// ValidWineAlwaysReport rechecks the evidence class on every admission.
// A saved choice carries no socket, process, or observer authority forward.
func (a *Attribution) ValidWineAlwaysReport(f Flow) bool {
	r := a.ReportedWine
	if r == nil || r.TemporaryOnly || r.ConnectionOnly || r.Cookie == "" || r.Generation == "" ||
		r.BrokerPID <= 0 || r.BrokerStart == "" || f.NetNS == "" || f.Remote.Port() == 0 || a.Application != nil {
		return false
	}
	if r.ExistingConsentOnly {
		return a.ValidWineProcessReport(f)
	}
	// The incomplete-holder path has no full table snapshot. Require the
	// original resolver diagnostics, selected socket and authenticated row.
	if !a.wineReportEligible() || len(a.Sockets) != 1 || r.Cookie != a.Sockets[0].Cookie ||
		r.UnreadableHolderTable != (a.DescriptorReadFailure == nil) || (r.UnreadableHolderTable && !a.singleUnreadableTable) ||
		r.Row.Image == "" || !r.Row.matchesOpeningTCP(f, a.Sockets[0], r.UID) ||
		r.Application.Kind != "wine" || r.Application.Revision == "" || r.Application.Executable == "" ||
		r.Application.Prefix == "" || r.Application.Key != ApplicationKey(r.UID, r.Application) {
		return false
	}
	for _, b := range a.Owners {
		if b.PID == r.BrokerPID {
			return b.Start == r.BrokerStart && b.NetNS == f.NetNS && b.UID == r.UID &&
				b.Application.Prefix == r.Application.Prefix && consistentWineHolders(a.Owners, b, r.Application)
		}
	}
	return false
}

// Both observer paths require the exact initiating tuple and a current socket
// cookie. The file resolved inside the broker's root supplies the on-disk
// revision used by the process grant, independently of any loaded-image claim.
func (w *WineTable) reportTCPRow(f Flow, s Socket, broker *Process, row WindowsOwner) *WineConnectionReport {
	if w.generation == "" || !row.matchesOpeningTCP(f, s, broker.UID) {
		return nil
	}
	app := w.runtimeImageFile(broker, row)
	if app == nil {
		return nil
	}
	dump, _ := resolveDump(f)
	sockets, err := dump()
	if err != nil {
		return nil
	}
	matches := receivers(sockets, f)
	if len(matches) != 1 || matches[0].Cookie != s.Cookie || matches[0].Inode != s.Inode || matches[0].NetNS != s.NetNS || matches[0].UID != s.UID || matches[0].State != 2 || matches[0].Local != s.Local || matches[0].Remote != s.Remote {
		return nil
	}
	return &WineConnectionReport{Application: *app, UID: broker.UID, BrokerPID: broker.PID, BrokerStart: broker.Start, Generation: w.generation, Row: row, Cookie: s.Cookie}
}

// Resolve a DOS image inside both filesystem views. A path or file stamp
// alone is not evidence that the program holds a socket or is running.
func (w *WineTable) runtimeImageFile(broker *Process, row WindowsOwner) *Application {
	app, _ := w.checkRuntimeImage(broker, row)
	return app
}

func (w *WineTable) checkRuntimeImage(broker *Process, row WindowsOwner) (*Application, udpCheckCode) {
	win := strings.ReplaceAll(row.Image, "\\", "/")
	if len(win) < 4 || win[1:3] != ":/" || !((win[0] >= 'A' && win[0] <= 'Z') || (win[0] >= 'a' && win[0] <= 'z')) || strings.Contains("/"+win[3:]+"/", "/../") {
		return nil, udpImageMismatch
	}
	drivePath := filepath.Join(w.prefix, "dosdevices", strings.ToLower(win[:1])+":", win[3:])
	path, err := filepath.EvalSymlinks(drivePath)
	if err != nil {
		return nil, udpIOFailure(err)
	}
	// The DOS drive mapping must resolve to the same file in the broker's
	// filesystem view, including absolute drive links inside that root.
	root, err := os.Open(fmt.Sprintf("/proc/%d/root", broker.PID))
	if err != nil {
		return nil, udpIOFailure(err)
	}
	defer root.Close()
	fd, err := unix.Openat2(int(root.Fd()), drivePath, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, udpIOFailure(err)
	}
	target := os.NewFile(uintptr(fd), drivePath)
	defer target.Close()
	inside, err := target.Stat()
	host, err2 := os.Stat(path)
	if err != nil {
		return nil, udpIOFailure(err)
	}
	if err2 != nil {
		return nil, udpIOFailure(err2)
	}
	if !host.Mode().IsRegular() || !os.SameFile(inside, host) {
		return nil, udpImageMismatch
	}
	app := Application{Kind: "wine", Executable: path, Name: filepath.Base(path), Revision: statStamp(host), Prefix: w.prefix, Runtime: w.broker}
	if app.Revision == "" {
		return nil, udpRevisionMismatch
	}
	app.Key = ApplicationKey(broker.UID, app)
	return &app, udpOK
}

// Permit only the two specific incomplete-census outcomes for which the
// operator can review a current, independently authenticated TCP owner row.
func (a *Attribution) wineReportEligible() bool {
	if a.VisibilityComplete || a.Fingerprint == "" || a.ReasonCode != ReasonProcessVisibilityIncomplete {
		return false
	}
	selectedDenied := a.DescriptorReadFailure != nil
	cause := "fd_table_unreadable"
	if selectedDenied {
		if a.DescriptorReadFailure.Errno != unix.EACCES || a.DescriptorReadFailure.conflictingHolders {
			return false
		}
		cause = "descriptor_unreadable"
	}
	found := false
	for _, issue := range a.diagnosticIssues {
		switch issue {
		case cause:
			found = true
		case "holder_census_incomplete":
		case "unreadable_table_recheck_fd_limit":
			if selectedDenied {
				return false
			}
		default:
			return false
		}
	}
	return found
}

func (a *Attribution) bindWineReport(f Flow, r *WineConnectionReport, broker *Process) {
	if r == nil || !a.wineReportEligible() || !sameBrokerGeneration(*broker, a.Owners) || !consistentWineHolders(a.Owners, *broker, r.Application) {
		return
	}
	report := *r
	report.UnreadableHolderTable = a.DescriptorReadFailure == nil
	report.TemporaryOnly = report.UnreadableHolderTable && !a.singleUnreadableTable
	a.ReportedWine = &report
	b, _ := json.Marshal(report)
	a.Fingerprint = digest(fmt.Sprintf("%s|%s|%s", a.Fingerprint, f.Key(), b))
}
