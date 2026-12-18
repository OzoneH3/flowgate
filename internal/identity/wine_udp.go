package identity

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/fditer"
	"golang.org/x/sys/unix"
)

// This server's list_processes layout and request number were independently
// checked against the public process API. Do not select private requests by
// version alone. This pin does not opt the server into direct-holder support.
const udpWine11Build = "d05f2aca1d657240906ea6b40f504a5e4783a4ee3146c2c82d8a6166f9cd386a"

// Additional validated Wine 11.0 process-image ABI. This capability is
// limited to the restricted UDP join. The helper also checks the runtime
// build string, structure lengths and independent public process results.
const udpWine11Build20261014 = "4b16a9c918307a360165cc324160336dde5e9e3ac43a0691b735a2639ded40ba"

type udpDescriptor struct {
	table refusedTable
	path  string
}

func (d udpDescriptor) matches(r fditer.Row, inode uint32) bool {
	return r.Inode == uint64(inode) && d.path == fmt.Sprintf("/proc/%d/task/%d/fd/%d", d.table.group, d.table.rep, r.FD)
}

// A UDP row identifies a local bind, not a peer. One process may have
// multiple handles to its socket. selectTableRows coalesces only identical
// rows. Require a single owner and one kernel socket, then compare the raw
// handle counts across both reads before publishing any application.
func udpRuntimeOwner(f Flow, s Socket, udp, processes tableSnapshot, pid int) (WindowsOwner, bool) {
	cookie, cookieErr := strconv.ParseUint(s.Cookie, 16, 64)
	if len(s.Cookie) != 16 || cookieErr != nil || cookie == 0 || cookie == ^uint64(0) ||
		f.NetNS == "" || f.Local.Addr().IsUnspecified() || f.Remote.Addr().IsUnspecified() ||
		f.Protocol != "udp" || f.Direction != "outgoing" || !f.Local.Addr().Is4() || !f.Remote.Addr().Is4() ||
		f.Local.Port() == 0 || f.Remote.Port() == 0 || s.Family != unix.AF_INET || s.Protocol != "udp" ||
		s.Local.Port() != f.Local.Port() || !s.Local.Addr().Is4() || (!s.Local.Addr().IsUnspecified() && s.Local != f.Local) ||
		!((s.State == 7 && s.Remote == netip.AddrPortFrom(netip.IPv4Unspecified(), 0)) || (s.State == 1 && s.Remote == f.Remote)) ||
		s.Inode == 0 || s.NetNS != f.NetNS || pid <= 0 ||
		udp.Family != 4 || udp.Schema != 3 || !udp.Complete || udp.Error != 0 || udp.Kind != "" || udp.Skipped != 0 ||
		processes.Family != 4 || processes.Schema != 3 || !processes.Complete || processes.Error != 0 || processes.Skipped != 0 ||
		processes.Kind != "process-images" || len(processes.Rows) != 1 || udp.Version == "" || processes.Version != udp.Version {
		return WindowsOwner{}, false
	}
	rows, err := selectTableRows(udp, f)
	if err != nil || len(rows) != 1 {
		return WindowsOwner{}, false
	}
	r := rows[0]
	// Wine can implement a concrete IPv4 bind with a wildcard socket
	// restricted to a device. Accept that representation only when the
	// actual packet supplies both the source address and output device.
	if s.Interface != 0 {
		out, ok := f.QueueOutputInterface()
		if !ok || out != s.Interface {
			return WindowsOwner{}, false
		}
	}
	deviceBind := s.Interface != 0 && s.Local.Addr().IsUnspecified() && r.Address == f.Local.Addr().String()
	if r.Family != 4 || r.Scope != 0 || r.DetailError != 0 || r.State != 0 || r.RemotePort != 0 || r.RemoteAddress != "0.0.0.0" ||
		(!deviceBind && r.Address != s.Local.Addr().String()) || r.UnixPID != 0 {
		return WindowsOwner{}, false
	}
	p := processes.Rows[0]
	return r, p.UnixPID == pid && p.PID != 0 && p.PID == r.PID && p.Created != 0 && p.Created == r.Created &&
		p.Image != "" && p.Image == r.Image && p.DetailError == 0
}

// Called only after both independently checked UDP rows agree. A changing
// handle count is a changing observation, even if the remaining owner matches.
func stableUDPHandles(first, second tableSnapshot, row WindowsOwner) bool {
	count := first.copiesOf(row)
	return count > 0 && count == second.copiesOf(row)
}

// Re-run the *entire* census. Only the exact denied leader FD can use
// fresh TID-scoped task_file reads in place of its link. A second table,
// changed descriptor, other inaccessible task, or incomplete scan fails.
// Normal member, credential, executable and topology checks still run.
func (d udpDescriptor) verify(f Flow, socket Socket, broker *Process) (Attribution, udpCheckCode) {
	p := procHolders()
	if p.iterator == nil {
		return Attribution{}, udpNoIterator
	}
	if d.table.group <= 0 || d.table.group != d.table.rep || d.table.start == "" || d.table.repStart != d.table.start ||
		d.table.group == broker.PID || socket.UID != broker.UID || broker.PIDNS != link("/proc/self/ns/pid") {
		return Attribution{}, udpProcessChanged
	}
	pid := d.table.group
	p.parallelTGID = pid
	budget := &holderBudget{deadline: p.now().Add(defaultHolderLimits.Time)}
	socketName := fmt.Sprintf("socket:[%d]", socket.Inode)
	var clientSockets map[uint32]bool
	original := p.readlink
	var iteratorFailure udpCheckCode
	p.readlink = func(path string) (string, error) {
		text, err := original(path)
		if path != d.path || !errors.Is(err, unix.EACCES) {
			return text, err
		}
		limit := min(fditer.MaxFDs, defaultHolderLimits.FDs-budget.fds)
		if limit <= 0 {
			iteratorFailure = udpScanLimit
			return "", err
		}
		rows, e := p.iterator.Read(pid, limit, budget.deadline)
		if e != nil {
			iteratorFailure = udpIOFailure(e)
			if errors.Is(e, fditer.ErrBudget) {
				iteratorFailure = udpScanLimit
			}
			return "", err
		}
		budget.fds += len(rows)
		fds := make(map[uint32]bool)
		exact := false
		for _, row := range rows {
			if row.Inode == 0 {
				continue
			}
			if row.Inode > 1<<32-1 {
				return "", err
			}
			fds[uint32(row.Inode)] = true
			if d.matches(row, socket.Inode) {
				exact = true
			}
		}
		if !exact {
			iteratorFailure = udpSocketChanged
			return "", err
		}
		clientSockets = fds
		return socketName, nil
	}
	// Inspect the restricted client last to minimize the age of its member
	// list. Never remove an entry, and do not assume the client still exists.
	groups := p.groups
	p.groups = func() ([]int, error) {
		ids, err := groups()
		if i := slices.Index(ids, pid); i >= 0 {
			last := len(ids) - 1
			ids[i], ids[last] = ids[last], ids[i]
		}
		return ids, err
	}
	wanted := map[string]bool{socketName: true}
	unchanged := func(old, fresh *holderGroup) bool {
		return d.sameLiveTable(old, fresh, socketName)
	}
	c := p.censusBudgetFor(wanted, defaultHolderLimits, budget, pid, unchanged)
	if !c.Complete && slices.Equal(c.Issues, []string{"membership_changed"}) && !p.now().After(budget.deadline) {
		clientSockets = nil
		iteratorFailure = udpOK
		c = p.censusBudget(wanted, defaultHolderLimits, budget)
	}
	if !c.Complete {
		if p.now().After(budget.deadline) {
			return Attribution{}, udpTimeLimit
		}
		if iteratorFailure != udpOK {
			return Attribution{}, iteratorFailure
		}
		return Attribution{}, udpHolderIssue(c.Issues...)
	}
	if len(c.Holders) != 2 {
		return Attribution{}, udpHolderChanged
	}
	// The broker is inspected normally. The second (and only other)
	// table must belong to the independently identified Wine client.
	client, server := c.Holders[0], c.Holders[1]
	if server.TGID == pid {
		client, server = server, client
	}
	if server.TGID != broker.PID || server.GroupStart != broker.Start || client.TGID != pid ||
		client.LeaderExited || !client.Proven || client.GroupStart != d.table.start || client.FDPath != d.path {
		return Attribution{}, udpHolderChanged
	}
	// Only the server uses ordinary process inspection. Check the client
	// immediately around its own descriptor read, rather than holding an
	// old thread list while scanning every other process on the machine.
	serverCensus := c
	serverCensus.Holders = []Holder{server}
	clientStage := "client group missing"
	recheck := func() HolderRecheck {
		return c.recheckWith(func(tgid int, group *holderGroup) error {
			if tgid != pid {
				return c.src.recheckGroup(tgid, group)
			}
			clientStage = d.checkTasks(c, client, broker, udpTaskProof)
			if clientStage != "" {
				return errors.New("client_identity_unverified")
			}
			return nil
		})
	}
	ids := inspectHolderIdentitiesWith(serverCensus, Inspect, readHolderFacts, func(path, target string) bool {
		actual, err := p.readlink(path)
		return err == nil && actual == target
	}, recheck)
	if clientStage != "" {
		if p.now().After(budget.deadline) {
			return Attribution{}, udpTimeLimit
		}
		return Attribution{}, udpHolderIssue(clientStage)
	}
	owners := ids.Owners[socketName]
	if !ids.Complete || len(owners) != 1 || !sameBrokerGeneration(*broker, owners) || clientSockets == nil {
		return Attribution{}, udpHolderChanged
	}
	bf, err := socketFDs(broker.PID)
	if err != nil {
		return Attribution{}, udpIOFailure(err)
	}
	peers, err := unixPeers()
	if err != nil {
		return Attribution{}, udpIOFailure(err)
	}
	peer := false
	for fd := range clientSockets {
		if bf[peers[fd]] && peers[peers[fd]] == fd {
			peer = true
			break
		}
	}
	if !peer {
		return Attribution{}, udpHolderChanged
	}
	all, err := UDPPortSockets(f.Local.Port())
	if err != nil {
		return Attribution{}, udpIOFailure(err)
	}
	if time.Now().After(budget.deadline) {
		return Attribution{}, udpTimeLimit
	}
	current := receivers(all, f)
	if len(current) != 1 || current[0] != socket {
		return Attribution{}, udpSocketChanged
	}
	return Attribution{Owners: owners, Sockets: current, VisibilityComplete: true}, udpOK
}

// A membership change is only a reason to run an independent, complete
// observation. The initial result stays incomplete, and cannot be used as
// a connection report or an owner. The new scan must prove every holder.
func (a Attribution) canRecheckUDP() bool {
	if a.DescriptorReadFailure == nil || a.DescriptorReadFailure.candidate == nil {
		return false
	}
	if slices.Contains(a.diagnosticIssues, "membership_changed") {
		a.diagnosticIssues = slices.DeleteFunc(slices.Clone(a.diagnosticIssues), func(code string) bool {
			return code == "membership_changed"
		})
	}
	return a.wineReportEligible()
}

func (w *WineTable) resolveDeniedUDP(f Flow, a Attribution, b *Process, serverValid func(*Process) bool) Attribution {
	start := time.Now()
	reject := func(stage string, code udpCheckCode) Attribution {
		a.WineUDPCheck = w.udpCheck(stage, code, start)
		a.Reason += "; UDP verification failed at " + strings.ReplaceAll(stage, "_", " ") + " (" + string(code) + ")"
		return a
	}
	if !a.canRecheckUDP() {
		return reject("native_census", udpHolderIssue(a.diagnosticIssues...))
	}
	if len(a.Sockets) != 1 || len(a.Owners) != 1 || b.PID != a.Owners[0].PID {
		return reject("initial_holder", udpHolderChanged)
	}
	if w.session == nil || w.prefix == "" || b.Application.Prefix != w.prefix || w.generation == "" || !serverValid(b) {
		return reject("initial_session", udpIdentityChanged)
	}
	d := *a.DescriptorReadFailure.candidate
	s := a.Sockets[0]
	first, rows, err := w.snapshotRows(f, 4)
	if err != nil {
		return reject("initial_owner_table", udpIOFailure(err))
	}
	if len(rows) == 0 {
		return reject("initial_owner_table", udpMissing)
	}
	if len(rows) != 1 {
		return reject("initial_owner_table", udpAmbiguous)
	}
	before, info, code := w.udpProcess(rows[0].PID, d.table.group)
	if code != udpOK {
		return reject("initial_process", code)
	}
	row, ok := udpRuntimeOwner(f, s, first, before, d.table.group)
	if !ok {
		return reject("initial_socket_owner", udpIdentityChanged)
	}
	app, code := w.checkRuntimeImage(b, row)
	if code != udpOK {
		return reject("runtime_image", code)
	}
	image, code := d.imageProof(b, app, info)
	if code != udpOK {
		return reject("initial_image_proof", code)
	}
	again, code := d.verify(f, s, b)
	if code != udpOK {
		return reject("holder_recheck", code)
	}
	after, endInfo, code := w.udpProcess(row.PID, d.table.group)
	if code != udpOK {
		return reject("final_process", code)
	}
	if !slices.Equal(info, endInfo) {
		return reject("final_process", udpSectionMismatch)
	}
	second, err := w.snapshotFamily("udp", 4)
	if err != nil {
		return reject("final_owner_table", udpIOFailure(err))
	}
	final, ok := udpRuntimeOwner(f, s, second, after, d.table.group)
	if !ok || row != final || !stableUDPHandles(first, second, row) {
		return reject("final_socket_owner", udpHolderChanged)
	}
	if !w.session.current() || !w.sameServer(b) {
		return reject("final_session", udpIdentityChanged)
	}
	last, code := w.checkRuntimeImage(b, final)
	if code != udpOK {
		return reject("final_image", code)
	}
	if app.Key != last.Key || app.Revision != last.Revision {
		return reject("final_image", udpRevisionMismatch)
	}
	res := w.finishCensus(f, a, again, b, first, second, []WindowsOwner{row}, func(_ *Process, path, revision string) bool {
		var end udpImageProof
		end, code = d.imageProof(b, app, info)
		if code == udpOK && (path != app.Executable || revision != app.Revision) {
			code = udpRevisionMismatch
		}
		if code == udpOK && end != image {
			code = udpImageMismatch
		}
		return code == udpOK
	})
	if code != udpOK {
		return reject("final_image_proof", code)
	}
	if w.lost.Load() || !w.session.current() {
		return reject("final_session", udpObserverLost)
	}
	if res.Application == nil {
		return reject("final_validation", udpIdentityChanged)
	}
	res.WineUDPCheck = w.udpCheck("complete", udpVerified, start)
	res.VisibilityComplete = true
	res.DescriptorReadFailure = nil
	res.Table.Method = "Two matching UDP and process censuses, kernel socket cookie, fresh task-file checks, client/broker peer and " + image.method
	res.Application.Evidence = append(res.Application.Evidence, "exact Windows process generation joined to the current Linux socket holder", image.method)
	res.Fingerprint = digest(fmt.Sprintf("%s|udp-holder|%d|%s", res.Fingerprint, d.table.group, d.table.start))
	return res
}

type udpImageProof struct {
	method, file string
}

func (d udpDescriptor) imageProof(b *Process, app *Application, section []uint64) (udpImageProof, udpCheckCode) {
	pid := d.table.group
	base := fmt.Sprintf("/proc/%d", pid)
	start := d.table.start
	checkStart := func() udpCheckCode {
		stat, err := readBoundWithError(base+"/stat", 8192)
		if err != nil {
			return udpIOFailure(err)
		}
		current, _, err := parseProcessStat(string(stat))
		if err != nil {
			return udpUnavailable
		}
		if current != start {
			return udpProcessChanged
		}
		return udpOK
	}
	if code := checkStart(); code != udpOK {
		return udpImageProof{}, code
	}
	checked := func(proof udpImageProof) (udpImageProof, udpCheckCode) {
		if code := checkStart(); code != udpOK {
			return udpImageProof{}, code
		}
		return proof, udpOK
	}
	maps := readWineImageMaps(pid, false)
	if len(maps) >= 2<<20 {
		return udpImageProof{}, udpScanLimit
	}
	if strings.Contains(maps, app.Executable+" (deleted)") {
		return udpImageProof{}, udpImageMismatch
	}
	if env := readBound(base+"/environ", 1<<20); len(env) > 0 {
		prefix, _ := wineEnvironmentIdentity(string(env))
		if prefix != "" && prefix != b.Application.Prefix {
			return udpImageProof{}, udpIdentityChanged
		}
	}
	client, err := Inspect(pid)
	if err == nil {
		if client.Start != start {
			return udpImageProof{}, udpProcessChanged
		}
		if client.UID != b.UID || client.PIDNS != b.PIDNS || client.NetNS != b.NetNS || client.MountNS != b.MountNS ||
			client.Application.Kind != "wine" && client.Application.Kind != "wine-unresolved" ||
			client.Application.Prefix != "" && client.Application.Prefix != b.Application.Prefix {
			return udpImageProof{}, udpIdentityChanged
		}
		if client.Application.Kind == "wine" && client.Application.Key != app.Key {
			return udpImageProof{}, udpImageMismatch
		}
		if conflictingWineImage(client, app.Executable, app.Revision, maps) {
			return udpImageProof{}, udpRevisionMismatch
		}
		if maps != "" && wineTableImageVisible(client, app.Executable, app.Revision, maps) {
			return checked(udpImageProof{"mapped PE revision", client.ExecutableRevision})
		}
	}
	if err != nil && maps != "" && conflictingWineImage(Process{}, app.Executable, app.Revision, maps) {
		return udpImageProof{}, udpRevisionMismatch
	}
	fd, code := brokerImageFD(b, app, start, section)
	if code != udpOK {
		return udpImageProof{}, code
	}
	return checked(udpImageProof{"process image section and broker-held PE file (client mapping unconfirmed)", fd})
}
