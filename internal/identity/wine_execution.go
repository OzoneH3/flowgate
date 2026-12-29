package identity

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// WineExecution is a display projection. Only a private wineProof produced by
// this daemon's live observer can qualify a packet or create a review.
type WineExecution struct {
	WindowsPID     uint32 `json:"windows_pid"`
	CreationTime   string `json:"creation_time"`
	LinuxPID       int    `json:"linux_pid"`
	LinuxStart     string `json:"linux_start"`
	BrokerPID      int    `json:"broker_pid"`
	BrokerStart    string `json:"broker_start"`
	Runtime        string `json:"runtime"`
	Version        string `json:"version"`
	ProviderSHA256 string `json:"provider_sha256"`
	Generation     string `json:"generation"`
}

type wineProof struct {
	view                     WineExecution
	object                   wineObject
	peer                     uint32
	prefix                   [2]uint64
	broker, client           Process
	brokerFacts, clientFacts holderTaskFacts
	socket                   Socket
	row                      WindowsOwner
	fingerprint              string
	lost, stopping           *atomic.Bool
}

func (x *wineProof) available() bool {
	return x != nil && !x.lost.Load() && !x.stopping.Load()
}

func (x *wineProof) sameExecution(y *wineProof) bool {
	return x.available() && y.available() && x.view == y.view && x.object == y.object && x.peer == y.peer &&
		x.prefix == y.prefix && x.brokerFacts == y.brokerFacts && x.clientFacts == y.clientFacts &&
		x.lost == y.lost && sameExecutionLeader(x.client, y.client) && sameExecutionLeader(x.broker, y.broker)
}

func sameExecutionLeader(a, b Process) bool {
	return a.PID > 0 && a.ThreadGroup == a.PID && b.ThreadGroup == b.PID && a.HolderWitness == "" && b.HolderWitness == "" &&
		sameWineBroker(a, b) && a.Cgroup == b.Cgroup && a.Application.Kind == b.Application.Kind &&
		a.Application.Key == b.Application.Key && a.Application.Executable == b.Application.Executable &&
		a.Application.Revision == b.Application.Revision && a.Application.Runtime == b.Application.Runtime
}

func (x *wineProof) trafficOwners(ps []Process) bool {
	// v1 only accounts for the complete observed topologies. A second client,
	// including another launch of exactly the same Windows image, is a refusal.
	if x.socket.Protocol == "tcp" {
		return len(ps) == 1 && sameExecutionLeader(x.broker, ps[0])
	}
	if x.socket.Protocol != "udp" || len(ps) != 2 {
		return false
	}
	return sameExecutionLeader(x.broker, ps[0]) && sameExecutionLeader(x.client, ps[1]) ||
		sameExecutionLeader(x.broker, ps[1]) && sameExecutionLeader(x.client, ps[0])
}

func (x *wineProof) channels(resolved holderIdentities) bool {
	if !resolved.Complete {
		return false
	}
	holders := func(inode uint32) []Process { return resolved.Owners[fmt.Sprintf("socket:[%d]", inode)] }
	server, client := holders(x.object.channel), holders(x.peer)
	return len(server) == 1 && len(client) == 1 && sameExecutionLeader(server[0], x.broker) &&
		sameExecutionLeader(client[0], x.client) && x.trafficOwners(holders(x.socket.Inode))
}

func (x *wineProof) peersCurrent() bool {
	peers, err := unixPeers()
	return err == nil && x.peer != 0 && x.peer != x.object.channel && peers[x.peer] == x.object.channel && peers[x.object.channel] == x.peer
}

func (x *wineProof) requestedInodes() map[string]bool {
	targets := map[string]bool{}
	for _, inode := range [...]uint32{x.socket.Inode, x.object.channel, x.peer} {
		targets[fmt.Sprintf("socket:[%d]", inode)] = true
	}
	return targets
}

func (x *wineProof) factsCurrent() bool {
	b, err := ownerFacts(x.broker.PID, x.broker.Start)
	if err != nil || b != x.brokerFacts {
		return false
	}
	c, err := ownerFacts(x.client.PID, x.client.Start)
	return err == nil && c == x.clientFacts && x.prefix == prefixIdentity(x.client.Application.Prefix) && stamp(x.client.Application.Executable) == x.client.Application.Revision
}

func prefixIdentity(path string) (key [2]uint64) {
	st, err := os.Stat(path)
	if err != nil || !st.IsDir() {
		return key
	}
	stat := st.Sys().(*syscall.Stat_t)
	return [2]uint64{uint64(stat.Dev), stat.Ino}
}

// A Unix PID from Wine is only a candidate. Pin it before joining the Unix
// peer and traffic descriptor sets. Both holders and messages are checked
// again before the proof is attached. No pidfd is retained in an event.
func pinLeader(p Process, generation string) (*ProcessHandle, error) {
	return PinInstance(Instance{Session: generation, BootID: p.BootID, PID: p.PID, Start: p.Start, UID: p.UID, NetNS: p.NetNS, PIDNS: p.PIDNS, MountNS: p.MountNS, Executable: p.Executable, Revision: p.ExecutableRevision})
}

func (w *WineTable) executionCensus(p *preparedWineCensus) (result Attribution) {
	// Always run the existing attribution. An unsuccessful extra check cannot
	// suppress ordinary saved-rule evaluation or upgrade a report.
	why := "No exclusive Wine socket and process proof from the configured provider"
	defer func() {
		if result.execution == nil {
			result.executionFailure = why
		}
	}()
	ordinary := func() Attribution { return w.completeCensusLocked(p, Resolve(p.flow), w.imageRevisionProof) }
	if w.session == nil || w.requiredSchema != 3 || len(p.rows) != 1 || !p.first.singleCopyOf(p.rows[0]) ||
		p.initial.DescriptorReadFailure != nil || p.initial.Association != nil || p.first.Kind != "" || p.first.Skipped != 0 ||
		p.broker.MountNS != SelfMountNS() || !sameWineBroker(*p.broker, w.session.Broker) {
		return ordinary()
	}
	b, s, row := *p.broker, p.initial.Sockets[0], p.rows[0]
	if b.UID != s.UID || s.Inode == 0 || b.NetNS != p.flow.NetNS || s.NetNS != b.NetNS || row.PID == 0 || row.Created == 0 || row.DetailError != 0 || row.UnixPID != 0 {
		return ordinary()
	}
	broker, err := pinLeader(b, w.generation)
	if err != nil {
		return ordinary()
	}
	defer broker.Close()
	obj, _, err := queryWineObject(b, s, false)
	if err != nil || obj.windows != row.PID || obj.created != row.Created {
		return ordinary()
	}
	why = "Windows application and Linux process identities could not be joined"
	c, err := Inspect(obj.client)
	if err != nil || c.Application.Kind != "wine" || !SessionOwner(c) || b.UID != c.UID || c.PIDNS != b.PIDNS || c.NetNS != b.NetNS ||
		c.MountNS != b.MountNS || c.BootID != b.BootID || c.Application.Prefix != w.prefix || b.Application.Prefix != w.prefix {
		return ordinary()
	}
	client, err := pinLeader(c, w.generation)
	if err != nil {
		return ordinary()
	}
	defer client.Close()
	x := &wineProof{object: obj, client: c, broker: b, socket: s, row: row, lost: &w.lost, stopping: &w.stopping, prefix: prefixIdentity(w.prefix),
		view: WineExecution{WindowsPID: row.PID, CreationTime: strconv.FormatUint(row.Created, 10), LinuxPID: c.PID, LinuxStart: c.Start,
			BrokerPID: b.PID, BrokerStart: b.Start, Runtime: w.provider, Version: w.version, ProviderSHA256: w.session.Build, Generation: w.generation}}
	if !x.trafficOwners(p.initial.Owners) || x.prefix[1] == 0 {
		return ordinary()
	}
	x.brokerFacts, err = ownerFacts(b.PID, b.Start)
	if err != nil || !factsMatchProcess(x.brokerFacts, b) {
		return ordinary()
	}
	x.clientFacts, err = ownerFacts(c.PID, c.Start)
	if err != nil || !factsMatchProcess(x.clientFacts, c) {
		return ordinary()
	}
	why = "Wine message channel or socket has an unverified or shared holder"
	peers, err := unixPeers()
	x.peer = peers[obj.channel]
	targets := x.requestedInodes()
	if err != nil || x.peer == 0 || peers[x.peer] != obj.channel || len(targets) != 3 {
		return ordinary()
	}
	_, first := resolveHolderIdentities(targets, Inspect, nil)
	if !x.channels(first) {
		return ordinary()
	}
	// Include both message endpoints in the second complete holder census.
	// A changed channel cannot supply ownership to the public endpoint table.
	joined := false
	again := resolveWithWineChannels(p.flow, false, func(wanted map[string]bool) holderIdentities {
		_, seen := resolveHolderIdentities(wanted, inspectWithProvenance, nil)
		joined = x.channels(seen)
		return seen
	}, targets)
	if !joined || !again.VisibilityComplete || !x.trafficOwners(again.Owners) {
		return ordinary()
	}
	second, err := w.snapshotFamily(p.flow.Protocol, p.family)
	if err != nil {
		a := p.initial
		a.setReason(ReasonRuntimeCensusUnavailable, err.Error())
		return a
	}
	result = w.finishAdmissionCensus(p, again, second, w.imageRevisionProof, func() bool { return w.session.current() && w.sameServer(p.broker) })
	switch {
	case result.Application == nil || result.Table == nil:
		why = "Wine application or runtime table could not be verified again"
	case !second.singleCopyOf(row) || second.Kind != "" || second.Skipped != 0 || second.Schema != 3:
		why = "Windows socket ownership changed or the second census was incomplete"
	case !x.peersCurrent():
		why = "Wine message channel changed or became unavailable"
	case !w.sameServer(&b) || !w.session.current():
		why = "Wine server or observer generation changed"
	default:
		final, _, err := queryWineObject(b, s, false)
		switch {
		case err != nil:
			why = "Exclusive Windows handle could not be verified again"
		case obj != final:
			why = "Windows socket handle or execution changed"
		case !x.factsCurrent():
			why = "Wine process credentials or namespace evidence changed"
		case client.Check() != nil:
			why = "Wine client process is no longer current"
		case broker.Check() != nil:
			why = "Wine broker process is no longer current"
		default:
			why = "Final Windows execution proof does not match the socket"
			x.fingerprint = result.Fingerprint
			if x.valid(result) {
				result.execution = x
			}
		}
	}
	return result
}

func (x *wineProof) valid(a Attribution) bool {
	if !x.available() || !a.freshConnectionProof || a.Fingerprint == "" || x.fingerprint != a.Fingerprint ||
		a.Status != "corroborated-runtime-table" || !a.VisibilityComplete || a.Table == nil || a.ReportedWine != nil ||
		a.DescriptorReadFailure != nil || a.Association != nil || len(a.Sockets) != 1 || !x.trafficOwners(a.Owners) || a.Application == nil {
		return false
	}
	t, s, c := a.Table, a.Sockets[0], x.client.Application
	return s.Cookie == x.socket.Cookie && s.Inode == x.socket.Inode && s.UID == x.client.UID && s.NetNS == x.client.NetNS && s.Protocol == x.socket.Protocol &&
		t.DirectPID == 0 && t.BrokerPID == x.broker.PID && t.BrokerStart == x.broker.Start && t.UID == x.broker.UID &&
		t.Generation == x.view.Generation && t.Runtime == x.view.Version && t.SocketCookie == s.Cookie && t.Prefix == c.Prefix && len(t.Owners) == 1 && t.Owners[0] == x.row &&
		a.Application.Kind == "wine" && c.Key == a.Application.Key && c.Executable == a.Application.Executable && c.Revision == a.Application.Revision &&
		c.Prefix == a.Application.Prefix && a.Application.Runtime == x.broker.Executable && SessionOwner(x.client)
}

func (a Attribution) WineSessionOwner() (Process, WineExecution, bool) {
	if !a.execution.valid(a) {
		return Process{}, WineExecution{}, false
	}
	return a.execution.client, a.execution.view, true
}

func (a Attribution) WineSessionFailure() string {
	if a.executionFailure != "" {
		return a.executionFailure
	}
	return "An exclusive socket handle and a verified Windows process lifetime require a trusted Wine session provider"
}

func (a Attribution) SameWineExecution(other Attribution) bool {
	return a.execution.valid(a) && other.execution.valid(other) && a.execution.sameExecution(other.execution)
}

func (a Attribution) PinWineExecution(generation string) (*SessionProcess, error) {
	x := a.execution
	changed := errors.New("Wine execution no longer verified")
	if !x.valid(a) {
		return nil, changed
	}
	pin, err := PinSessionProcess(generation, x.client)
	if err != nil {
		return nil, err
	}
	broker, err := pinLeader(x.broker, generation)
	if err != nil {
		pin.Close()
		return nil, err
	}
	obj, fd, err := queryWineObject(x.broker, x.socket, true)
	if err != nil || obj != x.object {
		if fd >= 0 {
			unix.Close(fd)
		}
		broker.Close()
		pin.Close()
		return nil, changed
	}
	pin.wine = &wineWatch{proof: x, broker: broker, fd: fd}
	if !pin.Current() {
		pin.Close()
		return nil, changed
	}
	return pin, nil
}

// Protected by the client ProcessHandle lock. No request or process scan
// runs in this final check, including on netlink retries.
type wineWatch struct {
	proof  *wineProof
	broker *ProcessHandle
	fd     int
}

func (s *SessionProcess) MatchesWineExecution(a Attribution) bool {
	return s.wine != nil && a.execution.valid(a) && s.wine.proof.sameExecution(a.execution) && s.Matches(a.execution.client)
}
