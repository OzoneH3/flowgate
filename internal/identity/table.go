package identity

// Experimental, explicitly configured Wine owner-table snapshot adapter. The
// helper is a separate PE process in the selected test prefix, never injected.
import (
	"bufio"
	"encoding/json"
	"errors"
	diagnostics "flowgate/internal/serveprofile"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type WindowsOwner struct {
	DetailError   uint32 `json:"detail_error,omitempty"`
	UnixPID       int    `json:"unix_pid,omitempty"`
	Family        int    `json:"family"`
	Scope         uint32 `json:"scope_id"`
	PID           uint32 `json:"pid"`
	Created       uint64 `json:"created"`
	CreationTime  string `json:"creation_time,omitempty"`
	Image         string `json:"image"`
	Address       string `json:"address"`
	Port          uint16 `json:"port"`
	State         uint32 `json:"state"`
	RemoteAddress string `json:"remote_address,omitempty"`
	RemotePort    uint16 `json:"remote_port,omitempty"`
}
type TableEvidence struct {
	DirectPID    int            `json:"direct_owner_pid,omitempty"`
	DirectStart  string         `json:"direct_owner_start_ticks,omitempty"`
	Runtime      string         `json:"runtime"`
	Prefix       string         `json:"prefix,omitempty"`
	BrokerStart  string         `json:"broker_start_ticks,omitempty"`
	SocketCookie string         `json:"socket_cookie,omitempty"`
	BrokerPID    int            `json:"broker_pid"`
	UID          uint32         `json:"uid"`
	Owners       []WindowsOwner `json:"windows_handle_holders"`
	Method       string         `json:"method"`
	// Generation identifies the census helper instance; it is part of the
	// attribution fingerprint, so revalidation reports it when it changes.
	Generation string `json:"table_generation,omitempty"`
}
type tableSnapshot struct {
	Skipped                        int `json:"unrelated_rows_skipped,omitempty"`
	diagnosticBegin, diagnosticEnd time.Time
	Kind                           string         `json:"kind,omitempty"`
	Family                         int            `json:"family"`
	Schema                         int            `json:"schema"`
	Version                        string         `json:"version"`
	Rows                           []WindowsOwner `json:"rows"`
	Complete                       bool           `json:"complete"`
	Error                          uint32         `json:"error"`
}
type WineTable struct {
	provider                string
	mu                      sync.Mutex
	cmd                     *exec.Cmd
	input                   io.WriteCloser
	output                  chan []byte
	reaped                  chan struct{}
	exitCode                atomic.Int32
	stopping                atomic.Bool
	dead                    bool
	lost                    atomic.Bool
	broker, prefix, version string
	helper                  string
	generation              string
	requiredSchema          int
	session                 *RuntimeSession
	startupDeadline         time.Time
}

// supportedCensusVersion describes the validated Wine 10.0 and Wine 11
// owner-table contracts, not a vendor, executable hash, prefix or application
// allowlist. Unknown versions are attempted and reported explicitly, never
// silently skipped.
func supportedCensusVersion(version string) bool {
	if version == "10.0" {
		return true
	}
	parts := strings.Split(version, ".")
	if len(parts) != 2 || parts[0] != "11" || len(parts[1]) == 0 || len(parts[1]) > 3 {
		return false
	}
	for _, ch := range parts[1] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

// NewWineTable is lab-only. Paths are explicitly trusted; an empty version
// requests negotiation from the live census rather than an operator pin.
func NewWineTable(runner, helper, broker, prefix, version string) (*WineTable, error) {
	return newWineTable(runner, helper, broker, prefix, version, nil)
}
func newWineTable(runner, helper, broker, prefix, version string, env []string) (*WineTable, error) {
	return newWineTableAs(runner, helper, broker, prefix, version, env, nil)
}
func newWineTableAs(runner, helper, broker, prefix, version string, env []string, credential *syscall.Credential) (*WineTable, error) {
	return newWineTableConfigured(runner, helper, broker, prefix, version, env, credential, nil)
}
func newWineTableConfigured(runner, helper, broker, prefix, version string, env []string, credential *syscall.Credential, namespace *wineNamespace) (*WineTable, error) {
	if version != "" && !supportedCensusVersion(version) {
		return nil, fmt.Errorf("unsupported experimental runtime version")
	}
	prefix, err := filepath.EvalSymlinks(prefix)
	if err != nil {
		return nil, err
	}
	helper, err = filepath.EvalSymlinks(helper)
	if err != nil {
		return nil, err
	}
	if _, err = os.Stat(broker); err != nil {
		return nil, err
	}
	cmd := exec.Command(runner, helper)
	if namespace != nil {
		cmd = namespace.command()
		credential = nil
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential, Pdeathsig: syscall.SIGKILL}
	if env == nil {
		cmd.Env = append(os.Environ(), "WINEPREFIX="+prefix)
	} else {
		cmd.Env = env
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	w := &WineTable{helper: helper, cmd: cmd, input: in, output: make(chan []byte, 1), reaped: make(chan struct{}), broker: broker, prefix: prefix, version: version, generation: fmt.Sprint(time.Now().UnixNano())}
	go func() {
		// Reap spontaneous lifecycle exits even if this prefix receives no more
		// traffic. EOF/lost output cannot donate further ownership evidence.
		defer func() { w.cmd.Wait(); w.exitCode.Store(int32(w.cmd.ProcessState.ExitCode())); close(w.reaped) }()
		s := bufio.NewScanner(out)
		s.Buffer(make([]byte, 4096), 1<<20)
		for s.Scan() {
			b := append([]byte(nil), s.Bytes()...)
			select {
			case w.output <- b:
			default:
				w.lost.Store(true)
				w.cmd.Process.Kill()
				out.Close()
				close(w.output)
				return
			}
		}
		w.lost.Store(true)
		close(w.output)
	}()
	return w, nil
}
func (w *WineTable) Close() { w.mu.Lock(); defer w.mu.Unlock(); w.stop() }
func (w *WineTable) stop() {
	if !w.dead {
		w.dead = true
		// EOF already observed is an independent exit. Otherwise closing stdin
		// ourselves must not turn a census failure into automatic renewal.
		if !w.lost.Load() {
			w.stopping.Store(true)
		}
		w.input.Close()
		w.cmd.Process.Kill()
		<-w.reaped
	}
}

func (w *WineTable) censusFailure(err error) error {
	w.stop()
	if w.exitCode.Load() == 4 {
		return errWineLifetime
	}
	return err
}

func (w *WineTable) lifecycleExited() bool {
	select {
	case <-w.reaped:
		return w.exitCode.Load() == 0 && !w.stopping.Load()
	default:
		return false
	}
}

// Only an actual timer expiry on the initial query can reopen startup.
// Errors from helpers, protocol validation and later queries are independent.
var (
	errWineCensusDeadline = errors.New("runtime census deadline")
	errWineLifetime       = errors.New("runtime lacks a validated observer-lifetime contract")
	errWineCensusContract = errors.New("incomplete or unsupported runtime census")
	errWineCapability     = errors.New("unexpected runtime census capability")
)

func (w *WineTable) snapshot(proto string) (tableSnapshot, error) {
	return w.snapshotFamily(proto, 4)
}
func (w *WineTable) snapshotFamily(proto string, family int) (s tableSnapshot, resultErr error) {
	defer diagnostics.Begin(diagnostics.WineRuntimeQuery).End()
	s.diagnosticBegin = diagnostics.ObservationTime()
	defer func() { s.diagnosticEnd = diagnostics.ObservationTime() }()
	if proto != "tcp" && proto != "udp" && proto != "process" {
		return s, fmt.Errorf("unsupported census protocol")
	}
	if w.dead {
		return s, fmt.Errorf("observer stopped; explicit restart required")
	}
	if _, err := io.WriteString(w.input, fmt.Sprintf("%s%d\n", proto[:1], family)); err != nil {
		return s, w.censusFailure(err)
	}
	select {
	case b, ok := <-w.output:
		if w.lost.Load() || !ok || json.Unmarshal(b, &s) != nil || !s.Complete || s.Family != family || (s.Schema != 1 && s.Schema != 2 && s.Schema != 3) || (w.requiredSchema != 0 && s.Schema != w.requiredSchema) || s.Error != 0 || (w.version != "" && s.Version != w.version) || len(s.Rows) > 4096 {
			return s, w.censusFailure(errWineCensusContract)
		}
		if w.version == "" {
			if (s.Schema != 2 && s.Schema != 3) || !supportedCensusVersion(s.Version) {
				w.stop()
				return s, fmt.Errorf("%w: runtime owner census %q schema %d is not validated; no application identity inferred", errWineCensusContract, s.Version, s.Schema)
			}
			w.requiredSchema = s.Schema
			w.version = s.Version // Pin the negotiated contract for this generation.
		}
	case <-time.After(2 * time.Second):
		if w.lost.Load() || w.stopping.Load() {
			return s, w.censusFailure(errors.New("observer stopped during census"))
		}
		return s, w.censusFailure(errWineCensusDeadline)
	}
	if (proto == "process" && (s.Schema != 3 || s.Kind != "process-images")) || (proto != "process" && s.Kind != "") {
		w.stop()
		return s, errWineCapability
	}
	return s, nil
}
func selectTableRows(s tableSnapshot, f Flow) ([]WindowsOwner, error) {
	// exact holds incoming-TCP rows bound to exactly this local/remote pair
	// (simultaneous open or a socket connecting to its own port). As in the
	// kernel, such a socket receives the connection instead of any listener.
	var rows, exact []WindowsOwner
	for _, r := range s.Rows {
		addr, err := netip.ParseAddr(r.Address)
		if err != nil {
			return nil, fmt.Errorf("malformed runtime address")
		}
		if r.Port != f.Local.Port() || (addr.Unmap() != f.Local.Addr().Unmap() && !addr.IsUnspecified()) {
			continue
		}
		if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || f.Local.Addr().IsLinkLocalUnicast() || (addr.Is4() && r.Scope != 0) {
			return nil, fmt.Errorf("scoped runtime endpoint requires a proven Windows-to-Linux interface mapping")
		}
		if addr.Is6() && f.Local.Addr().Is4() && !addr.IsUnspecified() && !addr.Is4In6() {
			continue
		}
		if addr.Is4() && f.Local.Addr().Is6() && !f.Local.Addr().Is4In6() {
			continue
		}
		if f.Direction == "outgoing" {
			if f.Remote.Addr().IsLinkLocalUnicast() {
				return nil, fmt.Errorf("runtime remote interface mapping unavailable")
			}
			if s.Schema < 2 {
				return nil, fmt.Errorf("outgoing attribution needs schema2 owner table")
			}
			// UDP owner tables expose the bound local endpoint, not a remote.
			// Resolve still requires one kernel socket/cookie and one Windows
			// holder in two censuses; the queued packet supplies the peer.
			if f.Protocol == "tcp" {
				remote, e := netip.ParseAddr(r.RemoteAddress)
				if e != nil {
					return nil, fmt.Errorf("missing runtime remote endpoint")
				}
				if remote.Unmap() != f.Remote.Addr().Unmap() || r.RemotePort != f.Remote.Port() {
					continue
				}
				if r.State != 3 && r.State != 5 {
					return nil, fmt.Errorf("outgoing runtime socket is neither SYN_SENT nor ESTABLISHED")
				}
			}
		} else if f.Protocol == "tcp" && r.State != 2 {
			// An exact peer is bound to this concrete local address; the wildcard
			// allowance above applies to listeners only.
			remote, e := netip.ParseAddr(r.RemoteAddress)
			if s.Schema < 2 || e != nil || addr.IsUnspecified() || addr.Unmap() != f.Local.Addr().Unmap() || remote.Unmap() != f.Remote.Addr().Unmap() || r.RemotePort != f.Remote.Port() {
				continue
			}
			if f.Remote.Addr().IsLinkLocalUnicast() {
				return nil, fmt.Errorf("runtime remote interface mapping unavailable")
			}
			if r.PID == 0 || r.Created == 0 || r.Image == "" {
				return nil, fmt.Errorf("missing Windows process identity")
			}
			r.CreationTime = strconv.FormatUint(r.Created, 10)
			exact = append(exact, r)
			continue
		}
		if r.PID == 0 || r.Created == 0 || r.Image == "" {
			return nil, fmt.Errorf("missing Windows process identity")
		}
		r.CreationTime = strconv.FormatUint(r.Created, 10)
		rows = append(rows, r)
	}
	if len(exact) != 0 {
		rows = exact
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].PID != rows[j].PID {
			return rows[i].PID < rows[j].PID
		}
		return rows[i].Created < rows[j].Created
	})
	// Multiple handles in one process are not multiple recipients.
	unique := rows[:0]
	for _, r := range rows {
		if len(unique) == 0 || unique[len(unique)-1] != r {
			unique = append(unique, r)
		}
	}
	return unique, nil
}
func (w *WineTable) Resolve(f Flow) Attribution {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.resolveLocked(f)
}

// tryResolve reports false without waiting when another census holds this table.
func (w *WineTable) tryResolve(f Flow) (Attribution, bool) {
	if !w.mu.TryLock() {
		return Attribution{}, false
	}
	defer w.mu.Unlock()
	return w.resolveLocked(f), true
}

// resolveInitial shares the caller's native census only within this admission.
// It never caches a permission or admits later arrivals. The runtime census
// still bookends it with a fresh full Resolve and a second owner-table snapshot;
// changes during slot/setup/table waits therefore fail the existing validators.
func (w *WineTable) resolveInitial(f Flow, initial Attribution, wait bool) (Attribution, bool) {
	lockSpan := diagnostics.Begin(diagnostics.WineLockWait)
	if wait {
		w.mu.Lock()
	} else if !w.mu.TryLock() {
		lockSpan.End()
		return Attribution{}, false
	}
	lockSpan.End()
	defer w.mu.Unlock()
	return w.resolveAttributionLocked(f, initial), true
}

func (w *WineTable) resolveLocked(f Flow) Attribution {
	return w.resolveAttributionLocked(f, Resolve(f))
}

type preparedWineCensus struct {
	flow    Flow
	initial Attribution
	broker  *Process
	family  int
	first   tableSnapshot
	rows    []WindowsOwner
}

func (w *WineTable) prepareCensusLocked(f Flow, a Attribution, serverValid func(*Process) bool) (*preparedWineCensus, Attribution) {
	return w.prepareWithRows(f, a, serverValid, nil)
}

func (w *WineTable) prepareWithRows(f Flow, a Attribution, serverValid func(*Process) bool, firstTable *wineTCPObservation) (*preparedWineCensus, Attribution) {
	if w.session != nil && !w.session.current() {
		a.Application = nil
		a.Association = nil
		a.setReason(ReasonRuntimeSessionChanged, "attached runtime session replaced; explicit reattachment required")
		w.stop()
		return nil, a
	}
	// This adapter must never fall back to the weaker broker/client assumption.
	trusted, err := os.Stat(w.broker)
	if err != nil {
		a.Application = nil
		a.setReason(ReasonRuntimeBrokerUnavailable, "configured census broker unavailable")
		return nil, a
	}
	var broker *Process
	for i := range a.Owners {
		p := &a.Owners[i]
		st, e := os.Stat(fmt.Sprintf("/proc/%d/exe", p.PID))
		if e == nil && os.SameFile(trusted, st) {
			broker = p
		}
	}
	if broker == nil {
		// A sole unresolved owner can be the broker itself. Only dispatch to
		// the direct-client capability after checking the pinned executable.
		if directUnresolved(a) && w.session != nil {
			return nil, w.resolveDirect(f, a)
		}
		for _, p := range a.Owners {
			if strings.HasPrefix(p.Application.Kind, "wine") && p.Application.Prefix == w.prefix {
				a.Application = nil
				a.Association = nil
				a.setReason(ReasonRuntimeEvidenceIncomplete, "selected runtime lacks pinned broker evidence")
				return nil, a
			}
		}
		return nil, a // Native traffic retains its original behavior.
	}
	a.Application = nil
	a.Association = nil
	a.Status = "unidentified"
	// The native observation already explains whether the socket changed, the
	// kernel recheck failed, or holder enumeration was incomplete. Keep that
	// evidence when refusing the broker, before a Windows table is consulted.
	if !a.VisibilityComplete {
		if f.Protocol == "udp" && f.Direction == "outgoing" && a.DescriptorReadFailure != nil {
			return nil, w.resolveDeniedUDP(f, a, broker, serverValid)
		}
		if a.wineReportEligible() &&
			f.Direction == "outgoing" && f.Protocol == "tcp" && len(a.Sockets) == 1 && w.session != nil {
			a.bindWineReport(f, w.observeDeniedTuple(f, a.Sockets[0], broker, serverValid), broker)
		}
		switch a.ReasonCode {
		case ReasonSocketChanged, ReasonSocketCensusUnavailable, ReasonMultipleCandidates:
		case ReasonProcessVisibilityIncomplete:
			if a.DescriptorReadFailure == nil && len(a.diagnosticIssues) != 0 {
				a.Reason += " (" + strings.Join(a.diagnosticIssues, ", ") + ")"
			}
		default:
			a.setReason(ReasonProcessVisibilityIncomplete, "incomplete Linux socket ownership observation")
		}
		return nil, a
	}
	if len(a.Sockets) != 1 {
		a.setReason(ReasonMultipleCandidates, "Wine census requires exactly one Linux socket")
		return nil, a
	}
	if broker.Application.Prefix != w.prefix {
		a.setReason(ReasonRuntimeEvidenceIncomplete, "broker prefix differs from selected Wine session")
		return nil, a
	}
	if f.Direction != "incoming" && f.Direction != "outgoing" {
		a.setReason(ReasonRuntimeEvidenceIncomplete, "unsupported flow direction for Wine census")
		return nil, a
	}
	for _, p := range a.Owners {
		if p.PID != broker.PID && (p.Application.Kind != "wine" || p.Application.Prefix != w.prefix || p.UID != broker.UID) {
			a.setReason(ReasonRuntimeHolderConflict, "visible non-broker holder differs in application kind, prefix or user")
			return nil, a
		}
	}
	family := 4
	if a.Sockets[0].Family == 10 {
		family = 6
	}
	if family == 6 && f.Local.Addr().Is4() && (a.Sockets[0].V6Only == nil || *a.Sockets[0].V6Only) {
		a.setReason(ReasonRuntimeEvidenceIncomplete, "IPv4 delivery to IPv6 socket requires observed dual-stack mode")
		return nil, a
	}
	first, rows, err := w.snapshotGroupRows(f, family, firstTable)
	if err != nil {
		a.setReason(ReasonRuntimeCensusUnavailable, err.Error())
		return nil, a
	}
	if !serverValid(broker) {
		a.setReason(ReasonRuntimeEvidenceIncomplete, "helper/broker Unix peer relationship missing")
		return nil, a
	}
	return &preparedWineCensus{f, a, broker, family, first, rows}, Attribution{}
}

func (w *WineTable) completeCensusLocked(p *preparedWineCensus, again Attribution, imageProof func(*Process, string, string) wineImageProof) Attribution {
	return w.completeWithTable(p, again, imageProof, nil)
}

func (w *WineTable) completeWithTable(p *preparedWineCensus, again Attribution, imageProof func(*Process, string, string) wineImageProof, lastTable *wineTCPObservation) Attribution {
	second, err := lastTable.observe(w, p.flow.Protocol, p.family)
	if err != nil {
		a := p.initial
		a.setReason(ReasonRuntimeCensusUnavailable, err.Error())
		return a
	}
	return w.finishAdmissionCensus(p, again, second, imageProof, func() bool {
		return w.session != nil && w.session.current() && w.sameServer(p.broker)
	})
}

// selectTableRows coalesces identical handles for fully verified process rules.
// The reported-only retry contract requires exactly one raw row in both reads.
func (s tableSnapshot) singleCopyOf(row WindowsOwner) bool {
	return s.copiesOf(row) == 1
}

func (s tableSnapshot) copiesOf(row WindowsOwner) int {
	count := 0
	for _, r := range s.Rows {
		r.CreationTime = row.CreationTime // display string derived from Created
		if r == row {
			count++
		}
	}
	return count
}

func (w *WineTable) finishAdmissionCensus(p *preparedWineCensus, again Attribution, second tableSnapshot, imageProof func(*Process, string, string) wineImageProof, sessionCurrent func() bool) Attribution {
	var unverifiedPath, unverifiedRevision string
	result := w.finishCensus(p.flow, p.initial, again, p.broker, p.first, second, p.rows, func(b *Process, path, revision string) bool {
		proof := imageProof(b, path, revision)
		if proof == wineImageUnavailable {
			unverifiedPath, unverifiedRevision = path, revision
		}
		return proof == wineImageVerified
	})
	// Only the admission path can project this evidence. Activity and normal
	// saved application rules still require a corroborated loaded image.
	if unverifiedPath != "" && p.flow.Protocol == "tcp" && p.flow.Direction == "outgoing" &&
		p.first.singleCopyOf(p.rows[0]) && second.singleCopyOf(p.rows[0]) && sessionCurrent() {
		report := w.reportTCPRow(p.flow, again.Sockets[0], p.broker, p.rows[0])
		if report != nil && report.Application.Executable == unverifiedPath && report.Application.Revision == unverifiedRevision &&
			consistentWineHolders(p.initial.Owners, *p.broker, report.Application) && consistentWineHolders(again.Owners, *p.broker, report.Application) {
			report.ExistingConsentOnly = true
			result.ReportedWine = report
			result.Owners, result.Sockets = again.Owners, again.Sockets
			result.Fingerprint = digest(result.Fingerprint + "|wine-process-consent|" + unverifiedRevision + "|" + fingerprint(again.Owners, again.Sockets))
		}
	}
	return result
}

func (w *WineTable) resolveAttributionLocked(f Flow, a Attribution) Attribution {
	p, result := w.prepareCensusLocked(f, a, w.sameServer)
	if p == nil {
		return result
	}
	if w.provider != "" {
		return w.executionCensus(p)
	}
	return w.completeCensusLocked(p, Resolve(f), w.imageRevisionProof)
}

// Shared final validation for per-admission and batched observation censuses.
func (w *WineTable) finishCensus(f Flow, a, again Attribution, broker *Process, first, second tableSnapshot, rows []WindowsOwner, imageVisible func(*Process, string, string) bool) (result Attribution) {
	defer diagnostics.Begin(diagnostics.WineFinalValidation).End()
	rows2, err := selectTableRows(second, f)
	initial := a
	rowsValid := err == nil
	defer func() { diagnosticBookends(f, initial, again, broker, first, second, rows, rows2, result, rowsValid) }()
	if err != nil {
		a.setReason(ReasonRuntimeCensusUnavailable, err.Error())
		return a
	}
	b, _ := json.Marshal(rows)
	c, _ := json.Marshal(rows2)
	if fingerprint(nil, a.Sockets) != fingerprint(nil, again.Sockets) || !again.VisibilityComplete || string(b) != string(c) || !sameBrokerGeneration(*broker, again.Owners) {
		a.setReason(ReasonRuntimeOwnershipChanged, "ownership changed during runtime census")
		return a
	}
	a.Table = &TableEvidence{Runtime: first.Version, Prefix: w.prefix, BrokerPID: broker.PID, BrokerStart: broker.Start, SocketCookie: a.Sockets[0].Cookie, UID: broker.UID, Owners: rows, Generation: w.generation, Method: "two family-specific runtime owner-table snapshots bookending kernel cookie/FD census; ordinary same-user non-adversarial snapshot model"}
	a.Fingerprint = digest(fingerprint([]Process{*broker}, a.Sockets) + w.generation + string(b))
	if len(rows) != 1 {
		a.Status = "multiple-candidates"
		a.setReason(ReasonRuntimeOwnerAmbiguous, "runtime census has zero or multiple Windows handle holders")
		return a
	}
	win := strings.ReplaceAll(rows[0].Image, "\\", "/")
	if len(win) < 3 || win[1] != ':' || win[2] != '/' {
		a.setReason(ReasonRuntimeIdentityUnverified, "runtime image lacks an absolute drive path")
		return a
	}
	path, err := filepath.EvalSymlinks(filepath.Join(w.prefix, "dosdevices", strings.ToLower(win[:1])+":", win[3:]))
	if err != nil {
		a.setReason(ReasonRuntimeIdentityUnverified, "runtime image path unavailable in selected prefix")
		return a
	}
	revision := stamp(path)
	if revision == "" || !imageVisible(broker, path, revision) {
		a.setReason(ReasonRuntimeIdentityUnverified, "runtime image revision not corroborated for the selected broker")
		return a
	}
	app := Application{Kind: "wine", Name: filepath.Base(path), Executable: path, Revision: revision, Prefix: w.prefix, Runtime: w.broker, Evidence: []string{"runtime Windows handle-table owner PID plus process creation time and full image path", "one kernel socket cookie and pinned broker image", "snapshot model; not protection against hostile same-user handle transfer"}}
	app.Key = digest(fmt.Sprintf("%d|%s|%s|%s", broker.UID, app.Kind, app.Prefix, app.Executable))
	if !consistentWineHolders(a.Owners, *broker, app) || !consistentWineHolders(again.Owners, *broker, app) {
		a.Status = "multiple-candidates"
		a.setReason(ReasonRuntimeHolderConflict, "visible non-broker holder disagrees with Windows owner table")
		return a
	}
	app.DisplayName = strings.TrimSuffix(app.Name, filepath.Ext(app.Name)) + " · via wineserver"
	if broker.Provenance != nil && broker.Provenance.Evidence == "verified" && broker.Provenance.Launch != nil && broker.Provenance.Launch.Game != nil {
		g := broker.Provenance.Launch.Game
		if g.Status == "verified-file" && g.Executable == path && g.Revision == revision && g.Title != "" {
			app.DisplayName = g.Title + " · via wineserver"
		}
	}
	a.Fingerprint = digest(a.Fingerprint + revision)
	// Publish current holders, not older dispatch metadata. Both holder sets
	// have already been checked against the independently observed Wine image.
	a.Owners = again.Owners
	a.Sockets = again.Sockets
	a.Application = &app
	a.Status = "corroborated-runtime-table"
	a.freshConnectionProof = true
	a.setReason(ReasonRuntimeOwnerObserved, "one verified Windows handle holder, exact socket endpoint and kernel cookie; broker FD is transport evidence, not the permission target")
	return a
}

// Prove that the observer's mapped PE image uses this broker, not another
// server with a coincident endpoint. A name or prefix alone is insufficient.
func (w *WineTable) sameServer(broker *Process) bool { return w.helperPeers(broker) == 1 }

// mayBeHelperPeer is an exclusion filter only. Unknown reads must reach the
// original complete identity and final FD validation below.
func mayBeHelperPeer(brokerFDs map[uint32]bool, peers map[uint32]uint32, fds map[uint32]bool, err error) bool {
	if err != nil {
		return true
	}
	for fd := range fds {
		peer := peers[fd]
		if brokerFDs[peer] && peers[peer] == fd {
			return true
		}
	}
	return false
}

func (w *WineTable) helperPeers(broker *Process) int {
	return w.helperPeersCounted(broker, false)
}

func (w *WineTable) helperPeersCounted(broker *Process, activity bool) int {
	defer diagnostics.Begin(diagnostics.WineHelperValidation).End()
	bf, err := winePeerSockets(broker.PID, false)
	if err != nil {
		return -1
	}
	peers, err := unixPeers()
	if err != nil {
		return -1
	}
	if activity {
		diagnostics.Count(diagnostics.ActivityHelperProcessPasses, 1)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return -1
	}
	matches := 0
	for _, e := range entries {
		if !w.startupDeadline.IsZero() && time.Now().After(w.startupDeadline) {
			return -1
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if !wineScanCandidate(pid, broker, w.prefix, true) {
			continue
		}
		fds, scanErr := winePeerSockets(pid, true)
		if !mayBeHelperPeer(bf, peers, fds, scanErr) {
			continue
		}
		p, err := Inspect(pid)
		if err != nil || p.Application.Prefix != w.prefix || p.UID != broker.UID || p.NetNS != broker.NetNS || p.MountNS != broker.MountNS {
			continue
		}
		if p.Application.Executable != w.helper && !w.mappedObserver(p) {
			continue
		}
		fds, err = winePeerSockets(pid, false)
		if err != nil {
			continue
		}
		for fd := range fds {
			peer := peers[fd]
			if bf[peer] && peers[peer] == fd {
				matches++
				break
			}
		}
	}
	return matches
}

// mayBeWineProcess only excludes an observed native process. It uses the same
// runtime predicate as Inspect, not an image-path/name heuristic. Prefix and PE
// evidence are still established by Inspect and wineTableImageVisible. Errors
// or generation/executable changes fall through to full inspection.
func mayBeWineProcess(pid int) bool {
	return wineProcessCandidate(pid, processStat, link, inspectProcessMaps)
}

func wineProcessCandidate(pid int, stat func(string) (string, int, error), readLink func(string) string, scan func(string, string) (string, bool, error)) bool {
	base := fmt.Sprintf("/proc/%d", pid)
	start, _, err := stat(base)
	if err != nil {
		return true
	}
	exe := readLink(base + "/exe")
	if exe == "" || (enableWinePrefixProbe && wineRuntimeHint(exe, "")) {
		return true
	}
	_, wine, err := scan(base+"/maps", exe)
	if err != nil || wine {
		return true
	}
	after, _, err := stat(base)
	return err != nil || start != after || exe != readLink(base+"/exe")
}

type wineImageProof int

const (
	wineImageUnavailable wineImageProof = iota
	wineImageVerified
	wineImageConflict
)

// A public Windows process path alone cannot establish the loaded revision.
// Check the mapped image and reject deleted mappings even after path reuse.
func (w *WineTable) imageRevisionProof(broker *Process, path, revision string) wineImageProof {
	defer diagnostics.Begin(diagnostics.WineImageValidation).End()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return wineImageUnavailable
	}
	proof := wineImageUnavailable
	conflict := false
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if !wineScanCandidate(pid, broker, w.prefix, false) {
			continue
		}
		if !mayBeWineProcess(pid) {
			continue
		}
		p, err := Inspect(pid)
		if err != nil || p.Application.Prefix != w.prefix || p.UID != broker.UID || p.NetNS != broker.NetNS {
			continue
		}
		maps := readWineImageMaps(pid, false)
		if strings.Contains(maps, path+" (deleted)") {
			return wineImageConflict
		}
		if conflictingWineImage(p, path, revision, maps) {
			conflict = true
		}
		if wineTableImageVisible(p, path, revision, maps) {
			cf, err := socketFDs(p.PID)
			if err != nil {
				continue
			}
			bf, err := socketFDs(broker.PID)
			if err != nil {
				continue
			}
			peers, err := unixPeers()
			if err != nil {
				continue
			}
			related := false
			for fd := range cf {
				if bf[peers[fd]] && peers[peers[fd]] == fd {
					related = true
					break
				}
			}
			current, err := Inspect(p.PID)
			if err == nil && related && current.Start == p.Start && current.UID == p.UID && current.NetNS == p.NetNS && current.MountNS == p.MountNS && current.Application.Prefix == w.prefix && wineTableImageVisible(current, path, revision, readWineImageMaps(pid, false)) {
				proof = wineImageVerified
			}
		}
	}
	if conflict && proof != wineImageVerified {
		return wineImageConflict
	}
	return proof
}

func readWineImageMaps(pid int, activity bool) string {
	if activity {
		diagnostics.Count(diagnostics.ActivityImageMaps, 1)
	}
	return string(readBound(fmt.Sprintf("/proc/%d/maps", pid), 2<<20))
}

// Broker-only and broker+same-client snapshots have the same authority when
// cookie, Windows handle owner/generation and mapped PE revision are unchanged.
func sameBrokerGeneration(b Process, owners []Process) bool {
	for _, p := range owners {
		if p.PID == b.PID {
			return p.Start == b.Start && p.ExecutableRevision == b.ExecutableRevision &&
				p.UID == b.UID && p.NetNS == b.NetNS && p.MountNS == b.MountNS &&
				b.Application.Prefix != "" && p.Application.Prefix == b.Application.Prefix
		}
	}
	return false
}
func consistentWineHolders(owners []Process, b Process, app Application) bool {
	for _, p := range owners {
		if p.PID == b.PID {
			continue
		}
		if p.UID != b.UID || p.NetNS != b.NetNS || p.MountNS != b.MountNS || p.Application.Key != app.Key || p.Application.Revision != app.Revision {
			return false
		}
	}
	return true
}

// Bounded retries only bridge publication timing while connect is still held.
// Empty evidence never becomes authority and cannot wait for successful connect.
func (w *WineTable) snapshotRows(f Flow, family int) (tableSnapshot, []WindowsOwner, error) {
	return w.snapshotGroupRows(f, family, nil)
}

func (w *WineTable) snapshotGroupRows(f Flow, family int, group *wineTCPObservation) (tableSnapshot, []WindowsOwner, error) {
	var s tableSnapshot
	var rows []WindowsOwner
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(20 * time.Millisecond)
		}
		s, err = group.observe(w, f.Protocol, family)
		group = nil // Each missing row retains two independent retries.
		if err != nil {
			return s, nil, err
		}
		rows, err = selectTableRows(s, f)
		if err != nil || len(rows) > 0 || f.Direction != "outgoing" {
			return s, rows, err
		}
	}
	return s, rows, nil
}
