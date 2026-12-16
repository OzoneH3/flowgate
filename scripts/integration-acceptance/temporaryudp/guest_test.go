//go:build linux

// The normal suite never starts protection or contacts an installed daemon.
// This suite requires a fresh, already-protected test instance and a control
// descriptor to the independently running receiver in a second isolated guest.
package temporaryudp_test

import (
	"crypto/rand"
	"encoding/json"
	"flowgate/internal/daemon"
	udp "flowgate/internal/temporaryudp"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const peerA = "10.77.1.2"
const peerB = "10.77.1.3"
const local = "10.77.1.1"
const service = 37001

type guest struct {
	t                        *testing.T
	path, generation, prefix string
	client                   daemon.TemporaryUDPClient
	send                     *json.Encoder
	recv                     *json.Decoder
	peer                     net.Conn
}

func expect(t *testing.T, ok bool, a ...any) {
	t.Helper()
	if !ok {
		t.Fatal(a...)
	}
}

func setup(t *testing.T) *guest {
	t.Helper()
	layout := os.Getenv("FLOWGATE_UDP_GUEST")
	if layout != "isolated-pair" && layout != "isolated-single" {
		t.Skip("requires disposable guest pair")
	}
	path := os.Getenv("FLOWGATE_UDP_SOCKET")
	expect(t, os.Geteuid() != 0 && filepath.Clean(path) == path && strings.HasPrefix(path, "/run/phase-") && filepath.Base(path) == "main.sock", "private unprivileged guest required")
	devices := []string{"ens18", "ens19"}
	if layout == "isolated-single" {
		devices = devices[:1]
		ifaces, err := net.Interfaces()
		expect(t, err == nil, "network inventory unavailable")
		for _, i := range ifaces {
			expect(t, i.Flags&net.FlagLoopback != 0 || i.Name == "ens18", "single-adapter fixture has another interface", i.Name)
		}
	}
	for i, name := range devices {
		nic, err := net.InterfaceByName(name)
		expect(t, err == nil && nic.HardwareAddr.String() == fmt.Sprintf("52:54:00:f6:0%d:01", i+2), "unexpected guest network")
	}
	fd, err := strconv.Atoi(os.Getenv("FLOWGATE_UDP_PEER_FD"))
	expect(t, err == nil && fd >= 3, "independent peer required")
	file := os.NewFile(uintptr(fd), "peer")
	peer, err := net.FileConn(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	expect(t, peer.RemoteAddr().String() == peerA+":36000", "private receiver only")
	list, err := daemon.Call(path, daemon.Request{Operation: "list", Version: 1})
	expect(t, err == nil && list.Protection != nil && list.Protection.State == "active" && list.Protection.Profile == "both", "guest protection", err)
	client, err := daemon.NewTemporaryUDPClient(path, list)
	if err != nil {
		t.Fatal(err)
	}
	g := &guest{t, path, list.Generation, rand.Text()[:10], client, json.NewEncoder(peer), json.NewDecoder(peer), peer}
	status := g.must(client.Status())
	expect(t, status.Available && status.Authorized && len(status.Attachments) == len(devices) && len(status.Permissions) == 0 && status.Review == nil, "fresh state", status)
	t.Logf("generation=%s run=%s capabilities=%d build=%+v", g.generation, g.prefix, len(list.Capabilities), list.Build)
	return g
}

func (g *guest) must(r daemon.Response, err error) *udp.Response {
	g.t.Helper()
	if err != nil || r.TemporaryUDP == nil || r.Generation != g.generation {
		g.t.Fatal("IPC", err, r.ErrorCode, r.Generation)
	}
	return r.TemporaryUDP
}

func (g *guest) command(out any, args ...any) {
	g.t.Helper()
	if err := g.peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		g.t.Fatal(err)
	}
	if err := g.send.Encode(args); err != nil {
		g.t.Fatal(err)
	}
	if err := g.recv.Decode(out); err != nil {
		g.t.Fatal(err)
	}
}

func (g *guest) flow() *net.UDPConn {
	// Two simultaneous sockets make attribution ambiguous on purpose.
	// The second socket sends. The receiver is an independent process.
	cc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if e := raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) }); e != nil {
			return e
		}
		return err
	}}
	address := local + ":0"
	var conn *net.UDPConn
	for range 2 {
		c, err := cc.ListenPacket(g.t.Context(), "udp4", address)
		if err != nil {
			g.t.Fatal(err)
		}
		g.t.Cleanup(func() { c.Close() })
		address = c.LocalAddr().String()
		conn = c.(*net.UDPConn)
	}
	return conn
}

func (g *guest) sendTo(c *net.UDPConn, tag, addr string, port int) {
	g.t.Helper()
	data := []byte(g.prefix + "-" + tag)
	n, err := c.WriteToUDP(data, &net.UDPAddr{IP: net.ParseIP(addr), Port: port})
	if err != nil || n != len(data) {
		g.t.Fatal("send", err, n)
	}
}

func (g *guest) received(tag string, want bool) {
	g.t.Helper()
	end := time.Now().Add(180 * time.Millisecond)
	if want {
		end = time.Now().Add(time.Second)
	}
	var rows []json.RawMessage
	for {
		g.command(&rows, "seen", g.prefix+"-"+tag)
		if len(rows) > 0 || time.Now().After(end) {
			break
		}
		time.Sleep(8 * time.Millisecond)
	}
	g.t.Logf("peer tag=%s-%s received=%d expected=%v", g.prefix, tag, len(rows), want)
	expect(g.t, len(rows) <= 1 && (len(rows) == 1) == want, "peer receipt", tag, len(rows))
}

func (g *guest) reply(c *net.UDPConn, tag string, want bool) {
	g.t.Helper()
	var ok bool
	label := g.prefix + "-" + tag + "-reply"
	g.command(&ok, "reply", g.prefix+"-"+tag, label)
	expect(g.t, ok, "receiver reply send")
	d := 220 * time.Millisecond
	if want {
		d = time.Second
	}
	if err := c.SetReadDeadline(time.Now().Add(d)); err != nil {
		g.t.Fatal(err)
	}
	var data [100]byte
	n, addr, err := c.ReadFromUDP(data[:])
	if !want {
		timeout, ok := err.(net.Error)
		expect(g.t, ok && timeout.Timeout(), "unexpected reply", string(data[:n]), addr, err)
	} else {
		expect(g.t, err == nil && string(data[:n]) == label && addr.Port == service, "missing or different reply", label, err)
	}
	g.t.Logf("socket receiver tag=%s received=%v", label, err == nil)
}

func scope(s *udp.Response) udp.Request {
	for _, a := range s.Attachments {
		if a.Interface == "ens18" {
			return udp.Request{Session: s.Session, Revision: s.Revision, AtNS: s.AtNS, Interface: a.Interface, Attachment: a.Attachment, Zone: "local", Port: service, Policy: "informed"}
		}
	}
	return udp.Request{}
}

func (g *guest) watch(mode string) *udp.Response {
	g.t.Helper()
	q := scope(g.must(g.client.Status()))
	q.Mode = mode
	v := g.must(g.client.Watch(q))
	expect(g.t, v.State == "waiting" && v.Review != nil && v.Review.Decision == "block" && v.Review.Retained == 0 && len(v.Permissions) == 0, "watch opened authority", v)
	return v
}

func (g *guest) pending(v *udp.Response, count, held int) *udp.Response {
	g.t.Helper()
	end := time.Now().Add(3 * time.Second)
	after := v.Sequence
	for time.Now().Before(end) {
		s := g.must(g.client.Wait(after))
		expect(g.t, !s.Gap, "missing notification")
		if s.Notification == nil {
			continue
		}
		after = s.Next
		if s.Notification.Code == "review_created" {
			id := s.Notification.ReviewID
			if v.Review != nil {
				expect(g.t, id == v.Review.ID, "wrong notification")
			} else {
				expect(g.t, v.AutoReview != nil && id != "" && s.Review != nil && s.Review.Automatic && s.Review.ID == id, "unexpected automatic review")
			}
			for time.Now().Before(end) {
				r := g.must(g.client.Review(id))
				if r.Review != nil && r.Review.FlowCount == count && r.Review.Retained == held {
					expect(g.t, r.State == "pending" && r.Review.Decision == "block" && len(r.Permissions) == 0 && r.Review.Flows[0].Reason != "", "pending state", r)
					return r
				}
				time.Sleep(time.Millisecond * 10)
			}
		}
	}
	g.t.Fatal("no matching review notification")
	return nil
}
func proposal(s *udp.Response, wide bool, ms uint32) udp.Request {
	q := scope(s)
	q.Kind = "advance"
	q.Reply = "same-socket"
	q.Peer = peerA
	q.DurationMS = ms
	if s.Review != nil {
		q.Kind = "answer"
		q.ReviewID = s.Review.ID
	}
	if wide {
		q.Target = "one-port"
		q.Peer = ""
	}
	return q
}

func (g *guest) preview(s *udp.Response, wide bool, ms uint32) daemon.Response {
	g.t.Helper()
	r, err := g.client.Preview(proposal(s, wide, ms))
	v := g.must(r, err)
	expect(g.t, v.Preview != nil && v.Preview.Scope.MachineWide && v.Preview.Scope.Reply == "same-socket" && r.PreviewToken != "", "missing preview")
	return r
}

func (g *guest) confirm(r daemon.Response, consent udp.Consent) udp.Permission {
	g.t.Helper()
	v := g.must(g.client.Confirm(r.PreviewToken, consent))
	expect(g.t, v.State == "active" && v.Receipt != nil && v.Receipt.Code == "permission_activated" && v.Receipt.Permission != nil, "activation", v)
	l := *v.Receipt.Permission
	expect(g.t, l.Scope == r.TemporaryUDP.Preview.Scope && slices.Contains(v.Permissions, l) && l.ID != "" && l.Epoch != "", "changed scope")
	start, _ := udp.Decimal(l.StartNS, false)
	end, _ := udp.Decimal(l.EndNS, false)
	expect(g.t, end-start == uint64(l.DurationMS)*1000000, "duration", l)
	return l
}

func (g *guest) end(l udp.Permission) {
	g.t.Helper()
	v := g.must(g.client.End(l.ID, l.Epoch))
	expect(g.t, !slices.Contains(v.Permissions, l), "permission still present")
}

func (g *guest) history() []udp.Outcome {
	g.t.Helper()
	var result []udp.Outcome
	after := "0"
	for {
		s := g.must(g.client.Outcomes(after))
		expect(g.t, !s.Gap, "unexpected history eviction")
		for _, ev := range s.Outcomes {
			seq, ok := udp.Decimal(ev.Sequence, false)
			expect(g.t, ok && seq == uint64(len(result)+1), "missing sequence", ev)
			result = append(result, ev)
		}
		if !s.More {
			break
		}
		after = s.Next
	}
	return result
}

func (g *guest) requireOutcomes(codes ...string) {
	g.t.Helper()
	history := g.history()
	for _, code := range codes {
		if !slices.ContainsFunc(history, func(ev udp.Outcome) bool { return ev.Code == code }) {
			g.t.Fatal("no outcome", code, history)
		}
	}
	for _, ev := range history {
		expect(g.t, ev.Code != "peer_received" && ev.Code != "reply_received", "manufactured delivery evidence")
	}
}

func TestTemporaryUDPGuest(t *testing.T) {
	g := setup(t)
	c := g.client
	informed := udp.Consent{MachineAcknowledged: true, HiddenRiskAcknowledged: true}
	wide := informed
	wide.ChangingAcknowledged = true
	future := informed
	future.FutureAcknowledged = true
	custom := informed
	custom.DurationChosen = true
	ro, err := daemon.NewTemporaryUDPClient(g.path+".monitor", callList(t, g.path+".monitor"))
	if err != nil {
		t.Fatal(err)
	}
	view := g.must(ro.Status())
	expect(t, !view.Authorized && !view.Available && view.Reason == "forbidden", "monitor status")
	_, err = ro.Permissions()
	expect(t, err != nil, "monitor disclosed permissions")

	a := g.flow()
	g.sendTo(a, "default", peerA, service)
	g.received("default", false)
	watch := g.watch("retained")
	g.sendTo(a, "held", peerA, service)
	s := g.pending(watch, 1, 1)
	g.received("held", false)
	expect(t, s.Review.FirstCutoffNS != "0" && !s.Review.RetryRequired, "original status")
	v := g.preview(s, false, 0)
	expect(t, v.TemporaryUDP.Preview.Scope.DurationMS == 120000 && v.TemporaryUDP.Preview.Scope.Target == "exact", "defaults")
	r, err := ro.Confirm(v.PreviewToken, informed)
	expect(t, err != nil && r.ErrorCode == "forbidden", "read-only confirm")
	l := g.confirm(v, informed)
	receipt := g.must(c.Receipt(v.PreviewToken))
	expect(t, *receipt.Receipt.Permission == l, "lost receipt")
	replay, err := c.Confirm(v.PreviewToken, informed)
	expect(t, err == nil && replay.Replayed && *replay.TemporaryUDP.Receipt.Permission == l, "replay created different permission")
	g.received("held", true)
	g.reply(a, "held", true)
	g.sendTo(a, "other-destination", peerB, service)
	g.received("other-destination", false)
	g.sendTo(a, "other-port", peerA, service+1)
	g.received("other-port", false)
	g.end(l)
	g.reply(a, "held", false)
	g.received("default", false)
	g.requireOutcomes("review_created", "traffic_retained", "permission_activated", "packet_released", "socket_verified", "delivery_unconfirmed", "permission_ended")
	t.Log("PASS retained exact and End")

	b := g.flow()
	watch = g.watch("retry-only")
	g.sendTo(b, "discarded", peerA, service)
	s = g.pending(watch, 1, 0)
	expect(t, s.Review.FirstCutoffNS == "0" && s.Review.RetryRequired, "retry-only deadline")
	v = g.preview(s, false, 0)
	r, err = c.Confirm(v.PreviewToken, informed)
	expect(t, err != nil && r.ErrorCode == "acknowledgement_required", "missing future consent")
	expect(t, g.must(c.Receipt(v.PreviewToken)).Receipt.Code == "permission_refused", "missing refusal receipt")
	v = g.preview(g.must(c.Status()), false, 0)
	l2 := g.confirm(v, future)
	expect(t, l.ID == l2.ID && l.Epoch != l2.Epoch, "expected slot reuse", l, l2)
	r, err = c.End(l.ID, l.Epoch)
	expect(t, err != nil && r.ErrorCode == "stale_permission", "stale End")
	g.received("discarded", false)
	g.sendTo(b, "retry", peerA, service)
	g.received("retry", true)
	g.reply(b, "retry", true)
	g.end(l2)
	g.requireOutcomes("original_discarded", "future_send_required", "permission_refused")
	t.Log("PASS retry and stale End")

	d := g.flow()
	watch = g.watch("retained")
	g.sendTo(d, "mixed1", peerA, service)
	s = g.pending(watch, 1, 1)
	old := g.preview(s, false, 0)
	g.sendTo(d, "mixed2", peerB, service)
	time.Sleep(90 * time.Millisecond)
	r, err = c.Confirm(old.PreviewToken, informed)
	expect(t, err != nil && r.ErrorCode == "stale_state", "stale preview", r.ErrorCode)
	s = g.must(c.Status())
	expect(t, s.Review.Retained == 2 && s.Review.FlowCount == 2, "two flows")
	exact := g.preview(s, false, 0).TemporaryUDP.Preview
	expect(t, exact.FirstCutoffNS == "0" && exact.Original == "peer-window-unknown" && exact.RetryRequired, "cross-peer deadline")
	v = g.preview(s, true, 0)
	r, err = c.Confirm(v.PreviewToken, informed)
	expect(t, err != nil && r.ErrorCode == "acknowledgement_required", "changing consent")
	l = g.confirm(g.preview(g.must(c.Status()), true, 0), wide)
	g.received("mixed1", true)
	g.received("mixed2", true)
	g.reply(d, "mixed1", true)
	g.reply(d, "mixed2", true)
	g.sendTo(d, "wrongport", peerA, service+1)
	g.received("wrongport", false)
	g.end(l)
	t.Log("PASS changing addresses")

	watch = g.watch("retained")
	e := g.flow()
	g.sendTo(e, "declined", peerA, service)
	s = g.pending(watch, 1, 1)
	v = g.preview(s, false, 0)
	g.must(c.Decline(s.Review.ID))
	r, err = c.Confirm(v.PreviewToken, informed)
	expect(t, err != nil && len(r.TemporaryUDP.Permissions) == 0, "decline lost")
	g.received("declined", false)
	expect(t, g.must(c.Review(s.Review.ID)).Inspection.State == "declined", "closed review missing")
	g.requireOutcomes("permission_declined")
	t.Log("PASS decline")

	f := g.flow()
	watch = g.watch("retained")
	g.sendTo(f, "expired", peerA, service)
	s = g.pending(watch, 1, 1)
	v = g.preview(s, false, 0)
	time.Sleep(5200 * time.Millisecond)
	r, err = c.Confirm(v.PreviewToken, informed)
	expect(t, err != nil && r.ErrorCode == "preview_unavailable", "expired preview")
	s = g.must(c.Status())
	expect(t, s.Review.RetryRequired && s.Review.Retained == 0 && s.Review.Original == "original-window-ended", "expired packet status", s.Review)
	l = g.confirm(g.preview(s, false, 0), future)
	g.received("expired", false)
	g.sendTo(f, "afterexpiry", peerA, service)
	g.received("afterexpiry", true)
	g.reply(f, "afterexpiry", true)
	g.end(l)
	g.requireOutcomes("original_expired")
	t.Log("PASS original expired and separately confirmed future")

	h := g.flow()
	v = g.preview(g.must(c.Status()), false, 1200)
	l = g.confirm(v, custom)
	g.sendTo(h, "advance", peerA, service)
	g.received("advance", true)
	g.reply(h, "advance", true)
	time.Sleep(1300 * time.Millisecond)
	expect(t, len(g.must(c.Permissions()).Permissions) == 0, "duration expired")
	g.reply(h, "advance", false)
	g.sendTo(h, "afterend", peerA, service)
	g.received("afterend", false)
	expect(t, *g.must(c.Receipt(v.PreviewToken)).Receipt.Permission == l, "receipt lost after expiry")
	g.requireOutcomes("permission_expired")
	t.Log("PASS advance expiration")
}

func callList(t *testing.T, path string) daemon.Response {
	r, err := daemon.Call(path, daemon.Request{Version: 1, Operation: "list"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Intentionally close a real connection after submission. Only look up its
// receipt afterwards. Do not retry the approval to force an acknowledgement.
func (g *guest) loseReply(q daemon.Request) {
	g.t.Helper()
	conn, err := net.DialTimeout("unix", g.path, time.Second)
	if err != nil {
		g.t.Fatal(err)
	}
	defer conn.Close()
	if err = json.NewEncoder(conn).Encode(q); err != nil {
		g.t.Fatal(err)
	}
}

func TestTemporaryUDPConcurrency(t *testing.T) {
	g := setup(t)
	c := g.client
	consent := udp.Consent{MachineAcknowledged: true, HiddenRiskAcknowledged: true}
	original := g.flow()
	s := g.must(c.Status())
	q := scope(s)
	q.Mode = "retained"
	q.Port = 0
	q.FirstObservedPort = true
	watch := g.must(c.Watch(q))
	g.sendTo(original, "firstport", peerA, service)
	s = g.pending(watch, 1, 1)
	expect(t, s.Review.Port == service, "unbound port")
	first, second := g.preview(s, false, 0), g.preview(s, true, 0)
	start := make(chan struct{})
	answers := make(chan daemon.Response, 2)
	for i, p := range []daemon.Response{first, second} {
		go func() {
			ack := consent
			ack.ChangingAcknowledged = i == 1
			<-start
			r, _ := c.Confirm(p.PreviewToken, ack)
			answers <- r
		}()
	}
	close(start)
	var winner, loser int
	for range 2 {
		r := <-answers
		if r.TemporaryUDP != nil && r.ErrorCode == "" && r.TemporaryUDP.Receipt != nil && r.TemporaryUDP.Receipt.Code == "permission_activated" {
			winner++
		}
		if r.ErrorCode == "stale_state" {
			loser++
		}
	}
	state := g.must(c.Status())
	expect(t, winner == 1 && loser == 1 && len(state.Permissions) == 1, "concurrent confirmations", winner, loser, state)
	g.received("firstport", true)
	g.end(state.Permissions[0])
	t.Log("PASS one winner on independent confirmations")

	advance := g.preview(g.must(c.Status()), false, 0)
	token := advance.PreviewToken
	g.loseReply(daemon.Request{Version: 1, Generation: g.generation, Operation: udp.Prefix + "confirm", PreviewToken: token, TemporaryUDP: &udp.Request{Version: udp.Version, Consent: consent}})
	var receipt *udp.Receipt
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		r, err := c.Receipt(token)
		if err == nil {
			receipt = r.TemporaryUDP.Receipt
			break
		}
		expect(t, r.ErrorCode == "receipt_unknown", "receipt error", err)
		time.Sleep(10 * time.Millisecond)
	}
	expect(t, receipt != nil && receipt.Permission != nil && len(g.must(c.Permissions()).Permissions) == 1, "missing receipt")
	a := g.flow()
	g.sendTo(a, "lostack", peerA, service)
	g.received("lostack", true)
	g.reply(a, "lostack", true)
	g.end(*receipt.Permission)
	replay, err := c.Confirm(token, consent)
	expect(t, err == nil && replay.Replayed && len(replay.TemporaryUDP.Permissions) == 0, "replay resurrected permission")
	g.sendTo(a, "afterlostack", peerA, service)
	g.received("afterlostack", false)
	t.Log("PASS lost acknowledgement receipt, no resurrection")

	for _, bad := range []udp.Consent{{}, {MachineAcknowledged: true}, {HiddenRiskAcknowledged: true}, {MachineAcknowledged: true, HiddenRiskAcknowledged: true, ChangingAcknowledged: true}} {
		preview := g.preview(g.must(c.Status()), false, 0)
		r, err := c.Confirm(preview.PreviewToken, bad)
		expect(t, err != nil && r.ErrorCode == "acknowledgement_required" && len(r.TemporaryUDP.Permissions) == 0, "missing explicit consent")
	}
	bad := proposal(g.must(c.Status()), false, 0)
	bad.Zone = "internet"
	r, err := c.Preview(bad)
	expect(t, err != nil && r.ErrorCode == "zone_mismatch", "unexpected zone accepted")
	bad.Zone = "local"
	bad.Attachment = "1"
	r, err = c.Preview(bad)
	expect(t, err != nil && r.ErrorCode == "attachment_changed", "attachment accepted")
	bad = proposal(g.must(c.Status()), false, 0)
	bad.Peer = "224.0.0.1"
	r, err = c.Preview(bad)
	expect(t, err != nil && r.ErrorCode == "unsupported_destination", "unsupported address accepted")
	bad = proposal(g.must(c.Status()), false, 0)
	bad.AtNS = "1"
	r, err = c.Preview(bad)
	expect(t, err != nil && r.ErrorCode == "snapshot_expired", "past snapshot accepted")
	t.Log("PASS risk acknowledgement, zone, attachment, destination and age")
}

func TestTemporaryUDPLimits(t *testing.T) {
	g := setup(t)
	c := g.client
	informed := udp.Consent{MachineAcknowledged: true, HiddenRiskAcknowledged: true}
	var active []udp.Permission
	for i := range udp.MaxPermissions {
		q := proposal(g.must(c.Status()), false, 0)
		q.Port += uint16(i)
		p, err := c.Preview(q)
		g.must(p, err)
		active = append(active, g.confirm(p, informed))
	}
	r, err := c.Preview(proposal(g.must(c.Status()), true, 0))
	expect(t, err != nil && r.ErrorCode == "overlap", "overlap accepted")
	q := proposal(g.must(c.Status()), false, 0)
	q.Port += 20
	r, err = c.Preview(q)
	expect(t, err != nil && r.ErrorCode == "capacity", "slot budget")
	for _, l := range active {
		g.end(l)
	}
	watch := g.watch("retained")
	a := g.flow()
	for i := range 5 {
		g.sendTo(a, fmt.Sprintf("hold%d", i), peerA, service)
	}
	s := g.pending(watch, 1, 4)
	time.Sleep(135 * time.Millisecond)
	s = g.must(c.Status())
	expect(t, s.Review.Retained == 4, "capacity counted as retained")
	events := g.history()
	expect(t, slices.ContainsFunc(events, func(o udp.Outcome) bool { return o.Reason == "retention_capacity" && o.Code == "original_discarded" }), "no capacity refusal", events)
	l := g.confirm(g.preview(s, false, 0), informed)
	for i := range 5 {
		g.received(fmt.Sprintf("hold%d", i), i < 4)
	}
	g.end(l)
	for range udp.MaxOutcomes/2 + 3 {
		w := g.watch("retry-only")
		g.must(c.Decline(w.Review.ID))
	}
	page := g.must(c.Outcomes("0"))
	expect(t, page.Gap && len(page.Outcomes) == udp.PageSize && page.More, "history gap")
	count := len(page.Outcomes)
	for page.More {
		page = g.must(c.Outcomes(page.Next))
		expect(t, !page.Gap, "new gap")
		count += len(page.Outcomes)
	}
	expect(t, count == udp.MaxOutcomes && page.Next == page.Sequence, "history length", count)
	t.Log("PASS eight slots, scope overlap, four originals per flow, outcome eviction and pagination")
}

// Require the actual watch duration. This run uses the production clock.
func TestTemporaryUDPWatchExpiry(t *testing.T) {
	if os.Getenv("FLOWGATE_UDP_LONG_WATCH") != "1" {
		t.Skip("requires uninterrupted two-minute guest trial")
	}
	g := setup(t)
	s := g.watch("retry-only")
	start, _ := udp.Decimal(s.Review.CreatedNS, false)
	end, _ := udp.Decimal(s.Review.EndNS, false)
	expect(t, end-start == 120000000000, "unexpected watch duration")
	deadline := time.Now().Add(125 * time.Second)
	id := s.Review.ID
	for time.Now().Before(deadline) {
		s = g.must(g.client.Wait(s.Sequence))
		expect(t, len(s.Permissions) == 0, "watch became a grant")
		if s.Review == nil {
			break
		}
	}
	expect(t, s.Review == nil, "watch did not expire")
	v := g.must(g.client.Review(id))
	expect(t, v.Inspection.State == "expired" && v.Inspection.Reason == "watch_elapsed", "expiry not recorded", v)
	g.requireOutcomes("review_expired")
}
