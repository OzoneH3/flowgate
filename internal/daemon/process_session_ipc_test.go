package daemon

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

// Deliberately use the wire names instead of marshaling the daemon's Request
// and Response structs. The resolver supplies synthetic socket evidence for
// the live test process. Instance binding and pidfd checks are real.
func TestProcessSessionIPC(t *testing.T) {
	for _, action := range []string{"allow", "block"} {
		t.Run(action, func(t *testing.T) { exerciseProcessSessionIPC(t, action) })
	}
}

func exerciseProcessSessionIPC(t *testing.T, action string) {
	p, err := identity.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	e := New(time.Minute)
	defer e.CloseProcessTargets()
	// Verify that this kernel can pin the process, without supplying that
	// handle to the daemon or substituting a fake liveness check.
	targetInstance, err := identity.BindInstance(e.Generation, p)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := identity.PinInstance(targetInstance)
	if err != nil {
		t.Fatal(err)
	}
	pin.Close()
	e.Mode, e.LocalPeer = "host-enforcement", nil
	e.Zones, err = identity.NewNetworkZones([]string{"10.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var saves atomic.Int32
	e.SaveRules = func([]policy.Rule) error { saves.Add(1); return nil }
	e.Resolve = func(f identity.Flow) identity.Attribution {
		a := groupFixture(f)
		a.Application = &p.Application
		a.Owners = []identity.Process{p}
		a.Sockets[0].UID = p.UID
		a.Sockets[0].Family = 2
		a.Sockets[0].State = 2
		a.Sockets[0].Inode = uint32(f.Local.Port())
		a.ReasonCode = identity.ReasonNativeOwnerObserved
		return a
	}
	e.ResolveBlockGroup = e.Resolve
	observe := func(i int, target string) Event {
		f := groupFlow("tcp", "outgoing", i)
		f.NetNS = p.NetNS
		f.Remote = netip.MustParseAddrPort(target)
		return e.Observe(identity.WithQueueOutputInterface(f, 3), "syn")
	}
	const target = "10.0.0.2:443"
	first, second, other := observe(1, target), observe(2, target), observe(3, "10.0.0.3:443")
	dir, err := os.MkdirTemp("../../.workspace/tmp", "session-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctl, ro := filepath.Join(dir, "c"), filepath.Join(dir, "r")
	for _, path := range []string{ctl, ro} {
		l, err := Serve(path, e, path == ro)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
	}

	type doc = map[string]any
	call := func(path string, q doc, ok bool) doc {
		t.Helper()
		c, err := net.DialTimeout("unix", path, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err = json.NewEncoder(c).Encode(q); err != nil {
			t.Fatal(err)
		}
		var r doc
		if err = json.NewDecoder(c).Decode(&r); err != nil {
			t.Fatal(err)
		}
		reason, _ := r["error"].(string)
		if r["generation"] != e.Generation || ok != (reason == "") {
			t.Fatalf("%v expected success %v, got %v %q", q["operation"], ok, r["error_code"], reason)
		}
		if !ok && (r["error_code"] == nil || r["process_session"] != nil || r["process_session_preview"] != nil || r["revoked_session_id"] != nil || r["settled"] != nil) {
			t.Fatalf("invalid error envelope for %v", q["operation"])
		}
		return r
	}
	list := doc{"version": 1, "operation": "list"}
	inventory := func(n int) doc {
		t.Helper()
		r := call(ctl, list, true)
		sessions, ok := r["process_sessions"].([]any)
		leases, leasesOK := r["process_leases"].([]any)
		if r["process_session_capability"] != "process-session-v1" || !ok || len(sessions) != n || !leasesOK || len(leases) != 0 || r["rules"] != nil || saves.Load() != 0 {
			t.Fatalf("inventory: capability=%v sessions=%v leases=%v rules=%v saves=%d", r["process_session_capability"], sessions, r["process_leases"], r["rules"], saves.Load())
		}
		return r
	}
	view := inventory(0)
	if events, ok := view["events"].([]any); !ok || len(events) != 3 {
		t.Fatal("missing initial requests")
	}
	for _, raw := range view["events"].([]any) {
		row := raw.(doc)
		if row["state"] != "awaiting-decision" || row["process_session"] != "process" {
			t.Fatal("missing process offer", row["id"], row["process_session_reason"])
		}
	}
	if r := call(ro, list, true); r["process_session_capability"] != nil || r["process_sessions"] != nil {
		t.Fatal("read-only process control exposed")
	}

	current := doc{"address": "current", "port": "current"}
	preview := doc{"version": 1, "operation": "process-session-preview", "generation": e.Generation, "id": first.ID, "action": action, "session_match": current}
	call(ro, preview, false)
	for k, v := range (doc{"generation": randomID(), "action": "ask", "session_match": doc{"address": "any"}, "scope": "once", "mutation_id": randomID()}) {
		bad := maps.Clone(preview)
		bad[k] = v
		call(ctl, bad, false)
	}
	prepare := func(id string, matching int) (doc, doc) {
		t.Helper()
		q := maps.Clone(preview)
		q["id"] = id
		row := call(ctl, q, true)["process_session_preview"].(doc)
		token, _ := row["token"].(string)
		b, err := hex.DecodeString(token)
		if err != nil || len(b) != 32 || hex.EncodeToString(b) != token || row["matching"] != float64(matching) {
			t.Fatal("invalid review", row)
		}
		if expiry, err := time.Parse(time.RFC3339, row["expires_at"].(string)); err != nil || !expiry.After(time.Now()) {
			t.Fatal("invalid preview expiration", row)
		}
		q["operation"], q["preview_token"] = "process-session-confirm", token
		return q, row["permission"].(doc)
	}
	// A competing ordinary Once decision wins over an earlier review.
	stale, _ := prepare(other.ID, 1)
	call(ctl, doc{"version": 1, "operation": "decide", "generation": e.Generation, "id": other.ID, "action": "block", "scope": "once"}, true)
	call(ctl, stale, false)
	inventory(0)

	bad, _ := prepare(first.ID, 2)
	bad["session_match"] = doc{"address": "any", "port": "any"}
	call(ctl, bad, false)
	inventory(0)
	confirm, permission := prepare(first.ID, 2)
	want := doc{
		"event_id": first.ID, "action": action, "direction": "outgoing", "protocol": "tcp", "application": p.Application.Key,
		"executable": p.Application.Executable, "revision": p.Application.Revision, "kind": "native", "pid": float64(p.PID), "uid": float64(p.UID), "start": p.Start,
		"local_address": "10.0.0.1", "remote_address": "10.0.0.2", "service_port": float64(443), "interface_index": float64(3), "network_zone": "local",
		"network_revision": first.Flow.NetworkScope.Revision, "rule": "default-ask", "lifetime": "process",
	}
	for k, v := range want {
		if permission[k] != v {
			t.Fatalf("preview %s=%v, want %v", k, permission[k], v)
		}
	}
	id, _ := permission["id"].(string)
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 16 || hex.EncodeToString(b) != id {
		t.Fatal("bad session ID", id)
	}
	for _, field := range []string{"application_name", "description"} {
		if s, _ := permission[field].(string); s == "" {
			t.Fatal("missing", field)
		}
	}
	call(ro, confirm, false)
	inventory(0)
	r := call(ctl, confirm, true)
	if !reflect.DeepEqual(r["process_session"], permission) || r["saved_rule"] != nil || r["process_lease"] != nil {
		t.Fatal("wrong session receipt", r["process_session"])
	}
	state, rule := map[string]string{"allow": "allowed", "block": "blocked"}[action], "session:"+id
	pending := map[string]bool{first.ID: true, second.ID: true}
	for _, raw := range r["settled"].([]any) {
		x := raw.(doc)
		key := x["id"].(string)
		if !pending[key] || x["state"] != state || x["rule"] != rule {
			t.Fatal("unexpected settlement", x)
		}
		delete(pending, key)
	}
	if len(pending) != 0 {
		t.Fatal("unsettled reviewed requests", pending)
	}
	call(ctl, confirm, false)
	active := inventory(1)
	if !reflect.DeepEqual(active["process_sessions"].([]any)[0], permission) {
		t.Fatal("list disagrees with grant")
	}
	if v := observe(4, target); v.State != state || v.Rule != rule {
		t.Fatal("eligible future request", v.State, v.Rule)
	}
	if v := observe(5, "10.0.0.3:443"); v.State != "awaiting-decision" {
		t.Fatal("scope crossed address", v.State, v.Rule)
	}
	if v := observe(6, "10.0.0.2:80"); v.State != "awaiting-decision" {
		t.Fatal("scope crossed port", v.State, v.Rule)
	}
	revoke := doc{"version": 1, "operation": "process-session-revoke", "generation": e.Generation, "id": id}
	call(ro, revoke, false)
	inventory(1)
	if r := call(ctl, revoke, true); r["revoked_session_id"] != id {
		t.Fatal("missing revocation receipt")
	}
	call(ctl, confirm, false)
	inventory(0)
	if v := observe(7, target); v.State != "awaiting-decision" {
		t.Fatal("revoked permission still effective", v.State, v.Rule)
	}
}
