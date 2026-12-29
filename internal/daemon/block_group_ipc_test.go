package daemon

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

// One process opens eight connections to one service and a ninth to another
// address. All nine share the original presentation-only request_group.
func TestBlockGroupOnceIPC(t *testing.T) {
	e := New(time.Minute)
	e.Mode, e.LocalPeer = "host-enforcement", nil
	e.Activity = func() identity.ActivitySnapshot { return identity.ActivitySnapshot{Complete: true} }
	var saves atomic.Int32
	e.SaveRules = func([]policy.Rule) error { saves.Add(1); return nil }
	p := whileOwner(42, "10", uint32(os.Geteuid()))
	p.Application = identity.Application{Kind: "native", Key: "app", Name: "app", Revision: "rev", Executable: p.Executable}
	p.ExecutableRevision = p.Application.Revision
	e.Resolve = func(f identity.Flow) identity.Attribution {
		s := identity.Socket{Family: 2, Protocol: f.Protocol, Local: f.Local, Remote: f.Remote, UID: p.UID, NetNS: p.NetNS, State: 2,
			Inode: uint32(f.Local.Port()), Cookie: fmt.Sprintf("%016x", f.Local.Port())}
		return identity.Attribution{Application: &p.Application, Owners: []identity.Process{p}, Sockets: []identity.Socket{s},
			Status: "directly-associated", ReasonCode: identity.ReasonNativeOwnerObserved, VisibilityComplete: true, Fingerprint: f.Key()}
	}
	e.ResolveBlockGroup = e.Resolve
	observe := func(port uint16, target string) Event {
		t.Helper()
		flow := identity.Flow{Direction: "outgoing", Protocol: "tcp", NetNS: p.NetNS,
			Local: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), port), Remote: netip.MustParseAddrPort(target)}
		v := e.Observe(flow, "syn")
		if v.State != "awaiting-decision" {
			t.Fatal("expected a pending connection", v.State, v.Reason)
		}
		return v
	}
	const target = "192.0.2.1:443"
	var ids []string
	for i := range 8 {
		ids = append(ids, observe(50000+uint16(i), target).ID)
	}
	other := observe(50008, "192.0.2.2:443")
	dir, err := os.MkdirTemp("../../.workspace/tmp", "block-")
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
	list := func(path string) Response {
		t.Helper()
		r, err := Call(path, Request{Version: 1, Operation: "list"})
		if err != nil || r.Generation != e.Generation {
			t.Fatal("list", err, r.Generation)
		}
		return r
	}
	view := list(ctl)
	if view.BlockGroupCapability != "grouped-block-once-v1" || len(view.Events) != 9 || len(view.Capabilities) > 64 {
		t.Fatal("missing or incompatible grouped list", view.BlockGroupCapability, len(view.Events), len(view.Capabilities))
	}
	q := Request{Version: 1, Operation: "block-group-once", Generation: view.Generation, EventIDs: ids}
	for _, row := range view.Events {
		if row.RequestGroup == "" || row.RequestGroup != other.RequestGroup {
			t.Fatal("fixture should share presentation group")
		}
		if row.ID == other.ID {
			if row.BlockGroup != "" || row.BlockGroupCount != 0 {
				t.Fatal("different destination joined group")
			}
			continue
		}
		tok, err := hex.DecodeString(row.BlockGroup)
		if err != nil || len(tok) != 64 || hex.EncodeToString(tok) != row.BlockGroup || row.BlockGroupCount != 8 {
			t.Fatal("invalid reviewed membership", row.ID, row.BlockGroupCount)
		}
		if q.BlockGroup != "" && q.BlockGroup != row.BlockGroup {
			t.Fatal("inconsistent authority")
		}
		q.BlockGroup = row.BlockGroup
	}
	// A read-only peer must neither receive authority nor use a copied token.
	observer := list(ro)
	if observer.BlockGroupCapability != "" {
		t.Fatal("read-only capability")
	}
	for _, row := range observer.Events {
		if row.BlockGroup != "" || row.BlockGroupCount != 0 {
			t.Fatal("read-only offer")
		}
	}
	reject := func(path string, invalid Request) {
		t.Helper()
		r, err := Call(path, invalid)
		if err == nil || r.ErrorCode == "" || r.BlockGroupResult != nil {
			t.Fatalf("expected explicit refusal, got %q %v", r.ErrorCode, err)
		}
		for _, id := range ids {
			if stateOf(e, id) != "awaiting-decision" {
				t.Fatal("refusal changed event", id)
			}
		}
	}
	reject(ro, q)
	invalid := q
	invalid.Generation = randomID()
	reject(ctl, invalid)
	invalid.Generation = ""
	reject(ctl, invalid)
	invalid = q
	invalid.BlockGroup = strings.Repeat("0", 128)
	reject(ctl, invalid)
	invalid = q
	invalid.Action, invalid.Scope = "allow", "application"
	reject(ctl, invalid)
	for _, bad := range [][]string{nil, ids[:1], ids[:7], append(slices.Clone(ids[:7]), ids[0]), append(slices.Clone(ids[:7]), other.ID)} {
		invalid = q
		invalid.EventIDs = bad
		reject(ctl, invalid)
	}
	late := observe(50009, target)
	// The order here is arbitrary. The token must bind the exact set.
	slices.Reverse(q.EventIDs)
	for _, want := range []int{8, 0} {
		r, err := Call(ctl, q)
		result := r.BlockGroupResult
		if err != nil || result == nil || r.Generation != view.Generation || result.Blocked != want || result.Skipped != 8-want || len(result.Members) != 8 {
			t.Fatal("group result", err, result)
		}
		status := "blocked"
		if want == 0 {
			status = "unavailable"
		}
		for i, m := range result.Members {
			if m.ID != q.EventIDs[i] || m.Status != status {
				t.Fatal("wrong outcome or order", i, m)
			}
		}
		after := list(ctl)
		if len(after.Events) != 10 || len(after.Rules) != 0 || after.ProcessLeases == nil || len(*after.ProcessLeases) != 0 || saves.Load() != 0 {
			t.Fatal("unexpected inventory after group decision")
		}
		for _, v := range after.Events {
			if v.ID == late.ID || v.ID == other.ID {
				if v.State != "awaiting-decision" {
					t.Fatal("unreviewed event was decided", v.ID)
				}
			} else if v.State != "blocked" || v.Rule != "once:"+v.ID || v.Lease != nil {
				t.Fatal("wrong Block once effect", v.ID, v.State, v.Rule)
			}
		}
	}
}
