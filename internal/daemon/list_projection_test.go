package daemon

import (
	"encoding/json"
	"flowgate/internal/identity"
	"flowgate/internal/readiness"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// Force fresh publications after the status read and again after the list
// decode. The reply must keep the original revision for every published field.
func TestListPinsPublicationAcrossActivity(t *testing.T) {
	dir, err := os.MkdirTemp("", "pin-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	e := New(time.Second)
	e.Mode = "daemon-monitor"
	first := time.Now().UTC()
	var offset atomic.Int64
	e.Now = func() time.Time { return first.Add(time.Duration(offset.Load()) * time.Millisecond) }
	advance := func() {
		offset.Add(1)
		if err := e.listReads.publish(e); err != nil {
			t.Error(err)
		}
	}
	e.RuntimeChecks = func() []readiness.Check { advance(); return nil }
	e.Activity = func() identity.ActivitySnapshot {
		advance()
		return identity.ActivitySnapshot{Rows: []identity.ActivityRow{{Socket: identity.Socket{Protocol: "tcp"}}}}
	}
	path := filepath.Join(dir, "s")
	listener, err := Serve(path, e, false)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	r, err := Call(path, Request{Version: 1, Operation: "list"})
	if err != nil || r.Error != "" {
		t.Fatal(err, r.Error)
	}
	if offset.Load() != 2 || r.Activity == nil || len(r.Activity.Rows) != 1 {
		t.Fatal("missing publication changes or activity")
	}
	h := r.Activity.Rows[0].FastPath
	if !r.SnapshotAt.Equal(first) || h == nil || !h.SampledAt.Equal(r.SnapshotAt) {
		t.Fatalf("first %v, response %v, hint %+v", first, r.SnapshotAt, h)
	}
}

func TestListActivityProjectionMatchesDetachedClassification(t *testing.T) {
	e := New(time.Second)
	uid := uint32(1000)
	e.APIUID = &uid
	z := identity.AutomaticNetworkZones(e.Zones, identity.NetworkSnapshot{State: "ready", Revision: "test-network"})
	data, err := json.Marshal(z)
	if err != nil {
		t.Fatal(err)
	}
	var zones identity.NetworkZones
	if err := json.Unmarshal(data, &zones); err != nil {
		t.Fatal(err)
	}
	a := identity.ActivitySnapshot{Processes: map[string]identity.ActivityProcess{"a": {UID: uid}, "b": {UID: uid + 1}}}
	for i, remote := range []string{"203.0.113.8:443", "[2001:db8::1]:443", "10.2.3.4:53", "127.0.0.1:8080"} {
		a.Rows = append(a.Rows, identity.ActivityRow{Socket: identity.Socket{Protocol: "tcp", UID: uid, Remote: netip.MustParseAddrPort(remote)}, Owners: [][]string{{"a"}, {"a"}, {"b"}, {"a", "b"}}[i]})
	}
	p := &publishedList{at: time.Now()}
	e.listReads.published.Store(p)
	for _, admin := range []bool{false, true} {
		expected := e.activityForPeer(ClassifyActivity(a, zones), uid, admin)
		expected = e.annotateSocketFastPath(ClassifyActivity(expected, zones))
		got := e.listActivity(p, a, zones, uid, admin)
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("projection differs for admin=%t", admin)
		}
		if !admin && len(got.Rows) != 2 {
			t.Fatal("foreign or mixed owner leaked")
		}
		got.Rows[0].ID = "changed"
		if a.Rows[0].ID != "" || a.Rows[0].FastPath != nil || a.Rows[0].NetworkScope.State != "" {
			t.Fatal("collector-owned row changed")
		}
	}
}

func TestListActivityGrantAndZoneProjection(t *testing.T) {
	e := New(time.Second)
	uid := uint32(1000)
	custom, err := identity.NewNetworkZones([]string{"203.0.113.0/24"}, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(identity.AutomaticNetworkZones(custom, identity.NetworkSnapshot{State: "ready", Revision: "network", NetNS: "n"}))
	if err != nil {
		t.Fatal(err)
	}
	var zones identity.NetworkZones
	if err := json.Unmarshal(data, &zones); err != nil {
		t.Fatal(err)
	}
	udp := identity.Socket{Protocol: "udp", UID: uid, Inode: 42, NetNS: "n", Cookie: "c", Local: netip.MustParseAddrPort("192.0.2.1:12345"), Remote: netip.MustParseAddrPort("203.0.113.7:53")}
	shared := udp
	shared.Inode, shared.Cookie = 43, "shared"
	a := identity.ActivitySnapshot{
		Processes: map[string]identity.ActivityProcess{"a": {UID: uid}, "b": {UID: uid + 1}},
		Rows: []identity.ActivityRow{
			{Socket: udp, Owners: []string{"a"}},
			{Socket: identity.Socket{Protocol: "tcp", UID: uid, Remote: netip.MustParseAddrPort("10.2.3.4:443")}, Owners: []string{"a"}},
			{Socket: identity.Socket{Protocol: "tcp", UID: uid, State: 10}, Owners: []string{"a"}},
			{Socket: shared, Owners: []string{"a", "b"}},
		},
	}
	p := &publishedList{at: time.Now(), socketHints: socketFastPathHints{available: true}}
	for _, s := range []identity.Socket{udp, shared} {
		p.socketHints.grants = append(p.socketHints.grants, socketGrantHint{inode: s.Inode, uid: uid, netns: s.NetNS, cookie: s.Cookie, statsKnown: true})
	}
	e.listReads.published.Store(p)
	for _, peer := range []struct {
		apiUID   *uint32
		admin    bool
		wantRows int
	}{{&uid, false, 3}, {&uid, true, 4}, {nil, false, 4}} {
		e.APIUID = peer.apiUID
		for i, raw := range []identity.ActivitySnapshot{a, {}, {Rows: []identity.ActivityRow{}}} {
			expected := e.activityForPeer(ClassifyActivity(raw, zones), uid, peer.admin)
			expected = e.annotateSocketFastPath(ClassifyActivity(expected, zones))
			got := e.listActivity(p, raw, zones, uid, peer.admin)
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("changed projection for apiUID=%v admin=%t case=%d", peer.apiUID, peer.admin, i)
			}
			if i != 0 {
				continue
			}
			rows := got.Rows
			if len(rows) != peer.wantRows || rows[0].FastPath.Code != "grant_installed" {
				t.Fatalf("unexpected UDP projection for apiUID=%v admin=%t", peer.apiUID, peer.admin)
			}
			if len(rows) == 4 && rows[3].FastPath.Code != "conflicting_grant_identity" {
				t.Fatal("shared socket inherited a grant across UIDs")
			}
			for j, zone := range []string{"local", "internet"} {
				if scope := rows[j].NetworkScope; scope.Basis != "custom" || scope.Zone != zone {
					t.Fatalf("zone override lost: %+v", scope)
				}
			}
			if rows[2].NetworkScope.Zone != "" {
				t.Fatal("listener assigned a peer zone")
			}
		}
	}
}
