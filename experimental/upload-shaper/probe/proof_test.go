package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flowgate/internal/identity"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
)

func TestProofWorkerBounds(t *testing.T) {
	for _, n := range []int{0, 129} {
		raw, _ := json.Marshal(make([]struct{}, n))
		var out bytes.Buffer
		if serveProof(strings.NewReader("prove "+hex.EncodeToString(raw)+"\n"), &out) == nil || out.Len() != 0 {
			t.Fatal(n, out.String())
		}
	}
}

func TestBatchInspectionIsScopedToOneProof(t *testing.T) {
	calls := 0
	read := func(pid int) (identity.Process, error) {
		calls++
		if pid == 2 {
			return identity.Process{}, io.ErrUnexpectedEOF
		}
		return identity.Process{PID: pid, Start: fmt.Sprint(calls)}, nil
	}
	one := batchInspector(read)
	a, _ := one(1)
	for range 64 {
		if b, err := one(1); err != nil || b.Start != a.Start {
			t.Fatal("lost batch snapshot")
		}
		if _, err := one(2); err != io.ErrUnexpectedEOF {
			t.Fatal("inspection failure lost")
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	b, err := batchInspector(read)(1)
	if err != nil || b.Start == a.Start || calls != 3 {
		t.Fatal("retained inspection across proofs")
	}
}

func TestNativeProofRejectsChangedEndpointPerRow(t *testing.T) {
	app := identity.Application{Key: "fixture", Kind: "native", Executable: "/client", Revision: "1"}
	p := identity.Process{PID: 7, ThreadGroup: 7, Application: app, Executable: app.Executable, ExecutableRevision: app.Revision}
	for _, proto := range []string{"udp", "tcp"} {
		f, err := identity.ParseFlow(proto, "outgoing", "192.0.2.1:12345", "192.0.2.2:53")
		if err != nil {
			t.Fatal(err)
		}
		f.NetNS = "test"
		exact := identity.Socket{Protocol: proto, Local: f.Local, Remote: f.Remote, NetNS: f.NetNS, Cookie: "0100000000000000"}
		other := exact
		other.Local = netip.MustParseAddrPort("192.0.2.1:23456")
		other.Cookie = "0200000000000000"
		g := f
		g.Local = other.Local
		row := func(s identity.Socket) identity.Attribution {
			return identity.Attribution{Status: "directly-associated", VisibilityComplete: true, Application: &app, Owners: []identity.Process{p}, Sockets: []identity.Socket{s}, Fingerprint: "same"}
		}
		for _, mutation := range []func(*identity.Socket){
			func(s *identity.Socket) { s.Local = netip.MustParseAddrPort("0.0.0.0:12345") },
			func(s *identity.Socket) { s.Remote = netip.MustParseAddrPort("0.0.0.0:0") },
			func(s *identity.Socket) { s.Remote = netip.MustParseAddrPort("192.0.2.3:53") },
			func(s *identity.Socket) { s.NetNS = "other" },
			func(s *identity.Socket) { s.Protocol = "other" },
		} {
			for _, at := range []int{1, 2, 3} {
				pass := 0
				got := proveBatch([]identity.Flow{f, g}, func([]identity.Flow) []identity.Attribution {
					pass++
					s := exact
					if pass&at != 0 {
						mutation(&s)
					}
					return []identity.Attribution{row(s), row(other)}
				}, func(int) (identity.Process, error) { return p, nil })
				if pass != 2 || len(got) != 2 {
					t.Fatal(pass, got)
				}
				if denied, ok := got[0].(map[string]string); !ok || denied["error"] == "" {
					t.Fatal("mismatched proof", proto, at, got)
				}
				if valid, ok := got[1].(map[string]any); !ok || valid["socket"] != other || valid["app"] != "0:fixture" {
					t.Fatal("lost unrelated proof", got)
				}
			}
		}
	}
}

func TestIteratorRequiresHandshakeAndMatchedLoader(t *testing.T) {
	for _, input := range []string{"", "start 0\n", "prove 00\n", "start 1\nprove 00\n"} {
		var out bytes.Buffer
		if err := serveIterator(strings.NewReader(input), &out); err == nil || out.Len() != 0 {
			t.Fatalf("unmatched worker accepted %q: %v %q", input, err, out.String())
		}
	}
}

func TestPackagedIteratorIsProbeSibling(t *testing.T) {
	if got := packagedIterator("/bundle/backend/probe"); got != "/bundle/backend/holder-iterator" {
		t.Fatal(got)
	}
}
