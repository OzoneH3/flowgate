package identity

import (
	"net/netip"
	"testing"
)

func TestCandidateRecheckConflict(t *testing.T) {
	s := batchSockets()[2]
	yes := true
	for name, change := range map[string]func(*Socket){
		"wildcard":   func(x *Socket) { x.Local = netip.MustParseAddrPort("0.0.0.0:40003") },
		"disconnect": func(x *Socket) { x.Remote = netip.MustParseAddrPort("0.0.0.0:0") },
		"device":     func(x *Socket) { x.Interface++ },
		"user":       func(x *Socket) { x.UID++ },
		"family":     func(x *Socket) { x.Family++ },
		"v6only":     func(x *Socket) { x.V6Only = &yes },
		"state":      func(x *Socket) { x.State++ },
		"full":       func(x *Socket) { x.diagFull = true },
	} {
		t.Run(name, func(t *testing.T) {
			x := s
			change(&x)
			a := Attribution{Status: "unidentified", Sockets: []Socket{s}, udpReviewObserved: true}
			finalizeAttribution(&a, nil, 0, false, []Socket{x}, a.Sockets, []Socket{x})
			if a.VisibilityComplete || a.Application != nil || a.UDPReviewObserved() || a.ReasonCode != ReasonSocketCensusUnavailable {
				t.Fatalf("binding change accepted: %+v", a)
			}
		})
	}
}

func TestCandidateRecheckDuplicates(t *testing.T) {
	s := batchSockets()[2]
	for _, field := range []string{"inode", "cookie", "both"} {
		x := s
		if field == "inode" {
			x.Cookie = "0000000000000005"
		}
		if field == "cookie" {
			x.Inode++
		}
		for _, pair := range [][2][]Socket{{{s, x}, {s}}, {{s}, {s, x}}, {{s, x}, {x, s}}} {
			for _, rows := range pair {
				_, err := candidateDump(func() ([]Socket, error) { return rows, nil })
				if (err != nil) != (len(rows) == 2) {
					t.Fatalf("%s repeat detection: %v", field, err)
				}
			}
		}
	}
}

func TestCandidateRecheckEquivalence(t *testing.T) {
	a, b := batchSockets()[2], batchSockets()[3]
	v, w := false, false
	a.V6Only = &v
	x := a
	x.V6Only = &w
	x.Counters = &TCPBytes{}
	for _, pair := range [][2][]Socket{{{a}, {x}}, {{a, b}, {b, x}}} {
		if !sameBindings(pair[0], pair[1]) {
			t.Fatal("equivalent rows rejected")
		}
	}
	if sameBindings([]Socket{a}, []Socket{b}) || bindingConflict([]Socket{a}, []Socket{b}) {
		t.Fatal("ordinary turnover misclassified")
	}
}

func TestCandidateRecheckSingleAndBatch(t *testing.T) {
	batchHolderModel(t)
	saved := socketDumps
	t.Cleanup(func() { socketDumps = saved })
	s := batchSockets()[3]
	f := batchFlow("udp", s.Local.String(), "203.0.113.1:53")
	other := s
	other.Remote = netip.MustParseAddrPort("198.51.100.1:53")
	peer := s
	peer.Inode++
	peer.Cookie = "0000000000000005"
	replacement := peer
	replacement.Inode = s.Inode
	zero := s
	zero.Inode = 0
	for _, tc := range []struct {
		name        string
		first, last []Socket
		reason      string
	}{
		{"duplicate-before", []Socket{s, s}, []Socket{s}, ReasonSocketCensusUnavailable},
		{"duplicate-after", []Socket{s}, []Socket{s, s}, ReasonSocketCensusUnavailable},
		{"duplicate-both", []Socket{s, s}, []Socket{s, s}, ReasonSocketCensusUnavailable},
		{"repeated-cookie-zero-inode", []Socket{zero, zero}, []Socket{s}, ReasonSocketCensusUnavailable},
		{"connect-away", []Socket{s}, []Socket{other}, ReasonSocketCensusUnavailable},
		{"new-match", []Socket{peer, other}, []Socket{s, peer}, ReasonSocketCensusUnavailable},
		{"shared", []Socket{s, peer}, []Socket{peer, s}, ReasonMultipleCandidates},
		{"gone", []Socket{s}, nil, ReasonSocketChanged},
		{"replacement", []Socket{s}, []Socket{replacement}, ReasonSocketChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, batch := range []bool{false, true} {
				calls := 0
				dump := func() ([]Socket, error) {
					calls++
					if calls == 1 {
						return tc.first, nil
					}
					return tc.last, nil
				}
				var a Attribution
				if batch {
					a = resolveGroup([]Flow{f}, MaxResolveBatch, dump)[0]
				} else {
					socketDumps.udpPort = func(uint16) ([]Socket, error) { return dump() }
					a = resolveOne(f)
				}
				if a.ReasonCode != tc.reason || a.Application != nil || a.FreshConnectionProof() {
					t.Fatalf("batch=%v got %+v", batch, a)
				}
				if tc.reason == ReasonSocketCensusUnavailable && (a.UDPReviewObserved() || a.VisibilityComplete || a.Fingerprint != "") {
					t.Fatalf("batch=%v retained evidence: %+v", batch, a)
				}
			}
		})
	}
}

func TestCandidateRecheckOpeningAndUnrelatedRepeat(t *testing.T) {
	batchHolderModel(t)
	a, b := batchSockets()[0], batchSockets()[1]
	f := batchFlow("tcp", a.Local.String(), a.Remote.String())
	for _, opening := range []bool{false, true} {
		for _, tc := range []string{"state", "child", "timewait", "unrelated"} {
			x := a
			second := []Socket{a}
			switch tc {
			case "state":
				second[0].State = 8
			case "child":
				x.Inode = 0
				x.State = 3
				second = append(second, x)
			case "timewait":
				x.Inode = 0
				x.State = 6
				second = append(second, x)
			case "unrelated":
				second = append(second, b, b)
			}
			calls := 0
			dump := func() ([]Socket, error) {
				calls++
				if calls == 1 {
					return []Socket{a, b}, nil
				}
				return second, nil
			}
			out := observeGroup([]Flow{f, f}, MaxResolveBatch, dump, opening)
			for _, r := range out {
				if r.ReasonCode != ReasonSocketCensusUnavailable || r.Application != nil || r.VisibilityComplete || r.UDPReviewObserved() {
					t.Fatalf("%v %s: %+v", opening, tc, r)
				}
			}
		}
	}
}

func TestCandidateRecheckUnknownGeneration(t *testing.T) {
	a := batchSockets()[2]
	for _, c := range []string{"", "ffffffffffffffff", "0000000000000000"} {
		a.Cookie = c
		b := a
		b.Inode++
		if repeatedSocket([]Socket{a, b}) || !bindingConflict([]Socket{a}, []Socket{a, b}) {
			t.Fatalf("unusable cookie %q", c)
		}
	}
}
