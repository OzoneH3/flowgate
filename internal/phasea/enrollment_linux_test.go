//go:build socketprototype && linux && cgo

package phasea

import (
	"errors"
	"slices"
	"testing"
)

func TestEthernetEnrollment(t *testing.T) {
	resolve := func(name string) (uint32, error) {
		switch name {
		case "wired0", "alias":
			return 23, nil
		case "wired1":
			return 42, nil
		case "missing":
			return 0, nil
		default:
			return 0, errors.New("unsupported")
		}
	}
	for _, bad := range []string{"", "wired0,", "wired0,wired1,alias", "wired0,wired0", ",wired0", "wired0,alias", "wired0,missing", "wired0,unsupported", "wired0, wired1", "wired0\n", "*"} {
		if _, links, err := enrollment(bad, resolve); err == nil || links != nil {
			t.Fatalf("accepted partial or invalid enrollment %q", bad)
		}
	}
	for _, tc := range []struct {
		selection string
		pair      [2]string
		count     int
	}{{"wired1", [2]string{"wired1", ""}, 1}, {"wired1,wired0", [2]string{"wired1", "wired0"}, 2}} {
		pair, links, err := enrollment(tc.selection, resolve)
		if err != nil || len(links) != tc.count || pair != tc.pair || links["wired1"] != 42 || links[""] != 0 {
			t.Fatal(tc, pair, links, err)
		}
	}
}

func TestJournalMatchesSelectedInterfaces(t *testing.T) {
	one, two := [2]string{"wired0"}, [2]string{"wired0", "wired1"}
	for _, pair := range [][2]string{one, two} {
		ids := map[string]int{}
		names := enrolledObjects(pair)
		if slices.Contains(names, "wire_second") != (pair == two) || !slices.Contains(names, "wire_first") {
			t.Fatal(names)
		}
		for i, name := range names {
			ids[name] = i + 1
			if _, link := linkKinds[name]; link {
				ids[name+"_program"] = 100 + i
			}
		}
		if !validInventory(pair, ids) || validInventory(one, ids) == validInventory(two, ids) {
			t.Fatal(ids)
		}
		for _, name := range []string{"send_gate", "release_gate_program", "reply_gate", "wire_first", "wire_first_program", "active", "recipients", "arrivals", "pending", "wires"} {
			previous := ids[name]
			delete(ids, name)
			ids["unknown"] = 1
			if previous <= 0 || validInventory(pair, ids) {
				t.Fatalf("missing %s", name)
			}
			delete(ids, "unknown")
			ids[name] = 0
			if validInventory(pair, ids) {
				t.Fatalf("zero %s", name)
			}
			ids[name] = previous
		}
		m := manifest{Generation: "0123456789abcdef", StateDir: "/run/sut", NetNS: "net:[7]", Object: "one", IDs: ids, Pair: pair}
		if !m.matches("/run/sut", "net:[7]", "one", pair) || m.matches("/run/other", "net:[7]", "one", pair) || m.matches("/run/sut", "net:[8]", "one", pair) || m.matches("/run/sut", "net:[7]", "two", pair) || m.matches("/run/sut", "net:[7]", "one", [2]string{"other", pair[1]}) {
			t.Fatal("mismatched recovery owner")
		}
		m.Generation = "0123456789abcdef!"
		if m.matches("/run/sut", "net:[7]", "one", pair) {
			t.Fatal("invalid generation")
		}
		ids["foreign"] = 42
		if validInventory(pair, ids) {
			t.Fatal("unexpected object accepted")
		}
	}
}
