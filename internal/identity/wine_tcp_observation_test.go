package identity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

type tableCommands struct{ bytes.Buffer }

func (*tableCommands) Close() error { return nil }

func TestFrozenTCPBookends(t *testing.T) {
	for _, prefix := range []string{"p1", "p2"} {
		t.Run(prefix, func(t *testing.T) {
			commands := &tableCommands{}
			w := &WineTable{prefix: prefix, input: commands, output: make(chan []byte, 8), version: "11.0", requiredSchema: 3}
			f := batchFlow("tcp", "192.0.2.10:40003", "203.0.113.9:53")
			g := batchFlow("tcp", "192.0.2.10:40003", "203.0.113.10:53")
			makeRow := func(f Flow, pid uint32) WindowsOwner {
				return WindowsOwner{Family: 4, PID: pid, Created: 1, Image: fmt.Sprintf("Z:\\app%d.exe", pid), Address: f.Local.Addr().String(), Port: f.Local.Port(), RemoteAddress: f.Remote.Addr().String(), RemotePort: f.Remote.Port(), State: 5}
			}
			queue := func(family int, rows ...WindowsOwner) {
				doc, e := json.Marshal(tableSnapshot{Complete: true, Family: family, Version: "11.0", Schema: 3, Rows: rows})
				if e != nil {
					t.Fatal(e)
				}
				w.output <- doc
			}
			a, b := makeRow(f, 1), makeRow(g, 2)
			queue(4, a, b)
			queue(4, a, makeRow(g, 3))
			queue(6)
			queue(4, b)
			var before, after wineTCPObservation
			check := func(o *wineTCPObservation, flow Flow, pid uint32) {
				_, rows, e := w.snapshotGroupRows(flow, 4, o)
				if e != nil || len(rows) != 1 || rows[0].PID != pid {
					t.Fatalf("rows %v %v", rows, e)
				}
			}
			check(&before, f, 1)
			check(&before, g, 2)
			check(&after, f, 1)
			check(&after, g, 3)
			if s, e := after.observe(w, "tcp", 6); e != nil || s.Family != 6 {
				t.Fatal("family", e)
			}
			after.began[0] = time.Now().Add(-wineDispatchTTL)
			check(&after, g, 2)
			w.lost.Store(true)
			if _, err := after.observe(w, "tcp", 4); err == nil {
				t.Fatal("reused evidence after observer loss")
			}
			if commands.String() != "t4\nt4\nt6\nt4\n" {
				t.Fatal(commands.String())
			}
		})
	}
}
