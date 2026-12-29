package daemon

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The test server and pidfd are real. Socket attribution comes from sessionCase.
func TestScopedTemporaryIPC(t *testing.T) {
	for _, subject := range []string{"process", "application"} {
		t.Run(subject, func(t *testing.T) {
			x := newSessionCase(t)
			first := x.Observe(x.flow(1), "udp")
			second := x.Observe(x.flow(2), "udp")
			type doc = map[string]any
			dir, err := os.MkdirTemp("../../.workspace/tmp", "fixed-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			ctl, ro := filepath.Join(dir, "c"), filepath.Join(dir, "r")
			for _, path := range []string{ctl, ro} {
				l, err := Serve(path, x.Engine, path == ro)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
			}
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
				if (r["error"] == nil) != ok {
					t.Fatalf("%v expected %v, got %v %v", q, ok, r["error_code"], r["error"])
				}
				return r
			}
			list := doc{"operation": "list", "version": 1}
			if v := call(ro, list, true); v["scoped_temporary_capability"] != nil || v["scoped_temporary_permissions"] != nil {
				t.Fatal("read-only capability")
			}
			inventory := func(n int) doc {
				t.Helper()
				r := call(ctl, list, true)
				if r["scoped_temporary_capability"] != "scoped-temporary-v1" || len(r["scoped_temporary_permissions"].([]any)) != n || len(r["scoped_temporary_durations"].([]any)) != 7 || len(r["process_sessions"].([]any))+len(r["process_leases"].([]any)) != 0 || r["rules"] != nil {
					t.Fatal("unexpected inventory", r["scoped_temporary_permissions"])
				}
				return r
			}
			for _, raw := range inventory(0)["events"].([]any) {
				if len(raw.(doc)["scoped_temporary"].(doc)["identities"].([]any)) != 2 {
					t.Fatal("missing temporary offer")
				}
			}
			m := doc{"identity": subject, "protocol": "current", "address": "current", "port": "current", "network": "current"}
			q := doc{"operation": "scoped-temporary-preview", "version": 1, "id": first.ID, "action": "block", "generation": x.Generation, "duration_seconds": 300, "temporary_match": m}
			call(ro, q, false)
			review := call(ctl, q, true)["scoped_temporary_preview"].(doc)
			p := review["permission"].(doc)
			if review["matching"] != float64(2) || p["expires_at"] != nil || p["remaining_ms"] != nil || p["lifetime"] != "fixed" || p["identity_scope"] != subject {
				t.Fatal(review)
			}
			q["operation"], q["preview_token"] = "scoped-temporary-confirm", review["token"]
			third := x.Observe(x.flow(3), "udp")
			m["address"] = "any"
			call(ctl, q, false)
			m["address"] = "current"
			r := call(ctl, q, true)
			committed := r["scoped_temporary_permission"].(doc)
			if committed["expires_at"] == nil || committed["description"] != p["description"] || committed["id"] != p["id"] || r["scoped_temporary_unsettled"] != nil {
				t.Fatal(committed)
			}
			expected := map[string]bool{first.ID: true, second.ID: true, third.ID: true}
			for _, raw := range r["settled"].([]any) {
				row := raw.(doc)
				id := row["id"].(string)
				if !expected[id] || row["state"] != "blocked" || row["rule"] != "session:"+p["id"].(string) {
					t.Fatal(row)
				}
				delete(expected, id)
			}
			if len(expected) != 0 {
				t.Fatal(expected)
			}
			call(ctl, q, false)
			if inventory(1)["scoped_temporary_permissions"].([]any)[0].(doc)["remaining_ms"].(float64) <= 0 {
				t.Fatal("no time remaining")
			}
			revoke := doc{"operation": "process-session-revoke", "version": 1, "generation": x.Generation, "id": p["id"]}
			call(ctl, revoke, false)
			revoke["operation"] = "scoped-temporary-revoke"
			if call(ctl, revoke, true)["revoked_session_id"] != p["id"] {
				t.Fatal("revoke")
			}
			call(ctl, revoke, false)
			if end := inventory(0)["scoped_temporary_ends"].([]any)[0].(doc); end["id"] != p["id"] || end["reason"] != "manual revocation" {
				t.Fatal(end)
			}
		})
	}
}
