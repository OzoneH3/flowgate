package tui

import (
	"flowgate/internal/identity"
	"testing"
	"time"
)

func TestWineTrafficWithoutFirewallInventory(t *testing.T) {
	now := time.Now()
	m := model{access: access{canShape: true, caps: []string{"experimental-native-upload-v1", "experimental-native-download-v1", "experimental-zone-shaping-v1", "experimental-traffic-priority-v1", "saved-shaping-settings-v1", "experimental-wine-tcp-shaping-v1", "wine-shaping-targets-v1"}}}
	m.limits = limitView{version: 1, sampled: now, byApp: map[limitKey]*appLimits{}, support: limitSupport{wine: true}}
	a := identity.ActivitySnapshot{Processes: map[string]identity.ActivityProcess{}}
	for _, prefix := range []string{"/one", "/two"} {
		for _, exe := range []string{"/alpha.exe", "/beta.exe"} {
			app := identity.Application{Executable: exe, Kind: "wine", Revision: "v1", Prefix: prefix}
			app.Key = identity.ApplicationKey(1000, app)
			a.Processes[app.Key] = identity.ActivityProcess{Application: app, UID: 1000, Start: "10", PID: 10 + len(a.Processes), WineShapingIdentity: true}
		}
	}
	rows := m.meter.apps(&a)
	if len(rows) != 4 {
		t.Fatal(len(rows))
	}
	for _, r := range rows {
		if !m.shapingTarget(r, now) || r.target.RowID != "" || r.sockets != 0 {
			t.Fatal("preferences and permission authority confused")
		}
		if l, _ := m.limits.lookup(&r, now); l == nil {
			t.Fatal("no limits")
		}
		r.app.Prefix += "/bad"
		if m.shapingTarget(r, now) {
			t.Fatal("prefix changed")
		}
	}
	m.caps = m.caps[:len(m.caps)-1]
	if m.shapingTarget(rows[0], now) {
		t.Fatal("old daemon trusted")
	}
}
