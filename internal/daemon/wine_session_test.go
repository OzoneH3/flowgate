package daemon

import (
	"encoding/json"
	"strings"
	"testing"

	"flowgate/internal/identity"
)

func TestWineSessionContract(t *testing.T) {
	for _, action := range []string{"allow", "block"} {
		x := newSessionCase(t)
		v := x.Observe(x.flow(1), "udp")
		q := x.preview(t, v, action, "any", "current")
		q.Operation = wineConfirm
		raw, _ := json.Marshal(q)
		if !validSessionDocument(raw, q) {
			t.Fatal("valid document refused", string(raw))
		}
		if _, _, err := x.confirmSession(q, x.p.UID, x.administrator(x.p.UID)); err == nil {
			t.Fatal("native token used as a wine token")
		}
		x.WineProcessSessions = true
		if _, _, err := x.confirmSession(q, x.p.UID, x.administrator(x.p.UID)); err == nil {
			t.Fatal("native token crossed capability")
		}
		q.Operation = winePreview
		if validSessionDocument(raw, q) {
			t.Fatal("preview accepted token")
		}
		q.PreviewToken = ""
		raw, _ = json.Marshal(q)
		if !validSessionDocument(raw, q) {
			t.Fatal("valid preview refused")
		}
		if _, err := x.previewSession(q, x.p.UID, x.administrator(x.p.UID)); err == nil {
			t.Fatal("native flow offered as Wine")
		}
		for _, field := range []string{"windows_pid", "wine_execution", "broker_pid", "generation_override"} {
			bad := strings.TrimSuffix(string(raw), "}") + `,"` + field + `":22}`
			if validSessionDocument([]byte(bad), q) {
				t.Fatal("accepted injected identity", field)
			}
		}
	}
}

func TestWineSessionPublishedIdentityNeverAuthorizes(t *testing.T) {
	x := newSessionCase(t)
	v := x.Observe(x.flow(1), "udp")
	w := identity.WineExecution{WindowsPID: 40, CreationTime: "42", LinuxPID: 9, BrokerPID: 7}
	v.WineExecution = &w
	v.Attribution.Status = "corroborated-runtime-table"
	v.Attribution.Table = &identity.TableEvidence{BrokerPID: w.BrokerPID, Owners: []identity.WindowsOwner{{PID: 40, Created: 42}}}
	for _, proto := range []string{"tcp", "udp"} {
		v.Flow.Protocol = proto
		if proto == "udp" {
			v.Attribution.Owners = append(v.Attribution.Owners, x.p)
		}
		o, ok := offerWineSession(&v)
		if !ok || o.why == "" || sessionUnavailable(&v) == "" {
			t.Fatal("table gave authority", proto)
		}
	}
	sessions := []ProcessSession{{ID: "wine", WineExecution: &w}, {ID: "linux"}}
	r := Response{Events: []Event{{ID: "ok", State: "awaiting-decision"}, {ID: "no", State: "awaiting-decision"}}, Sessions: &sessions}
	r.presentWineSessions(&publishedList{wineOffers: map[string]wineOffer{"ok": {execution: w}, "no": {why: "shared"}}})
	if len(*r.Sessions) != 1 || (*r.Sessions)[0].ID != "linux" || len(*r.WineSessions) != 1 || (*r.WineSessions)[0].ID != "wine" ||
		r.Events[0].ProcessSession != "" || r.Events[0].WineProcessSession != "process" || *r.Events[0].WineExecution != w || r.Events[1].WineProcessSessionReason != "shared" || r.Events[1].WineExecution != nil {
		t.Fatal("capability projection", r)
	}
}

func TestWineSessionOfferGate(t *testing.T) {
	for _, valid := range []bool{false, true} {
		why := "provider unavailable"
		if valid {
			why = ""
		}
		s := []ProcessSession{}
		r := Response{Sessions: &s, Events: []Event{{ID: "event", State: "awaiting-decision"}}}
		r.presentWineSessions(&publishedList{wineOffers: map[string]wineOffer{"event": {why: why, execution: identity.WineExecution{WindowsPID: 32}}}})
		if (r.WineSessionCapability == WineProcessSessionCapability) != valid {
			t.Fatal("availability mismatch")
		}
	}
	var s []ProcessSession
	r := Response{Sessions: &s}
	r.presentWineSessions(&publishedList{})
	if r.WineSessionCapability != "" {
		t.Fatal("unobserved provider offered")
	}
}

func TestWineSessionEndProjection(t *testing.T) {
	x := newSessionCase(t)
	l := &processLease{UID: 121, session: &sessionBinding{}}
	x.noteWineEndLocked(l, "ignored")
	if len(x.wineRetirements) > 0 {
		t.Fatal("native history")
	}
	l.session.view.WineExecution = &identity.WineExecution{WindowsPID: 32}
	l.ID = "first"
	x.noteWineEndLocked(l, "old")
	l.ID = "later"
	for range maxSessionsPerUser {
		x.noteWineEndLocked(l, "manual revocation")
	}
	if len(x.wineRetirements) != maxSessionsPerUser || x.wineRetirements[0].ID != "later" {
		t.Fatal("unbounded history")
	}
	data, err := json.Marshal(ListSnapshot{WineRetirements: x.wineRetirements})
	if err != nil {
		t.Fatal(err)
	}
	p := publishedList{data: data}
	for _, uid := range []uint32{120, 121} {
		row, err := p.read(uid, false, x.Now())
		if err != nil || (len(row.WineRetirements) > 0) != (uid == 121) {
			t.Fatal("retirement visibility", uid, err)
		}
	}
}
