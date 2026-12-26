package daemon

import (
	"net/netip"
	"testing"
	"time"
)

func TestPairedRememberPreviewsAfterDecision(t *testing.T) {
	for _, tc := range []struct {
		name            string
		uid             uint32
		admin, remember bool
	}{
		{"once", 1000, false, false},
		{"admin-once", 0, true, false},
		{"admin-remember", 0, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, f, a, now := fixture()
			e.Timeout = 30 * time.Second
			var first DecisionPreview
			for i := 0; i < 12; i++ {
				*now = now.Add(time.Second)
				f.Local = netip.AddrPortFrom(f.Local.Addr(), uint16(10000+i))
				a.Fingerprint = f.Local.String()
				v := e.Observe(f, "udp")
				for _, action := range []string{"allow", "block"} {
					p, err := e.PreviewDecision(e.Generation, v.ID, action, "application", "any", e.Zones.Revision, 1000, false)
					if err != nil {
						t.Fatalf("request %d %s preview: %v", i+1, action, err)
					}
					if i == 0 && action == "allow" {
						first = p
					}
				}
				action, want := "allow", "allowed"
				if i%2 != 0 {
					action, want = "block", "blocked"
				}
				if tc.remember {
					p, err := e.PreviewDecision(e.Generation, v.ID, action, "application", "any", e.Zones.Revision, tc.uid, tc.admin)
					if err != nil {
						t.Fatal(err)
					}
					d, _, replay, err := e.DecideReviewed(e.Generation, v.ID, action, p.Scope, "any", p.ZoneRevision, p.Token, tc.uid, tc.admin)
					if err != nil || replay || d.State != want {
						t.Fatal(d.State, replay, err)
					}
					if r, err := e.DecisionStatus(e.Generation, p.Token, tc.uid, tc.admin); err != nil || r.State != "committed" {
						t.Fatal("missing receipt", r.State, err)
					}
				} else {
					d, settled, err := e.DecideSettled(v.ID, action, "once", 0, tc.uid, tc.admin)
					if err != nil || d.State != want || len(settled) != 0 || len(e.rules) != 0 {
						t.Fatal(d.State, settled, err)
					}
				}
				// Read one token immediately. Leave the other reviews untouched to exercise quota recovery.
				if i == 0 {
					if r, err := e.DecisionStatus(e.Generation, first.Token, 1000, false); code(err) != "preview_missing" {
						t.Errorf("answered review still available: %q, %v", r.State, err)
					}
				}
			}
			if _, _, _, err := e.DecideReviewed(e.Generation, first.EventID, first.Action, first.Scope, "any", first.ZoneRevision, first.Token, 1000, false); code(err) != "stale_decision" {
				t.Fatal("obsolete review retained or applied", err)
			}
		})
	}
}

func TestRememberPreviewsAfterExternalSettlement(t *testing.T) {
	x := newQueueFixture(t)
	e, p := x.e, x.proc(42, "10", 1000)
	_, target := x.flow(t, p, "tcp", "10.0.0.1:40001", "192.0.2.1:443", "a")
	_, covered := x.flow(t, p, "tcp", "10.0.0.1:40002", "192.0.2.1:443", "b")
	_, unrelated := x.flow(t, p, "tcp", "10.0.0.1:40003", "192.0.2.2:443", "c")
	preview := func(v Event) DecisionPreview {
		t.Helper()
		pv, err := e.PreviewDecision(e.Generation, v.ID, "block", "application", "any", e.Zones.Revision, 1000, false)
		if err != nil {
			t.Fatal(err)
		}
		return pv
	}
	a, b, c := preview(target), preview(covered), preview(unrelated)
	admin, err := e.PreviewDecision(e.Generation, target.ID, "allow", "application", "any", e.Zones.Revision, 2000, true)
	if err != nil {
		t.Fatal(err)
	}
	commit := func(wantReplay bool) {
		t.Helper()
		_, rule, replay, settled, err := e.DecideReviewedSettled(e.Generation, target.ID, "allow", admin.Scope, "any", admin.ZoneRevision, admin.Token, 2000, true)
		if err != nil || replay != wantReplay || rule.ID != admin.Rule.ID || len(settled) != 1 || settled[0].ID != covered.ID || settled[0].State != "allowed" || len(e.rules) != 1 {
			t.Fatal(err, replay, rule.ID, settled, len(e.rules))
		}
	}
	commit(false)
	preview(unrelated) // Prune before admitting another review, without waiting for a list publication.
	for _, obsolete := range []DecisionPreview{a, b} {
		if e.decisionPreviews[obsolete.Token] != nil {
			t.Fatal("obsolete review survived settlement", obsolete.EventID)
		}
	}
	if receipt, err := e.DecisionStatus(e.Generation, c.Token, 1000, false); err != nil || receipt.State != "pending" {
		t.Fatal(receipt.State, err)
	}
	if _, err := e.DecisionStatus(e.Generation, admin.Token, 1000, false); code(err) != "forbidden" {
		t.Fatal("foreign receipt visible", err)
	}
	commit(true)
}

func TestRememberPreviewReplacedRequest(t *testing.T) {
	e, f, a, _ := fixture()
	first := e.Observe(f, "udp")
	old, err := e.PreviewDecision(e.Generation, first.ID, "allow", "application", "any", e.Zones.Revision, 1000, false)
	if err != nil {
		t.Fatal(err)
	}
	a.Fingerprint = "replacement"
	next := e.Observe(f, "udp")
	if next.ID == first.ID || next.State != "awaiting-decision" {
		t.Fatal("missing replacement request", next.State)
	}
	if err := e.listReads.publish(e); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.DecideReviewed(e.Generation, old.EventID, old.Action, old.Scope, "any", old.ZoneRevision, old.Token, 1000, false); code(err) != "stale_decision" {
		t.Fatal(err)
	}
	if _, _, _, err := e.DecideReviewed(e.Generation, old.EventID, old.Action, old.Scope, "any", old.ZoneRevision, old.Token, 0, true); code(err) != "preview_missing" {
		t.Fatal(err)
	}
	if e.decisionPreviews[old.Token] != nil {
		t.Fatal("obsolete review survived replacement")
	}
}

func TestRememberPreviewEndedMarkerBounds(t *testing.T) {
	e, _, _, now := fixture()
	until := now.Add(time.Second)
	for range maxRememberReviews + 1 {
		e.endReviewLocked(randomID(), &decisionPreview{UID: 1000, Until: until})
	}
	if len(e.endedReviews) != maxRememberReviews {
		t.Fatal(len(e.endedReviews))
	}
	e.pruneDecisionPreviews(until)
	if len(e.endedReviews) != 0 {
		t.Fatal("obsolete markers retained")
	}
}

func TestRememberPreviewExpiredRevalidationStatus(t *testing.T) {
	e, f, _, _ := fixture()
	v := e.Observe(f, "udp")
	p, err := e.PreviewDecision(e.Generation, v.ID, "allow", "application", "any", e.Zones.Revision, 1000, false)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.events[e.decisionPreviews[p.Token].eventKey].State = "expired"
	e.mu.Unlock()
	// Immediately after failed revalidation a client can still establish
	// that no commit occurred. List publication then retires the review.
	r, err := e.DecisionStatus(e.Generation, p.Token, 1000, false)
	if err != nil || r.State != "pending" || r.Decision != nil {
		t.Fatal(r.State, err)
	}
	if err := e.listReads.publish(e); err != nil {
		t.Fatal(err)
	}
	if _, err := e.DecisionStatus(e.Generation, p.Token, 1000, false); code(err) != "preview_missing" {
		t.Fatal(err)
	}
}
