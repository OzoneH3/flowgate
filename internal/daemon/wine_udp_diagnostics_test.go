package daemon

import (
	"testing"
	"time"

	"flowgate/internal/identity"
)

func TestWineUDPDiagnosticIsDetachedFromPermission(t *testing.T) {
	e := &Engine{Now: time.Now}
	check := identity.WineUDPCheck{Stage: "initial_image_proof", Code: "revision_mismatch", ElapsedMS: 50}
	v := Event{Flow: identity.Flow{Protocol: "udp", Direction: "outgoing"}, Attribution: identity.Attribution{Status: "unidentified", WineUDPCheck: &check}}
	log := e.baseRecord(&v, "decision")
	snap := snapshotConnectionPolicy(v.Attribution)
	check.Stage = "complete"
	check.Code = "verified"
	if log.Attribution.WineUDPCheck == nil || log.Attribution.WineUDPCheck.Code != "revision_mismatch" || snap.WineUDPCheck == nil || snap.WineUDPCheck.Code != "revision_mismatch" {
		t.Fatal("a later observation changed an earlier diagnostic")
	}
	if snap.Application != nil || snap.Principal() != nil || snap.ReportedWine != nil || v.Attribution.Principal() != nil || log.Application != nil || log.PrincipalUID != nil || log.Delivery != "not_observed" {
		t.Fatal("diagnostics supplied identity or delivery")
	}
}
