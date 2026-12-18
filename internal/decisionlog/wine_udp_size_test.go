package decisionlog

import (
	"encoding/json"
	"flowgate/internal/identity"
	"strings"
	"testing"
)

func TestOptionalWineObservationYieldsToVerdict(t *testing.T) {
	r := Record{Kind: KindFinal, Attribution: &Attribution{Status: "unidentified"}, Decision: &Decision{Action: "block", Source: "attribution", MatchingRules: []string{"one"}}, Verdict: &Verdict{State: "drop_submitted"}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Attribution.Reason = strings.Repeat("x", MaxDocument-len(b)-2)
	r.Attribution.WineUDPCheck = &identity.WineUDPCheck{Stage: "initial_image_proof", Code: "revision_mismatch", ElapsedMS: 100}
	var log Log
	out := log.encode([]Record{r})
	if len(out) != 1 || r.Attribution.WineUDPCheck == nil || out[0].r.Attribution.WineUDPCheck != nil || len(out[0].r.Decision.MatchingRules) != 1 || out[0].r.Verdict.State != "drop_submitted" {
		t.Fatal("optional check displaced verdict or mutated original")
	}
	r.Attribution.Reason = "short"
	out = log.encode([]Record{r})
	if len(out) != 1 || out[0].r.Attribution.WineUDPCheck == nil {
		t.Fatal("missing bounded check")
	}
}
