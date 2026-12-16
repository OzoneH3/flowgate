package identity

import (
	"encoding/json"
	"testing"
)

func TestM2ObservationIntegrity(t *testing.T) {
	wanted := map[string]bool{"chosen": true}
	for _, x := range []struct {
		name string
		h    holderIdentities
		ok   bool
	}{
		{"normal", holderIdentities{Complete: true}, true},
		{"unexplained", holderIdentities{}, false},
		{"hidden", holderIdentities{Issues: []string{"fd_table_unreadable", "holder_census_incomplete"}}, true},
		{"linked", holderIdentities{Issues: []string{"fd_table_unreadable"}, SocketIssues: map[string]string{"chosen": "fd_table_unreadable"}}, false},
		{"over-budget", holderIdentities{Issues: []string{"fd_table_unreadable", "fd_limit"}}, false},
		{"unknown", holderIdentities{Issues: []string{"other"}}, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			if reviewObservation(HolderCensus{Inaccessible: 1, inaccessibleByPermission: 1}, x.h, wanted) != x.ok {
				t.Fatal(x)
			}
		})
	}
	if reviewObservation(HolderCensus{Inaccessible: 1}, holderIdentities{Issues: []string{"fd_table_unreadable"}}, wanted) {
		t.Fatal("unclassified I/O failure")
	}
	a := Attribution{udpReviewObserved: true}
	if !a.UDPReviewObserved() {
		t.Fatal("missing local receipt")
	}
	buf, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var b Attribution
	if json.Unmarshal(buf, &b) != nil || b.UDPReviewObserved() {
		t.Fatal("imported receipt")
	}
	a.DescriptorReadFailure = &DescriptorReadFailure{}
	if a.UDPReviewObserved() {
		t.Fatal("descriptor error")
	}
}
