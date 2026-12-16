package identity

import "testing"

func TestUDPFailureIsNotPermission(t *testing.T) {
	for _, tc := range []struct {
		a        Attribution
		cause    string
		observed bool
	}{
		{Attribution{}, "no_observation", false},
		{Attribution{diagnosticIssues: []string{"group_changed", "holder_census_incomplete"}}, "group_changed", false},
		{Attribution{diagnosticIssues: []string{"holder_census_incomplete", "holder_refresh_unverified"}}, "holder_refresh_unverified", false},
		{Attribution{diagnosticIssues: []string{"unexpected private path /data"}}, "other_holder_failure", false},
		{Attribution{udpReviewObserved: true, DescriptorReadFailure: &DescriptorReadFailure{}}, "descriptor_read_failed", false},
		{Attribution{udpReviewObserved: true, diagnosticIssues: []string{"fd_table_unreadable"}}, "none", true},
	} {
		if got := tc.a.UDPReviewFailure(); got != tc.cause || tc.a.UDPReviewObserved() != tc.observed {
			t.Fatal(got, tc.cause)
		}
	}
}
