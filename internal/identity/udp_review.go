package identity

// UDPReviewObserved is an in-memory receipt from socket discovery. It is
// never a permission, an application identity, or a JSON field. A reason
// code alone cannot prove that the observation stayed within its budgets.
func (a Attribution) UDPReviewObserved() bool {
	return a.udpReviewObserved && a.DescriptorReadFailure == nil
}

// An inaccessible table elsewhere in the machine can hide an application.
// Only the informed policy accepts that risk when restrictions are possible.
// An issue on a linked table, budget exhaustion or a failed inspection
// is a veto in both policies. Unknown error classes fail closed.
func reviewObservation(c HolderCensus, h holderIdentities, wanted map[string]bool) bool {
	visibility := false
	for _, code := range h.Issues {
		switch code {
		case "fd_table_unreadable":
			visibility = true
		case "holder_census_incomplete":
			// This summary code is not itself a cause.
		default:
			return false
		}
	}
	for socket := range wanted {
		if issue := h.SocketIssues[socket]; len(c.SocketIssues[socket]) > 0 || (issue != "" && issue != "holder_census_incomplete") {
			return false
		}
	}
	return h.Complete || (visibility && c.Inaccessible > 0 && c.Inaccessible == c.inaccessibleByPermission)
}

// UDPReviewFailure is a bounded diagnostic for the private daemon log.
// It confers no authority. Never emit a descriptor, socket, path or raw
// operating system error. ReasonCode describes attribution independently.
func (a Attribution) UDPReviewFailure() string {
	if a.DescriptorReadFailure != nil {
		return "descriptor_read_failed"
	}
	if a.UDPReviewObserved() {
		return "none"
	}
	fallback := "no_observation"
	for _, code := range a.diagnosticIssues {
		switch code {
		case "group_changed", "table_changed", "membership_changed", "descriptor_changed",
			"holder_inspection_changed", "runtime_worker_unverified", "holder_refresh_unverified",
			"time_limit", "task_limit", "descriptor_limit", "fd_limit", "descriptor_unreadable":
			return code
		case "holder_census_incomplete", "fd_table_unreadable", "census_incomplete":
			if fallback == "no_observation" {
				fallback = code
			}
		default:
			fallback = "other_holder_failure"
		}
	}
	return fallback
}
