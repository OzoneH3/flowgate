package identity

import (
	"encoding/hex"
	"errors"
	"os"
	"time"
)

// WineUDPCheck describes one restricted-descriptor observation. It carries
// no identity or permission. No filenames, descriptor numbers, process IDs,
// account names or untrusted helper output belong in these fields.
type WineUDPCheck struct {
	Stage        string `json:"stage"`
	Code         string `json:"code"`
	ElapsedMS    uint32 `json:"elapsed_ms"`
	BrokerSHA256 string `json:"broker_sha256,omitempty"`
}

type udpCheckCode string

const (
	udpOK                udpCheckCode = ""
	udpVerified          udpCheckCode = "verified"
	udpMissing           udpCheckCode = "evidence_missing"
	udpDenied            udpCheckCode = "evidence_inaccessible"
	udpUnavailable       udpCheckCode = "evidence_unavailable"
	udpTimeLimit         udpCheckCode = "time_limit"
	udpScanLimit         udpCheckCode = "scan_limit"
	udpProcessChanged    udpCheckCode = "process_changed"
	udpIdentityChanged   udpCheckCode = "identity_changed"
	udpTaskUnverified    udpCheckCode = "task_identity_unverified"
	udpHolderChanged     udpCheckCode = "holder_changed"
	udpSocketChanged     udpCheckCode = "socket_changed"
	udpImageMismatch     udpCheckCode = "image_mismatch"
	udpSectionMismatch   udpCheckCode = "image_section_mismatch"
	udpRevisionMismatch  udpCheckCode = "revision_mismatch"
	udpFileTimeCutoff    udpCheckCode = "file_time_at_or_after_cutoff"
	udpBrokerFileMissing udpCheckCode = "broker_image_missing"
	udpUnsupportedSchema udpCheckCode = "process_schema_unsupported"
	udpUnsupportedBuild  udpCheckCode = "process_build_unsupported"
	udpNoIterator        udpCheckCode = "iterator_unavailable"
	udpContractMismatch  udpCheckCode = "process_contract_mismatch"
	udpObserverLost      udpCheckCode = "observer_unavailable"
	udpAmbiguous         udpCheckCode = "multiple_candidates"
)

func udpIOFailure(err error) udpCheckCode {
	switch {
	case errors.Is(err, os.ErrPermission):
		return udpDenied
	case errors.Is(err, os.ErrNotExist):
		return udpMissing
	case errors.Is(err, errWineCensusDeadline):
		return udpTimeLimit
	case errors.Is(err, errWineCensusContract), errors.Is(err, errWineCapability):
		return udpContractMismatch
	case errors.Is(err, errWineLifetime):
		return udpObserverLost
	default:
		return udpUnavailable
	}
}

// Only known, machine-generated issue codes enter the diagnostic. Never
// concatenate issue lists or expose paths from an error.
func udpHolderIssue(issues ...string) udpCheckCode {
	for _, issue := range issues {
		switch issue {
		case "time_limit":
			return udpTimeLimit
		case "task_limit", "group_limit", "class_limit", "fd_limit", "holder_limit":
			return udpScanLimit
		case "membership_changed", "group_changed", "table_changed", "descriptor_changed", "client membership", "holder_appeared", "holder_inspection_changed", "client topology":
			return udpHolderChanged
		case "client identity changed":
			return udpIdentityChanged
		case "initial task identity", "final task identity", "runtime_worker_unverified":
			return udpTaskUnverified
		case "holder_identity_ambiguous":
			return udpAmbiguous
		case "missing client", "client group missing":
			return udpMissing
		case "socket changed":
			return udpSocketChanged
		case "descriptor_unreadable", "fd_table_unreadable", "table_unreadable", "task_unreadable", "task_list_unreadable", "group_unreadable", "group_list_unreadable":
			return udpDenied
		}
	}
	return udpUnavailable
}

// Publish only an upper-bound time bucket. Keep the 200 ms scan and two
// second query boundaries distinguishable and saturate at one minute.
func udpElapsedMS(d time.Duration) uint32 {
	for _, ms := range [...]uint32{1, 5, 10, 20, 50, 100, 150, 200, 250, 500, 1000, 2000, 4000, 8000, 16000, 30000} {
		if d <= time.Duration(ms)*time.Millisecond {
			return ms
		}
	}
	return 60000
}

func (w *WineTable) udpCheck(stage string, code udpCheckCode, start time.Time) *WineUDPCheck {
	c := &WineUDPCheck{Stage: stage, Code: string(code), ElapsedMS: udpElapsedMS(time.Since(start))}
	if w.session != nil && len(w.session.Build) == 64 {
		if _, err := hex.DecodeString(w.session.Build); err == nil {
			c.BrokerSHA256 = w.session.Build
		}
	}
	return c
}
