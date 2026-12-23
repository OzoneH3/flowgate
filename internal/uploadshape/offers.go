package uploadshape

import "time"

// A census can publish a native socket while an identical nomination waits
// in the channel. Skip only a redundant command, never a proof for a new
// binding. The worker's immutable sample is the same one used for bound.
// Leave the original group intact so all pending entries are cleared.
func (m *Manager) filterPublished(group []hint, version uint64, bound map[string]bool) []hint {
	var filtered []hint
	for i, h := range group {
		if bound[h.cookie] && h.nominated == version && h.wine == nil && h.flow.Protocol == "tcp" && m.alreadyPublished(h, version) {
			if filtered == nil {
				filtered = make([]hint, i, len(group))
				copy(filtered, group[:i])
			}
			continue
		}
		if filtered != nil {
			filtered = append(filtered, h)
		}
	}
	if filtered != nil {
		return filtered
	}
	return group
}

func (m *Manager) alreadyPublished(h hint, version uint64) bool {
	m.mu.Lock()
	k, start, until := m.snap.Kernel, m.sampleStart, m.snap.VerifiedUntil
	current := !m.closed && m.cfg.Enabled && m.snap.Version == version && m.snap.AppliedVersion == version && m.snap.Status == "Partial"
	cfg := m.cfg
	m.mu.Unlock()
	now := time.Now()
	if !current || k == nil || k.Fault != "" || k.Covered == 0 || until.Sub(now) < time.Second || start.IsZero() || zoned(cfg) {
		return false
	}
	if _, label := verificationView(k, start, now); label != "fresh" {
		return false
	}
	for _, c := range cfg.Caps {
		if c.key() != h.app {
			continue
		}
		up := c.BitsPerSecond != 0 || c.TrafficPriority != "" && cfg.UploadBudget != 0
		down := c.DownloadBitsPerSecond != 0 || c.TrafficPriority != "" && cfg.DownloadBudget != 0
		if !up && !down {
			return false
		}
		for _, b := range k.Bindings {
			if b.Cookie != h.cookie {
				continue
			}
			f, ok := bindingFlow(b)
			return ok && !b.Wine && b.Covered && b.App == h.app && b.Protocol == h.flow.Protocol &&
				f.Local == h.flow.Local && f.Remote == h.flow.Remote && f.NetNS == h.flow.NetNS &&
				(!up || b.UploadClass) && (!down || b.Download && b.DownloadClass)
		}
		break
	}
	return false
}
