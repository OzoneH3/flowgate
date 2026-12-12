package identity

import (
	"path/filepath"
	"time"
)

// CheckedHolder is one currently observed native descriptor, not a census of
// all holders. There is intentionally no application key or rule witness.
type CheckedHolder struct {
	PID        int    `json:"pid"`
	Start      string `json:"start_ticks"`
	UID        uint32 `json:"uid"`
	Executable string `json:"executable"`
	Revision   string `json:"revision"`
}

// A single close can withdraw an entire process's table at the census recheck.
// The original table is useful for locating the surviving FDs, never evidence
// that those FDs still belong to the same process. Re-read the leader's own
// links around a new kernel socket dump and bookend its identity. Do not repair
// Owners, completeness, traffic attribution or policy from these observations.
func (c *ActivityCollector) recheckNativeDescriptors(rows []ActivityRow, wanted map[string][]int, census HolderCensus, result holderIdentities, dump func(int) ([]Socket, error)) {
	const maxRows, maxLeaders = 128, 8
	deadline := time.Now().Add(50 * time.Millisecond)
	late := func() bool { return census.src.late() || time.Now().After(deadline) }
	only := make(map[string]Holder)
	for _, h := range census.Holders {
		if result.SocketIssues[h.Socket] != "descriptor_changed" {
			continue
		}
		if _, seen := only[h.Socket]; seen {
			only[h.Socket] = Holder{} // two candidate tables, even in one process
		} else {
			only[h.Socket] = h
		}
	}
	type candidate struct {
		index int
		h     Holder
	}
	groups := make(map[int][]candidate)
	count := 0
	for socket, h := range only {
		if !h.Proven || h.LeaderExited || h.TGID <= 0 || h.GroupStart == "" || len(wanted[socket]) != 1 ||
			len(census.SocketIssues[socket]) != 0 || census.src.readFailures[socket] != nil {
			continue
		}
		rep, ok := holderRep(h)
		if late() {
			return
		}
		if !ok || rep != h.TGID {
			continue
		}
		i := wanted[socket][0]
		row := &rows[i]
		s := row.Socket
		p := c.cache[rep].process
		if len(row.Owners) != 0 || s.Inode == 0 || ConnectionKey(s) == "" ||
			p.PID != rep || p.ThreadGroup != rep || p.Start != h.GroupStart || p.BootID == "" ||
			p.UID != s.UID || p.NetNS != s.NetNS || !exactNativeHolder(p) || !filepath.IsAbs(p.Executable) ||
			p.Application.Key != ApplicationKey(p.UID, p.Application) || !activityDescriptorMatches(h.FDPath, s.Inode) {
			continue
		}
		groups[rep] = append(groups[rep], candidate{i, h})
		count++
		if count == maxRows || len(groups) > maxLeaders {
			break
		}
	}
	if count == 0 || len(groups) > maxLeaders || late() {
		return
	}
	// Recheck actual leader metadata before and after the dump. A cached
	// process alone cannot identify an executable after exec or PID reuse.
	verify := func(pid int) bool {
		p := c.cache[pid].process
		fresh, err := Inspect(pid)
		return err == nil && fresh.Executable == p.Executable && sameHolderMetadata(p, fresh)
	}
	for pid := range groups {
		if late() {
			return
		}
		if !verify(pid) {
			delete(groups, pid)
		}
	}
	if len(groups) == 0 || late() {
		return
	}
	current, err := dump(2048)
	if err != nil || late() {
		return
	}
	byInode := make(map[uint32]Socket)
	for _, s := range current {
		if s.Inode == 0 {
			continue
		}
		if _, duplicate := byInode[s.Inode]; duplicate {
			byInode[s.Inode] = Socket{}
		} else {
			byInode[s.Inode] = s
		}
	}
	for pid, group := range groups {
		good := group[:0]
		for _, x := range group {
			s := rows[x.index].Socket
			now := byInode[s.Inode]
			if now.Cookie == s.Cookie && now.NetNS == s.NetNS && now.UID == s.UID && now.Local == s.Local &&
				now.Remote == s.Remote && now.Family == s.Family && now.Protocol == s.Protocol &&
				now.State == s.State && now.Interface == s.Interface && activityDescriptorMatches(x.h.FDPath, s.Inode) {
				good = append(good, x)
			}
		}
		if len(good) == 0 || late() || !verify(pid) || late() {
			continue
		}
		p := c.cache[pid].process
		for _, x := range good {
			rows[x.index].CheckedHolder = &CheckedHolder{pid, p.Start, p.UID, p.Executable, p.ExecutableRevision}
		}
	}
}
