package identity

import "strconv"

const inventoryConflict = "holder_inventory_conflict"

// Veto only. A complete /proc scan must account for every matching TID and
// inode that the accompanying task_file stream already showed. A row is
// insufficient to identify a holder, even when both its numbers agree.
// No generation, association, visibility or permission is inferred here.
// Keep one bit per target per TID for this pass only. A task may hold
// several targets or several copies of one descriptor.
type inventoryMatches struct {
	tasks    map[int]uint8
	limit    int
	overflow bool
}

func (m *inventoryMatches) note(tid, index int) {
	if m.overflow {
		return
	}
	if tid <= 0 || index < 0 || index >= 8 || (len(m.tasks) >= m.limit && m.tasks[tid] == 0) {
		m.overflow = true
		return
	}
	if m.tasks == nil {
		m.tasks = make(map[int]uint8)
	}
	m.tasks[tid] |= 1 << index
}

// Consume after the initial scan or compare directly with the original
// holder set on recheck. Neither fallback nor a topology-only retry may
// erase a contradiction, including a match preceding a stream failure.
func (m *inventoryMatches) conflict(targets []uint64, holders []Holder) bool {
	if m.overflow {
		return true
	}
	if len(m.tasks) == 0 {
		return false
	}
	for i, inode := range targets {
		key := "socket:[" + strconv.FormatUint(inode, 10) + "]"
		for _, h := range holders {
			if h.Socket != key {
				continue
			}
			for _, member := range h.Members {
				if mask := m.tasks[member.TID]; mask != 0 {
					mask &^= 1 << i
					if mask == 0 {
						delete(m.tasks, member.TID)
					} else {
						m.tasks[member.TID] = mask
					}
				}
			}
		}
	}
	return len(m.tasks) > 0
}
