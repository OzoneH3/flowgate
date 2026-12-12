package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func activityLeaderExited(base string) bool {
	stat := string(readBound(base+"/stat", 8192))
	i := strings.LastIndex(stat, ") ")
	return i >= 0 && strings.HasPrefix(stat[i+2:], "Z ")
}

// Two accounts can hold the same socket across a privilege transition. Report
// their common native image only when all visible holders independently match
// the same executable file in the same namespaces. Do not copy any account's
// application identity, rule key, icon or claim of exclusive ownership.
func sharedNativeExecutable(row ActivityRow, processes map[string]ActivityProcess) string {
	if row.OwnershipCategory != "shared" || len(row.Owners) < 2 || len(row.Owners) > 32 || row.Socket.Inode == 0 || ConnectionKey(row.Socket) == "" {
		return ""
	}
	var first ActivityProcess
	multipleUsers := false
	for i, id := range row.Owners {
		p, ok := processes[id]
		a := p.Application
		if !ok || p.PID <= 0 || p.Start == "" || id != fmt.Sprintf("%d:%s", p.PID, p.Start) ||
			p.NetNS == "" || p.NetNS != row.Socket.NetNS || p.MountNS == "" || p.BootID == "" || p.PIDNS == "" ||
			a.Kind != "native" || !LiveRuleable(a) || a.Key != ApplicationKey(p.UID, a) ||
			!filepath.IsAbs(p.Executable) || p.Executable != a.Executable || p.ExecutableRevision != a.Revision {
			return ""
		}
		if i == 0 {
			first = p
		} else if first.Executable != p.Executable || first.ExecutableRevision != p.ExecutableRevision ||
			first.MountNS != p.MountNS || first.BootID != p.BootID || first.PIDNS != p.PIDNS {
			return ""
		}
		multipleUsers = multipleUsers || p.UID != first.UID
	}
	if !multipleUsers {
		return ""
	}
	return first.Executable
}

func activityDescriptorMatches(path string, inode uint32) bool {
	target, err := os.Readlink(path)
	return err == nil && target == fmt.Sprintf("socket:[%d]", inode)
}

// Categories describe evidence, not speculative causes for an unknown socket.
func activityOwnershipCategory(row ActivityRow) string {
	switch row.Ownership {
	case "Visible descriptor holder":
		return "visible-holder"
	case "Shared socket":
		return "shared"
	case "No userspace socket inode":
		return "no-userspace-inode"
	case "Owner changed during inspection":
		return "holder-changed"
	case "Owner inaccessible":
		return "holder-inaccessible"
	case "Owner metadata unavailable":
		return "holder-metadata-unavailable"
	default:
		if strings.Contains(row.Evidence, "truncated") {
			return "holders-truncated"
		}
		return "unknown"
	}
}

// This never removes owners or changes Resolve's conservative enforcement model.
func activityDisplayApplication(row ActivityRow, processes map[string]ActivityProcess) *Application {
	if len(row.Owners) == 0 || (row.Ownership != "Visible descriptor holder" && row.Ownership != "Shared socket") {
		return nil
	}
	var first *ActivityProcess
	for _, id := range row.Owners {
		p, ok := processes[id]
		if !ok || !LiveRuleable(p.Application) {
			return nil
		}
		if first != nil && (p.UID != first.UID || p.Application.Key != first.Application.Key || p.Application.Revision != first.Application.Revision) {
			return nil
		}
		copy := p
		first = &copy
	}
	a := first.Application
	return &a
}
