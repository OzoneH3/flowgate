//go:build socketprototype && linux && cgo

package phasea

import (
	"encoding/json"
	"errors"

	"flowgate/internal/identity"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
)

// BOOTTIME leases, approvals, tickets and recipient bindings never go into
// this volatile journal. It records only the authority to manage kernel
// objects for one boot. Publication and retirement can resume after SIGKILL.
type manifest struct {
	StateDir   string
	NetNS      string
	Pair       [2]string
	IDs        map[string]int
	Object     string
	Generation string
	Stage      string
}

func (g *gate) save(stage string) error {
	g.record.Stage = stage
	return writeJSON(root+"/ids", g.record)
}

func (g *gate) reopenLocked() error {
	ids, err := g.maps.inspect(pinFD, g.pair)
	if err != nil || !reflect.DeepEqual(ids, g.record.IDs) {
		g.maps.close()
		return fmt.Errorf("phase-a pin identity changed (%v)", err)
	}
	g.attached = true
	// Retire stale authority before checking any ordinary startup state.
	if err = g.resetLocked(); err != nil {
		return g.failLocked(err)
	}
	if err = g.wires.clear(); err != nil {
		return g.failLocked(err)
	}
	for i, s := range g.attachments {
		if err = g.changeLocked(i, s); err != nil {
			return err
		}
	}
	return nil
}

func privateRoot() error {
	st, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("unsafe phase-a control directory")
	}
	return nil
}

func (g *gate) closeOwner() {
	g.maps.close()
	if g.owner != nil {
		g.owner.Close()
		g.owner = nil
	}
}

// RecoverOwned runs only in the privileged local recovery command. Use the
// recorded enrollment, never today's service configuration. Hold the same
// lock as serve while reclaiming the stopped main consumer and the receiver.
// A partial or mismatched journal must never authorize removal by name.
func RecoverOwned(stateDir string, barrier Boundary, reclaim func() error) error {
	if err := privateRoot(); os.IsNotExist(err) {
		if err := CheckUnenrolled(); err != nil {
			return err
		}
		return reclaim()
	} else if err != nil {
		return err
	}
	if os.Geteuid() != 0 || Live != nil || !filepath.IsAbs(stateDir) || reclaim == nil {
		return errors.New("invalid local UDP receiver recovery")
	}
	g := &gate{stateDir: filepath.Clean(stateDir), boundary: barrier, removed: map[string]int{}}
	defer g.closeOwner()
	if err := g.recover(reclaim); err != nil {
		return err
	}
	return g.Detach()
}

func (m manifest) matches(stateDir, namespace, object string, pair [2]string) bool {
	return stateDir != "" && namespace != "" && m.StateDir == stateDir && m.NetNS == namespace &&
		pair[0] != "" && m.Pair == pair && object != "" && m.Object == object &&
		len(m.Generation) == 16 && strings.Trim(m.Generation, "0123456789abcdef") == "" && validInventory(pair, m.IDs)
}

func (g *gate) recover(reclaim func() error) error {
	f, err := os.OpenFile(root+"/owner", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return fmt.Errorf("UDP receiver gate already owned: %w", err)
	}
	// Held for the daemon lifetime, including protection toggles.
	g.owner = f
	st, err := os.Lstat(root + "/ids")
	if os.IsNotExist(err) {
		if err := CheckUnenrolled(); err != nil {
			return err
		}
		if reclaim != nil {
			return reclaim()
		}
		return g.boundary("probe", "")
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Size() > 8192 {
		return errors.New("unsafe UDP receiver journal")
	}
	data, err := os.ReadFile(root + "/ids")
	if err != nil {
		return err
	}
	obj, err := objectHash()
	if err != nil {
		return err
	}
	if json.Unmarshal(data, &g.record) != nil {
		return errors.New("invalid UDP receiver journal")
	}
	if reclaim != nil {
		names := g.record.Pair[0]
		if g.record.Pair[1] != "" {
			names += "," + g.record.Pair[1]
		}
		g.pair, g.links, err = enrollment(names, ethernet)
		if err != nil {
			return err
		}
	}
	if !g.record.matches(g.stateDir, identity.NetNS(), obj, g.pair) {
		return errors.New("UDP receiver state, network namespace, enrollment or object identity changed")
	}
	if reclaim != nil {
		switch g.record.Stage {
		case "ready":
			var check maps
			ids, err := check.inspect(pinFD, g.pair)
			check.close()
			if err != nil || !reflect.DeepEqual(ids, g.record.IDs) {
				return fmt.Errorf("unconfirmed UDP receiver inventory (%v)", err)
			}
			if err := g.boundary("owned", g.record.Generation); err != nil {
				return err
			}
		case "installing", "draining", "removing":
		default:
			return errors.New("ambiguous UDP receiver journal")
		}
		if err := reclaim(); err != nil {
			return err
		}
	}
	switch g.record.Stage {
	case "ready":
		if err = g.reopenLocked(); err != nil {
			return err
		}
		return g.boundary("check", g.record.Generation)
	case "installing", "draining", "removing":
		// Neither pre-publication nor draining can have a live main queue.
		return g.removeLocked()
	default:
		return errors.New("ambiguous UDP receiver journal")
	}
}

func (g *gate) Install() error {
	g.Lock()
	defer g.Unlock()
	if g.attached {
		return g.boundary("check", g.record.Generation)
	}
	if g.broken != nil {
		return g.broken
	}
	if g.record.Stage != "" {
		return errors.New("pending UDP receiver cleanup")
	}
	if err := g.boundary("probe", ""); err != nil {
		return err
	}
	if _, err := os.Lstat(pins); !os.IsNotExist(err) {
		return errors.New("occupied UDP receiver pin directory")
	}
	obj, err := objectHash()
	if err != nil {
		return err
	}
	ns := identity.NetNS()
	if ns == "" {
		return errors.New("missing UDP receiver namespace")
	}
	gen := fmt.Sprintf("%016x", nonce())
	err = stagePins(g.pair, func(ids map[string]int) error {
		g.record = manifest{StateDir: g.stateDir, NetNS: ns, Pair: g.pair, IDs: ids, Object: obj, Generation: gen}
		return g.save("installing")
	})
	if err == nil {
		err = g.reopenLocked()
	}
	if err == nil {
		err = g.boundary("install", gen)
	}
	if err == nil {
		err = g.save("ready")
	}
	if err != nil {
		return errors.Join(err, g.removeLocked())
	}
	return nil
}

func (g *gate) removeLocked() error {
	if g.record.Stage == "" {
		return nil
	}
	if g.attached {
		if err := g.resetLocked(); err != nil {
			return err
		}
	}
	if g.record.Stage == "ready" {
		var check maps
		ids, err := check.inspect(pinFD, g.pair)
		check.close()
		if err != nil || !reflect.DeepEqual(ids, g.record.IDs) {
			return fmt.Errorf("cleanup pin identity changed (%v)", err)
		}
		if err = g.boundary("owned", g.record.Generation); err != nil {
			return err
		}
		if err = g.save("draining"); err != nil {
			return err
		}

	}
	if g.record.Stage != "removing" {
		if err := g.boundary(g.record.Stage, g.record.Generation); err != nil {
			return err
		}
		if err := g.save("removing"); err != nil {
			return err
		}
	}
	if err := g.boundary("remove", g.record.Generation); err != nil {
		return err
	}
	g.maps.close()
	g.attached = false
	if err := unpin(g.record.IDs, g.pair); err != nil {
		return err
	}
	if err := os.Remove(root + "/ids"); err != nil {
		return err
	}
	g.record = manifest{}
	g.broken = nil
	g.review = nonce()
	return nil
}

func (g *gate) Detach() error {
	g.Lock()
	defer g.Unlock()
	return g.removeLocked()
}
