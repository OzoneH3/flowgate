//go:build socketprototype && linux && cgo

package phasea

import (
	"encoding/json"
	"errors"

	"fmt"
	"os"
	"reflect"
	"syscall"
)

// BOOTTIME leases, approvals, tickets and recipient bindings never go into
// this volatile journal. It records only the authority to manage kernel
// objects for one boot. Publication and retirement can resume after SIGKILL.
type manifest struct {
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

func (g *gate) recover() error {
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
	data, err := os.ReadFile(root + "/ids")
	if os.IsNotExist(err) {
		if _, e := os.Lstat(pins); !os.IsNotExist(e) {
			return errors.New("unrecorded UDP receiver pins")
		}
		return g.boundary("probe", "")
	}
	if err != nil {
		return err
	}
	obj, err := objectHash()
	if err != nil {
		return err
	}
	if json.Unmarshal(data, &g.record) != nil || len(g.record.IDs) != len(objects)+len(linkKinds) {
		return errors.New("phase-a pin identity changed")
	}
	if g.record.Pair != g.pair || g.record.Object != obj || len(g.record.Generation) != 16 {
		return errors.New("phase-a pin identity changed")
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
	gen := fmt.Sprintf("%016x", nonce())
	err = stagePins(g.pair, func(ids map[string]int) error {
		g.record = manifest{Pair: g.pair, IDs: ids, Object: obj, Generation: gen}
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
