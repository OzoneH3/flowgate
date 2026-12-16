package hostfirewall

import (
	"context"
	"encoding/json"
	"errors"
	"flowgate/internal/phasea"

	"flowgate/internal/readiness"
	"fmt"
	"os"
	"strings"
	"time"

	ct "github.com/ti-mo/conntrack"
)

const boundaryFile = "/run/flowgate-phase-a/boundary"
const retiredFile = "/run/flowgate-phase-a/retired"

func phaseTablePresent(name string) (bool, error) {
	raw, err := nft("-j", "list", "tables")
	if err != nil {
		return false, err
	}
	var list struct {
		Nftables []struct {
			Table *struct{ Family, Name string }
		}
	}
	if err = json.Unmarshal(raw, &list); err != nil {
		return false, err
	}
	for _, o := range list.Nftables {
		if o.Table != nil && o.Table.Family == "inet" && o.Table.Name == name {
			return true, nil
		}
	}
	return false, nil
}

func boundaryIdentity(gen string, installing bool) error {
	data, err := tableListing(boundaryTable, "")
	if err != nil {
		return err
	}
	var list struct {
		Nftables []struct {
			Table *struct{ Name, Comment string }
		}
	}
	if err = json.Unmarshal(data, &list); err != nil {
		return err
	}
	match := false
	for _, o := range list.Nftables {
		if o.Table != nil && o.Table.Name == boundaryTable && o.Table.Comment == "fg-b-"+gen {
			match = true
		}
	}
	if !match {
		return errors.New("unowned UDP receiver boundary")
	}
	d, err := digestTableJSON(data)
	if err != nil {
		return err
	}
	if installing {
		return saveGuestState(boundaryFile, []byte(d))
	}
	return matchDigest(d)
}
func saveGuestState(path string, b []byte) error {
	if err := os.WriteFile(path+".tmp", b, 0600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
func matchDigest(d string) error {
	b, err := os.ReadFile(boundaryFile)
	if err != nil {
		return err
	}
	if string(b) != d {
		return errors.New("phase-a boundary ownership changed")
	}
	return nil
}
func checkBoundary() error {
	d, err := tableDigestFor(boundaryTable)
	if err != nil {
		return err
	}
	if err = matchDigest(d); err != nil {
		return err
	}
	return readiness.PhaseACompatibility(context.Background(), boundaryTable)
}

// A stopped flow must neither retain a live firewall restriction nor be
// adopted by bootstrap as an ordinary session if the same entry survives
// reactivation. Store negative identity only in /run. Never flush a flow.
func continuityKey(f ct.Flow) string {
	t := f.TupleOrig
	return fmt.Sprintf("%d:%d/%s:%d/%s:%d/%d", f.Zone, f.ID, t.IP.SourceAddress, t.Proto.SourcePort, t.IP.DestinationAddress, t.Proto.DestinationPort, t.Proto.Protocol)
}
func transitionRows(activating bool) error {
	if present, err := phaseTablePresent(Table); err != nil {
		return err
	} else if present {
		return errors.New("main table still present")
	}
	prior := map[string]bool{}
	if data, err := os.ReadFile(retiredFile); err == nil {
		if err = json.Unmarshal(data, &prior); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	fs, err := flows()
	if err != nil {
		return err
	}
	remaining := map[string]bool{}
	for _, f := range fs {
		k := continuityKey(f)
		if f.Mark&phasea.Quarantine != 0 {
			if activating || f.TupleOrig.Proto.Protocol != 17 || !f.TupleOrig.IP.SourceAddress.Is4() {
				return errors.New("unowned quarantine bit")
			}
			remaining[k] = true
		} else if prior[k] {
			remaining[k] = true
		}
	}
	if !activating {
		data, err := json.Marshal(remaining)
		if err != nil {
			return err
		}
		if err = saveGuestState(retiredFile, data); err != nil {
			return err
		}

	}
	until := time.Now().Add(10 * time.Second)
	for _, f := range fs {
		if !remaining[continuityKey(f)] {
			continue
		}
		if time.Now().After(until) {
			return errors.New("UDP receiver mark transition timed out")
		}
		target := uint32(0)
		if activating {
			target = phasea.Quarantine
		}
		if f.Mark&phasea.Quarantine != target {
			if err = setMaskedMark(f, target, phasea.Quarantine); err != nil {
				return err
			}
		}
	}
	check, err := flows()
	if err != nil {
		return err
	}
	for _, f := range check {
		if (f.Mark&phasea.Quarantine != 0) != (activating && remaining[continuityKey(f)]) {
			return errors.New("unconfirmed UDP receiver mark transition")
		}
	}
	if activating {
		// A later ordinary handoff supersedes this negative record. Stop
		// reconstructs it from the actual surviving exception rows only.
		if err = os.Remove(retiredFile); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// A legacy build cannot consult the negative ledger before preserving
// pre-existing sessions. Never instruct a downgrade while such an entry
// survives. Let the network stack age it out without modifying its state.
func finalizeRetirement() error {
	for _, table := range []string{Table, GuardTable, boundaryTable} {
		if present, err := phaseTablePresent(table); err != nil {
			return err
		} else if present {
			return errors.New("owned firewall state is still present")
		}
	}
	if err := checkRetiredConnections(); err != nil {
		return err
	}
	if err := os.Remove(retiredFile); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func receiverPreflight(continuous bool, profile string) error {
	if phasea.Live != nil {
		if !continuous || profile != "both" {
			return errors.New(receiverProfileReason)
		}
		return nil
	}
	return checkRetiredConnections()
}

// An unenrolled Start may proceed after every former exception has aged
// out. This is observation only. The enrolled gate owns ledger mutation.
func checkRetiredConnections() error {
	return checkRetiredLedger(retiredFile, flows)
}

func checkRetiredLedger(file string, snapshot func() ([]ct.Flow, error)) error {
	retired := map[string]bool{}
	if data, err := os.ReadFile(file); err == nil {
		if err = json.Unmarshal(data, &retired); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if retired == nil {
		return errors.New("invalid UDP receiver retirement ledger")
	}
	if len(retired) == 0 {
		return nil
	}
	fs, err := snapshot()
	if err != nil {
		return err
	}
	for _, f := range fs {
		if retired[continuityKey(f)] {
			return errors.New("retired UDP flow still live, keep receiver enrollment or wait for retirement before changing mode")
		}
	}
	return nil
}

func PhaseBoundary(action, gen string) error {
	switch action {
	case "finalize":
		return finalizeRetirement()
	case "probe":
		if err := readiness.PhaseACompatibility(context.Background(), boundaryTable); err != nil {
			return err
		}
		if ok, err := phaseTablePresent(boundaryTable); err != nil {
			return err
		} else if ok {
			return errors.New("unowned UDP receiver boundary table")
		}
		fs, err := flows()
		if err != nil {
			return err
		}
		for _, f := range fs {
			if f.Mark&phasea.Quarantine != 0 {
				return errors.New("phase-a conntrack bit occupied")
			}
		}
		return nil
	case "check", "owned":
		if err := boundaryIdentity(gen, false); err != nil {
			return err
		}
		return readiness.PhaseACompatibility(context.Background(), boundaryTable)
	case "install":
		name := "create table inet " + boundaryTable
		if len(gen) != 16 || strings.Trim(gen, "0123456789abcdef") != "" {
			return errors.New("bad UDP receiver generation")
		}
		rules := strings.Replace(boundaryRules(), name+"\n", name+" { comment \"fg-b-"+gen+"\"; }\n", 1)
		if err := batch(rules); err != nil {
			return err
		}

		if err := boundaryIdentity(gen, true); err != nil {
			return err
		}
		return transitionRows(true)
	case "installing", "draining", "remove":
		present, err := phaseTablePresent(boundaryTable)
		if err != nil {
			return err
		}
		if !present && action == "draining" {
			return errors.New("missing UDP receiver barrier on stop")
		}
		if present {
			_, e := os.Stat(boundaryFile)
			if err = boundaryIdentity(gen, action == "installing" && os.IsNotExist(e)); err != nil {
				return err
			}
			if action != "remove" {
				return transitionRows(false)
			}
			if _, err = nft("delete", "table", "inet", boundaryTable); err != nil {
				return err
			}
			if ok, e := phaseTablePresent(boundaryTable); e != nil || ok {
				return errors.New("boundary removal unconfirmed")
			}

		}
		if action == "remove" {
			if err = os.Remove(boundaryFile); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	default:
		return errors.New("invalid UDP receiver lifecycle transition")
	}
}
