package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"flowgate/internal/identity"
	"fmt"
	"io"
	"strings"
)

func inspectNative(a identity.Attribution, inspect func(int) (identity.Process, error)) error {
	if !a.VisibilityComplete || a.Status != "directly-associated" || len(a.Owners) != 1 || len(a.Sockets) != 1 || a.Application == nil {
		return fmt.Errorf("unproven or shared socket: %s", a.Status)
	}
	p := a.Owners[0]
	if p.PID != p.ThreadGroup || p.HolderWitness != "" || p.Application.Kind != "native" || p.Application.Executable != p.Executable || p.Application.Revision != p.ExecutableRevision || identity.RuntimeRuleBlocked(&p.Application) != "" || !identity.LiveRuleable(p.Application) {
		return fmt.Errorf("native leader evidence required")
	}
	fresh, err := inspect(p.PID)
	if err != nil {
		return err
	}
	if fresh.Start != p.Start || fresh.UID != p.UID || fresh.NetNS != p.NetNS || fresh.MountNS != p.MountNS || fresh.PIDNS != p.PIDNS || fresh.Executable != p.Executable || fresh.ExecutableRevision != p.ExecutableRevision || fresh.Application.Kind != "native" || fresh.Application.Key != p.Application.Key || identity.RuntimeRuleBlocked(&fresh.Application) != "" || !identity.LiveRuleable(fresh.Application) {
		return fmt.Errorf("identity changed during binding")
	}
	return nil
}
func unchanged(a, b identity.Attribution) bool {
	return b.VisibilityComplete && b.Status == "directly-associated" && b.Fingerprint == a.Fingerprint && len(b.Sockets) == 1 && b.Sockets[0].Cookie == a.Sockets[0].Cookie && len(b.Owners) == 1 && b.Application != nil
}

// Within one immutable batch, sockets held by the same leader share
// one middle process observation. Each still compares its own complete
// identity against that observation and against the second holder pass.
// Never retain a process observation between requests.
func batchInspector(inspect func(int) (identity.Process, error)) func(int) (identity.Process, error) {
	type observation struct {
		p   identity.Process
		err error
	}
	seen := make(map[int]observation)
	return func(pid int) (identity.Process, error) {
		if prior, ok := seen[pid]; ok {
			return prior.p, prior.err
		}
		p, err := inspect(pid)
		seen[pid] = observation{p, err}
		return p, err
	}
}

// Only the proof worker accepts larger messages. It retains no evidence
// between commands. Every element has two independent, complete socket and
// holder observations around a fresh process-generation check.
func serveProof(in io.Reader, out io.Writer) error {
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 4096), 65536)
	for scan.Scan() {
		data, ok := strings.CutPrefix(scan.Text(), "prove ")
		if !ok {
			return fmt.Errorf("unknown proof request")
		}
		raw, err := hex.DecodeString(data)
		if err != nil {
			return err
		}
		var requests []struct{ Protocol, Local, Remote string }
		if json.Unmarshal(raw, &requests) != nil || len(requests) == 0 || len(requests) > identity.MaxShapingBatch {
			return fmt.Errorf("invalid proof request")
		}
		flows := make([]identity.Flow, len(requests))
		ns := identity.NetNS()
		for i, q := range requests {
			f, err := identity.ParseFlow(q.Protocol, "outgoing", q.Local, q.Remote)
			if err != nil {
				return err
			}
			f.NetNS = ns
			flows[i] = f
		}
		first := identity.ResolveShapingBatch(flows)
		results := make([]any, len(flows))
		inspect := batchInspector(identity.Inspect)
		for i, a := range first {
			if e := inspectNative(a, inspect); e != nil {
				results[i] = map[string]string{"error": e.Error()}
			}
		}
		for i, b := range identity.ResolveShapingBatch(flows) {
			if results[i] != nil {
				continue
			}
			if !unchanged(first[i], b) {
				results[i] = map[string]string{"error": "socket evidence changed"}
				continue
			}
			results[i] = map[string]any{"socket": b.Sockets[0], "app": fmt.Sprint(b.Owners[0].UID) + ":" + b.Application.Key}
		}
		answer, err := json.Marshal(results)
		if err != nil || len(answer) > 1<<20 {
			return fmt.Errorf("proof output bound")
		}
		if _, err = fmt.Fprintf(out, "%s\n\x1eOK\n", answer); err != nil {
			return err
		}
	}
	return scan.Err()
}
