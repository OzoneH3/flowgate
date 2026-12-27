package main

import (
	"context"
	"errors"
	"flag"
	"flowgate/internal/essential"
	"flowgate/internal/hostfirewall"
	"flowgate/internal/phasea"
	"flowgate/internal/policy"
	"flowgate/internal/store"
	"fmt"
	"io"
	"os"
	"time"
)

// Local root recovery intentionally does not depend on the GUI or API. Stop the
// service first; the recorded consumer must be absent before touching its table.
func protectionLocalCommand(op string, args []string) error {
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	state := fs.String("state", "/run/flowgate-enforcement", "private ownership record")
	database := fs.String("bootstrap-database", "", "root-owned stored preset scopes for interface DHCP bootstrap")
	desired := fs.String("desired", "", "optional durable mode; monitoring skips boot guard")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("root required for local guard/recovery")
	}
	if op == "protection-guard" {
		return bootGuard(*state, *desired, *database, essential.GuardBootstrap, hostfirewall.InstallGuard, os.Stderr)
	}
	if err := phasea.RecoverOwned(*state, hostfirewall.PhaseBoundary, func() error { return hostfirewall.RecoverContinuous(*state) }); err != nil {
		return err
	}
	return hostfirewall.RemoveGuard(*state)
}

// Both systemd entry points run this as a one-shot command before the daemon
// can roll back a hot journal. Neither optional source may hold up the guard
// for the unit's entire start timeout. SQLite's busy timeout only bounds locks.
func optionalBootstrap(limit time.Duration, lookup func() ([]policy.BootstrapInterface, error)) ([]policy.BootstrapInterface, error) {
	type result struct {
		scopes []policy.BootstrapInterface
		err    error
	}
	done := make(chan result, 1)
	go func() {
		scopes, err := lookup()
		done <- result{scopes, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, r.err
		}
		return r.scopes, nil
	case <-time.After(limit):
		return nil, context.DeadlineExceeded
	}
}

func bootGuard(state, desired, database string, discover func([]policy.BootstrapInterface) ([]policy.BootstrapInterface, error), install func(string, ...policy.BootstrapInterface) error, warnings io.Writer) error {
	if desired != "" {
		mode, err := hostfirewall.ReadDesiredProtection(desired)
		if err != nil {
			// Installed units cannot enter monitoring by guessing at a missing
			// file. With no trusted intent, allow no optional bootstrap scopes.
			if guardErr := install(state); guardErr != nil {
				return fmt.Errorf("protection intent unavailable and guard unconfirmed; traffic may be unfiltered, local recovery required: %w", errors.Join(err, guardErr))
			}
			return fmt.Errorf("protection intent unavailable; temporary guard verified, normal protection unavailable, local recovery required: %w", err)
		}
		if mode == "monitoring" {
			return nil
		}
	}
	var saved []policy.BootstrapInterface
	if database != "" {
		var err error
		saved, err = optionalBootstrap(2*time.Second, func() ([]policy.BootstrapInterface, error) {
			rules, err := store.ReadRules(database)
			if err != nil {
				return nil, err
			}
			return policy.BootstrapFrom(rules, time.Now()), nil
		})
		if err != nil {
			fmt.Fprintln(warnings, "WARNING: saved DHCP bootstrap unavailable, proceeding without saved scopes:", err)
		}
	}
	// Current non-loopback interfaces have independent DHCP eligibility.
	// Never infer a saved exception from a failed or partial read.
	scopes, err := optionalBootstrap(time.Second, func() ([]policy.BootstrapInterface, error) {
		return discover(saved)
	})
	if err != nil {
		fmt.Fprintln(warnings, "WARNING: automatic DHCP bootstrap discovery unavailable, retaining only saved scopes:", err)
		scopes = saved
	}
	if err := install(state, scopes...); err != nil {
		return fmt.Errorf("guard installation unconfirmed; traffic may be unfiltered, local recovery required: %w", err)
	}
	return nil
}
