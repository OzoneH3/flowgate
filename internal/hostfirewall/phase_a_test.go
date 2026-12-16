package hostfirewall

import (
	"context"
	"flowgate/internal/phasea"
	"strings"
	"testing"
)

type activeFixture struct{ phasea.Controller }

func (activeFixture) Interfaces() [2]string { return [2]string{"ens18", "ens19"} }

func TestPhaseABarrierAndCutover(t *testing.T) {
	old := phasea.Live
	defer func() { phasea.Live = old }()
	phasea.Live = nil
	if strings.Contains(preservationRules("fixture"), "0x08000000") || strings.Contains(profileRules("fixture", "both"), "phase_out") {
		t.Fatal("opt-in required")
	}
	phasea.Live = activeFixture{}
	_, rxScope, _ := udpScopes()
	if strings.Count(preservationRules("fixture"), "0x08000000 == 0") != 2 {
		t.Fatal("both hooks must exclude temporary entries")
	}
	if strings.Count(boundaryRules(), "meta priority & 0xfff80000 != 0xf6a00000 counter drop") != 2 {
		t.Fatal("contain both directions")
	}
	for _, accel := range []bool{false, true} {
		profile := profileRulesWithSocketGate("fixture", "both", accel)
		for _, dir := range []string{"input", "output"} {
			early := strings.Index(profile, dir+" ct mark & 0x08000000 != 0")
			generic := strings.Index(profile, dir+" ct direction reply ct mark & 0x30000000")
			if early < 0 || generic <= early {
				t.Fatalf("%s missed barrier before reply approval", dir)
			}
		}
		if accel && strings.Index(profile, "udp jump socket_output") <= strings.Index(profile, "output ct mark & 0x08000000 != 0") {
			t.Fatal("exception reached accelerator")
		}
		// Each hook retains its unconditional quarantine barrier. The input
		// hook also accepts a marked reverse verdict without migrating it.
		for _, chain := range []string{"admit", "admit_output"} {
			if strings.Count(profile, "add rule inet flowgate_host "+chain+" ct mark & 0x08000000 != 0 return\n") != 1 {
				t.Fatal("missing quarantine barrier", chain)
			}
		}
		preserved := strings.Index(profile, "output ct mark & 0x20000000 != 0 accept")
		inspect := strings.Index(profile, "output oifname { \"ens18\", \"ens19\" } meta nfproto ipv4 meta l4proto udp ct direction original ct mark & 0x20000000 != 0 fib daddr type unicast ip daddr != 224.0.0.0/4 ip daddr != 255.255.255.255 jump phase_out")
		if inspect <= strings.Index(profile, "output ct mark & 0x08000000 != 0 counter drop") || inspect >= preserved {
			t.Fatal("preserved original UDP must undergo current policy before generic preservation")
		}
		arrival := strings.Index(profile, "input "+rxScope+"queue num 101")
		generic := strings.Index(profile, "input ct direction reply ct mark & 0x30000000")
		approved := strings.Index(profile, "input "+rxScope+"ct direction reply ct mark & 0x30000000 != 0 meta priority set meta priority | 0x10000000 queue num 101")
		if approved < 0 || arrival <= approved || generic <= arrival ||
			strings.Count(profile, "admit "+rxScope+"meta priority & 0xf0000000 == 0xc0000000 ct mark & 0x08000000 != 0 return") != 1 ||
			strings.Count(profile, "admit "+rxScope+"meta priority & 0xf0000000 == 0xb0000000 ct mark & 0x08000000 == 0 ct mark set ct mark | 0x10000000 return") != 1 ||
			strings.Count(profile, "admit "+rxScope+"counter drop") != 1 {
			t.Fatal("every covered datagram must cross the selected receiver gate before ordinary admission")
		}
		if strings.Count(profile, "ct mark & 0x08000000 != 0 return") != 3 ||
			strings.Count(profile, "ct mark set (ct mark & 0xc7ffffff) | 0x08000000 return") != 2 ||
			strings.Count(profile, "udp ct direction original ct mark & 0x08000000 != 0 meta priority & 0xffff0000 == 0xf6a20000") != 1 {
			t.Fatal("both approval hooks and only an explicit original UDP migration are required")
		}
	}
}

// A transport can predate protection or outlive the receiving application.
// Neither existing mark nor conntrack direction is current send authority.
func TestPhaseACurrentSendAfterReceive(t *testing.T) {
	old := phasea.Live
	defer func() { phasea.Live = old }()
	phasea.Live = activeFixture{}
	_, rxScope, _ := udpScopes()
	for _, accelerated := range []bool{false, true} {
		profile := profileRulesWithSocketGate("fixture", "both", accelerated)
		const out = "add rule inet flowgate_host output "
		checked := out + `oifname { "ens18", "ens19" } meta nfproto ipv4 meta l4proto udp ct direction reply fib daddr type unicast ip daddr != 224.0.0.0/4 ip daddr != 255.255.255.255 jump phase_out`
		at := strings.Index(profile, checked)
		if strings.Count(profile, checked) != 1 || at <= strings.Index(profile, out+"ct mark & 0x08000000 != 0 counter drop") {
			t.Fatal("require a current enrolled UDP send decision after quarantine")
		}
		for _, later := range []string{"ct direction reply ct mark & 0x30000000 != 0 accept", "ct mark & 0x20000000 != 0 accept", "meta l4proto udp jump inspect"} {
			if at >= strings.Index(profile, out+later) {
				t.Fatal("current evaluation must precede", later)
			}
		}
		if accelerated && at >= strings.Index(profile, out+"meta nfproto ipv4 meta l4proto udp jump socket_output") {
			t.Fatal("check send before socket acceleration")
		}
		if strings.Count(profile, "phase_in "+rxScope+"meta priority & 0xf0000000 == 0x80000000 meta priority set meta priority | 0x20000000 queue num 101\n") != 1 ||
			strings.Count(profile, "phase_in counter drop\n") != 1 {
			t.Fatal("returns require selected-socket proof regardless of first transport direction")
		}
	}
}

type oneInterfaceFixture struct{ phasea.Controller }

func (oneInterfaceFixture) Interfaces() [2]string { return [2]string{"enp4s0"} }

func TestSingleInterfaceUDPScopes(t *testing.T) {
	old := phasea.Live
	defer func() { phasea.Live = old }()
	phasea.Live = oneInterfaceFixture{}
	names, rx, tx := udpScopes()
	if names != " \"enp4s0\" " || !strings.HasPrefix(rx, "iifname"+names) || !strings.HasPrefix(tx, "oifname"+names) {
		t.Fatal(names, rx, tx)
	}
	barrier := boundaryRules()
	for _, direction := range []string{"iifname", "oifname"} {
		if !strings.Contains(barrier, direction+" !="+names+"counter drop") {
			t.Fatal("missing boundary", direction)
		}
	}
	for _, accel := range []bool{false, true} {
		rules := profileRulesWithSocketGate("fixture", "both", accel)
		if !strings.Contains(rules, "input "+rx+"queue num 101\n") || !strings.Contains(rules, "output "+tx+"ct direction original") || strings.Contains(barrier+rules, "\"\"") {
			t.Fatal("invalid one-interface scope", accel)
		}
		phasea.Live = activeFixture{}
		pair := strings.NewReplacer("{ \"ens18\", \"ens19\" }", "\"enp4s0\"").Replace(profileRulesWithSocketGate("fixture", "both", accel) + boundaryRules())
		phasea.Live = oneInterfaceFixture{}
		if pair != rules+barrier {
			t.Fatal("only the list of interfaces should change", accel)
		}
	}
}

func TestReceiverRequiresBothBeforeSavingIntent(t *testing.T) {
	old := phasea.Live
	defer func() { phasea.Live = old }()
	phasea.Live = oneInterfaceFixture{}
	m := NewEvaluation(context.Background(), nil, "", "", "")
	m.desiredMode = "monitoring"
	s := m.ProtectionStatus()
	req := strings.Repeat("a", 32)
	for _, op := range []func() error{
		func() error { _, err := m.ProtectionReadiness("incoming"); return err },
		func() error { _, err := m.ProtectionStart(s.ID, req, "incoming"); return err },
		func() error { _, err := m.Start(s.ID, req); return err },
	} {
		if err := op(); err == nil || !strings.Contains(err.Error(), receiverProfileReason) {
			t.Fatalf("profile failure: %v", err)
		}
		if a := m.ProtectionStatus(); a.DesiredMode != s.DesiredMode || a.State != s.State || a.ID != s.ID || a.RequestID != s.RequestID {
			t.Fatalf("mutated intent: %+v", a)
		}
	}
}
