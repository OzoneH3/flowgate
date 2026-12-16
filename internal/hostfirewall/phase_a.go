package hostfirewall

import (
	"flowgate/internal/phasea"
	"fmt"

	"strings"
)

const boundaryTable = "flowgate_phase_a"

// The independent boundary spans active enforcement and recovery. Once the
// consumer is lost, NFQUEUE drops. Even with the main table absent, active
// confirmed exception rows cannot pass the recovery guard's established rules.
// The separate bit is never included in the generic clearMarks mask.
func boundaryRules() string {
	links, rxScope, _ := udpScopes()
	s := "create table inet " + boundaryTable + "\n"
	for _, dir := range []string{"input", "output"} {
		dev := "iifname"
		if dir == "output" {
			dev = "oifname"
		}
		early := "add rule inet " + boundaryTable + " early_" + dir + " "
		late := "add rule inet " + boundaryTable + " late_" + dir + " "
		s += fmt.Sprintf("add chain inet %s early_%s { type filter hook %s priority 8; policy accept; }\n", boundaryTable, dir, dir)
		s += fmt.Sprintf("add chain inet %s late_%s { type filter hook %s priority 12; policy accept; }\n", boundaryTable, dir, dir)
		if dir == "input" {
			// At input only TCX's provisional stamp is accepted. Even when
			// the main table is down, a plain ACCEPT cannot pass the late
			// boundary. Verify both the scope and the kind of permit.
			s += early + rxScope + "udp sport 67 udp dport 68 return\n"
			s += late + rxScope + "udp sport 67 udp dport 68 return\n"
			s += early + rxScope + "meta priority & 0xf0000000 != 0x80000000 counter drop\n"
			s += late + rxScope + "meta priority & 0xf0000000 == 0xb0000000 ct mark & 0x08000000 == 0 return\n"
			s += late + rxScope + "meta priority & 0xf0000000 == 0xc0000000 ct mark & 0x08000000 != 0 return\n"
			s += late + rxScope + "counter drop\n"
		}
		// An unsolicited ticket marker is never a certificate.
		s += early + dev + links + "meta nfproto ipv4 meta l4proto udp meta priority & 0xfff80000 == 0xf6a00000 counter drop\n"
		s += late + "ct mark & 0x08000000 != 0 " + dev + " !=" + links + "counter drop\n"
		s += late + "ct mark & 0x08000000 != 0 meta priority & 0xfff80000 != 0xf6a00000 counter drop\n"
		s += late + dev + links + "meta nfproto ipv4 meta l4proto udp meta priority & 0xfff80000 == 0xf6a00000 ct mark & 0x08000000 != 0 return\n"
		s += late + dev + links + "meta nfproto ipv4 meta l4proto udp meta priority & 0xfff80000 == 0xf6a00000 counter drop\n"
	}
	return s
}

// Keep the kernel and nft enrollment identical. Names are validated at
// privileged startup and cannot be changed through the desktop API.
func udpScopes() (string, string, string) {
	pair := phasea.Live.Interfaces()
	links := fmt.Sprintf(" %q ", pair[0])
	if pair[1] != "" {
		links = fmt.Sprintf(" { %q, %q } ", pair[0], pair[1])
	}
	return links, "iifname" + links + "meta nfproto ipv4 meta l4proto udp fib daddr type local ", "oifname" + links + "meta nfproto ipv4 meta l4proto udp "
}

// The priority-10 queue retains its usual ownership, budgets and callback.
// Only unicast IPv4 UDP on enrolled links enters this path.
// Restoring the provisional priority is required even for retained ordinary
// decisions. No generic approval is inferred from a missing verdict attribute.
func phaseProfile(r string) string {
	links, rxScope, enrolledUDP := udpScopes()
	const out = "add rule inet flowgate_host output "
	const in = "add rule inet flowgate_host input "
	const root = "add rule inet flowgate_host inspect queue num 101\n"
	const stage = "meta priority & 0xffff0000 == 0 meta priority set meta priority | 0xf6a00000 queue num 101\n"
	r = strings.Replace(r, root, root+
		"add chain inet flowgate_host phase_out\n"+
		"add rule inet flowgate_host phase_out ct mark & 0x08000000 != 0 ct direction original meta priority & 0xffff0000 == 0 meta priority set meta priority | 0xf6a10000 queue num 101\n"+
		"add rule inet flowgate_host phase_out "+enrolledUDP+"ct mark & 0x08000000 != 0 ct direction reply meta priority & 0xffff0000 == 0 meta priority set meta priority | 0xf6a10000 queue num 101\n"+
		"add rule inet flowgate_host phase_out "+stage+
		"add rule inet flowgate_host phase_out ct mark & 0x08000000 != 0 counter drop\n"+
		"add rule inet flowgate_host phase_out jump inspect\n"+
		"add chain inet flowgate_host phase_in\n"+
		// This chain is only entered for a quarantined tuple. The live
		// send pin and selected socket determine the reverse leg. Kernel
		// transport direction can predate the current authorization.
		"add rule inet flowgate_host phase_in "+rxScope+"meta priority & 0xf0000000 == 0x80000000 meta priority set meta priority | 0x20000000 queue num 101\n"+
		"add rule inet flowgate_host phase_in counter drop\n", 1)
	for _, x := range []struct{ prefix, dev, chain string }{{in, "iifname", "phase_in"}, {out, "oifname", "phase_out"}} {
		needle := x.prefix + "ct state invalid counter drop\n"
		r = strings.Replace(r, needle, needle+
			x.prefix+"ct mark & 0x08000000 != 0 "+x.dev+links+"meta nfproto ipv4 meta l4proto udp jump "+x.chain+"\n"+
			x.prefix+"ct mark & 0x08000000 != 0 counter drop\n", 1)
	}
	// Route ordinary originals and approved replies before any generic
	// connection approval or preservation. A lost tag must never fall back.
	barrier := in + "ct mark & 0x08000000 != 0 counter drop\n"
	r = strings.Replace(r, barrier, barrier+
		in+rxScope+"meta priority & 0xf0000000 != 0x80000000 counter drop\n"+
		in+rxScope+"ct direction reply ct mark & 0x30000000 != 0 meta priority set meta priority | 0x10000000 queue num 101\n"+
		in+rxScope+"queue num 101\n", 1)
	// An approved input or preserved transport cannot authorize a local
	// application to transmit. Check both cases before generic reply
	// acceptance, after quarantine. Leave fresh original sends on the
	// usual current-policy path, including any eligible acceleration.
	const unicast = "fib daddr type unicast ip daddr != 224.0.0.0/4 ip daddr != 255.255.255.255 jump phase_out\n"
	reply := out + "ct direction reply ct mark & 0x30000000 != 0 accept\n"
	r = strings.Replace(r, reply,
		out+enrolledUDP+"ct direction reply "+unicast+
			out+enrolledUDP+"ct direction original ct mark & 0x20000000 != 0 "+unicast+reply, 1)
	needle := out + "meta l4proto udp jump inspect\n"
	r = strings.Replace(r, needle,
		out+"oifname"+links+"meta nfproto ipv4 meta l4proto udp ct direction original fib daddr type unicast ip daddr != 224.0.0.0/4 ip daddr != 255.255.255.255 jump phase_out\n"+needle, 1)
	for _, chain := range []string{"admit", "admit_output"} {
		prefix := "add rule inet flowgate_host " + chain + " "
		ordinary := prefix + "meta l4proto { tcp, udp } ct mark set ct mark | 0x10000000\n"
		dev := "iifname"
		handoff := prefix + rxScope + "meta priority & 0xf0000000 == 0xb0000000 ct mark & 0x08000000 == 0 ct mark set ct mark | 0x10000000 return\n" +
			prefix + rxScope + "meta priority & 0xf0000000 == 0xc0000000 ct mark & 0x08000000 != 0 return\n" +
			prefix + rxScope + "counter drop\n"
		if chain == "admit_output" {
			dev = "oifname"
			// Only a freshly admitted ordinary outgoing decision may migrate
			// this tuple back to the existing ordinary reply semantics.
			// Related ICMP (e.g. port unreachable) can carry the same ct
			// entry. It must never convert that entry to ordinary approval.
			const ordinaryMigration = "ct mark & 0x08000000 != 0 meta priority & 0xffff0000 == 0xf6a20000 meta priority set meta priority & 0x0000ffff ct mark set (ct mark & 0xc7ffffff) | 0x10000000 return\n"
			handoff = prefix + dev + links + "meta nfproto ipv4 meta l4proto udp ct direction original " + ordinaryMigration +
				prefix + enrolledUDP + "ct direction reply " + ordinaryMigration
		}
		r = strings.Replace(r, ordinary,
			handoff+prefix+dev+links+"meta nfproto ipv4 meta l4proto udp meta priority & 0xfff80000 == 0xf6a00000 ct mark set (ct mark & 0xc7ffffff) | 0x08000000 return\n"+
				prefix+"ct mark & 0x08000000 != 0 return\n"+ordinary, 1)
	}
	return r
}
