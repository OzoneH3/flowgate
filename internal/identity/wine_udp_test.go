package identity

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"flowgate/internal/fditer"
)

func TestUDPSocketProcessJoin(t *testing.T) {
	f := Flow{Protocol: "udp", Direction: "outgoing", NetNS: "n", Local: netip.MustParseAddrPort("192.0.2.2:58122"), Remote: netip.MustParseAddrPort("198.51.100.10:20120")}
	s := Socket{Protocol: f.Protocol, NetNS: f.NetNS, Family: 2, Local: netip.MustParseAddrPort("0.0.0.0:58122"), Remote: netip.MustParseAddrPort("0.0.0.0:0"), State: 7, Inode: 45, Cookie: "0100000000000000"}
	row := WindowsOwner{PID: 4, Image: "Z:\\fixture\\a.exe", Created: 300, Address: "0.0.0.0", Port: f.Local.Port(), RemoteAddress: "0.0.0.0", Family: 4}
	proc := WindowsOwner{PID: 4, Image: row.Image, Created: 300, UnixPID: 213}
	cases := []string{"wildcard", "connected", "concrete", "incoming", "tcp", "no inode", "no cookie", "zero cookie", "absent cookie", "bad cookie", "empty namespace", "unspecified peer", "namespace", "different peer", "different local", "wrong family", "unbound", "incomplete UDP", "incomplete process", "skipped", "query error", "foreign process", "duplicate", "shared", "fork", "other pid", "other image", "replacement", "stale", "only broker", "wrong bind", "device bind", "device mismatch", "display interface", "other address", "device wildcard mismatch", "inconsistent scope", "missing image", "no creation", "malformed owner", "nonzero state", "other schema"}
	for _, c := range cases {
		t.Run(c, func(t *testing.T) {
			x, y := f, s
			u := tableSnapshot{Family: 4, Schema: 3, Complete: true, Version: "11.0", Rows: []WindowsOwner{row}}
			p := tableSnapshot{Family: 4, Schema: 3, Complete: true, Version: u.Version, Kind: "process-images", Rows: []WindowsOwner{proc}}
			want := false
			switch c {
			case "wildcard":
				want = true
			case "connected", "concrete":
				want = true
				u.Rows[0].Address = x.Local.Addr().String()
				y.Local = x.Local
				if c == "connected" {
					y.State = 1
					y.Remote = x.Remote
				}
			case "incoming":
				x.Direction = "incoming"
			case "tcp":
				x.Protocol = "tcp"
			case "no inode":
				y.Inode = 0
			case "no cookie":
				y.Cookie = ""
			case "zero cookie":
				y.Cookie = "0000000000000000"
			case "absent cookie":
				y.Cookie = "ffffffffffffffff"
			case "bad cookie":
				y.Cookie = "xxx1000000000000"
			case "empty namespace":
				x.NetNS, y.NetNS = "", ""
			case "unspecified peer":
				x.Remote = netip.MustParseAddrPort("0.0.0.0:20120")
			case "namespace":
				x.NetNS = "elsewhere"
			case "different peer":
				y.State = 1
				y.Remote = netip.MustParseAddrPort("203.0.113.1:20120")
			case "different local":
				x.Local = netip.MustParseAddrPort("192.0.2.2:58123")
			case "wrong family":
				y.Family = 10
			case "unbound":
				x.Remote = netip.AddrPort{}
			case "incomplete UDP":
				u.Complete = false
			case "incomplete process":
				p.Complete = false
			case "skipped":
				u.Skipped = 1
			case "query error":
				p.Error = 5
			case "foreign process":
				p.Rows[0].UnixPID++
			case "duplicate":
				want = true
				u.Rows = append(u.Rows, row)
			case "shared":
				other := row
				other.PID++
				u.Rows = append(u.Rows, other)
			case "fork":
				other := proc
				other.PID++
				p.Rows = append(p.Rows, other)
			case "other pid":
				p.Rows[0].PID++
			case "other image":
				p.Rows[0].Image = "Z:\\fixture\\b.exe"
			case "replacement":
				p.Rows[0].Created++
			case "stale":
				p.Version = "other"
			case "only broker":
				p.Rows = nil
			case "wrong bind":
				u.Rows[0].Address = x.Local.Addr().String()
			case "device bind", "device mismatch", "display interface", "other address", "device wildcard mismatch":
				y.Interface = 8
				x = WithQueueOutputInterface(x, 8)
				u.Rows[0].Address = x.Local.Addr().String()
				switch c {
				case "device bind":
					want = true
				case "device mismatch":
					x = WithQueueOutputInterface(x, 9)
				case "display interface":
					x.queueOutputInterface = 0
				case "other address":
					u.Rows[0].Address = "192.0.2.3"
				case "device wildcard mismatch":
					u.Rows[0].Address = "0.0.0.0"
					x = WithQueueOutputInterface(x, 9)
				}
			case "inconsistent scope":
				u.Rows[0].Scope = 12
			case "missing image":
				u.Rows[0].Image = ""
			case "no creation":
				p.Rows[0].Created = 0
			case "malformed owner":
				u.Rows[0].DetailError = 5
			case "nonzero state":
				u.Rows[0].State = 5
			case "other schema":
				p.Schema = 2
			}
			if _, ok := udpRuntimeOwner(x, y, u, p, proc.UnixPID); ok != want {
				t.Fatalf("joined=%v want %v", ok, want)
			}
		})
	}
}

func TestUDPDescriptorBindingNeverComesFromJSON(t *testing.T) {
	d := udpDescriptor{refusedTable{83, 83, "1723", "1723"}, "/proc/83/task/83/fd/8"}
	row := fditer.Row{FD: 8, Inode: 121}
	if !d.matches(row, 121) || d.matches(row, 122) || d.matches(fditer.Row{FD: 7, Inode: 121}, 121) {
		t.Fatal("descriptor match")
	}
	a := DescriptorReadFailure{Errno: syscall.EACCES, candidate: &d}
	b, err := json.Marshal(a)
	var decoded DescriptorReadFailure
	if err != nil || strings.Contains(string(b), "proc") || json.Unmarshal(b, &decoded) != nil || decoded.candidate != nil || decoded.Errno != syscall.EACCES {
		t.Fatal(string(b), err)
	}
}

func TestUDPImageSectionBindsExactFile(t *testing.T) {
	buf := make([]byte, 1024)
	copy(buf, "MZ")
	binary.LittleEndian.PutUint32(buf[60:], 128)
	pe := buf[128:]
	copy(pe, "PE")
	for k, v := range map[int]uint16{4: 0x8664, 6: 1, 20: 240, 22: 34, 24: 0x20b, 92: 3, 94: 33120} {
		binary.LittleEndian.PutUint16(pe[k:], v)
	}
	for k, v := range map[int]uint32{80: 8192, 84: 512, 88: 43, 96: 1048576, 104: 4096} {
		binary.LittleEndian.PutUint32(pe[k:], v)
	}
	info := []uint64{1024, 43, 0x8664, 34, 33120, 1048576, 4096, 3}
	if !sectionMatches(buf, 1024, info) {
		t.Fatal("valid section rejected")
	}
	for i := range info {
		info[i]++
		if sectionMatches(buf, 1024, info) {
			t.Fatalf("ignored field %d", i)
		}
		info[i]--
	}
	if sectionMatches(buf[:230], 1024, info) || sectionMatches(buf, 1025, info) || sectionMatches(buf, 1024, info[:7]) {
		t.Fatal("truncated section or wrong size")
	}
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, buf, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	p := &Process{PID: os.Getpid()}
	app := &Application{Executable: path, Revision: stamp(path)}
	if path, code := brokerImageFD(p, app, "0", info); path != "" || code != udpFileTimeCutoff {
		t.Fatal("missing conservative file time rejection")
	}
	const futureTicks = "10000000000"
	if path, code := brokerImageFD(p, app, futureTicks, info); path == "" || code != udpOK {
		t.Fatal("matching open PE rejected")
	}
	if fd, code := brokerImageFD(p, app, futureTicks, info[:7]); fd != "" || code != udpSectionMismatch {
		t.Fatalf("section mismatch: %q, %q", fd, code)
	}
	if err = os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, buf, 0600); err != nil {
		t.Fatal(err)
	}
	app.Revision = stamp(path)
	if path, code := brokerImageFD(p, app, futureTicks, info); path != "" || code != udpBrokerFileMissing {
		t.Fatal("accepted replacement with identical headers")
	}
}

func TestUDPProcessBuildPin(t *testing.T) {
	for _, test := range []struct{ version, server, build string }{
		{"11.0", udpWine11Build, "wine-11.0 (CachyOS)"},
		{"11.0", udpWine11Build20261014, "wine-11.0 (CachyOS)"},
		{"11.20", udpWine11Build20261014, ""},
		{"11.0", udpWine11Build20261014[:63] + "0", ""},
		{"11.0", directWine11Build, "wine-11.0 (Staging)"},
		{"11.20", directWine1120Build, "wine-11.20"},
		{"11.20", udpWine11Build, ""},
		{"11.0", directWine1120Build, ""},
		{"11.0", strings.Repeat("a", 64), ""},
	} {
		if got := udpProcessBuild(test.version, test.server); got != test.build {
			t.Fatalf("unexpected process ABI %q for %s / %s", got, test.version, test.server)
		}
	}
	if processPIDContract("11.0", udpWine11Build) || processPIDContract("11.0", udpWine11Build20261014) {
		t.Fatal("UDP socket capability leaked into direct client attribution")
	}
}

func TestStableUDPHandles(t *testing.T) {
	r := WindowsOwner{PID: 20, Created: 102, Image: "A.exe", Port: 42345, CreationTime: "102"}
	raw := r
	raw.CreationTime = ""
	other := raw
	other.PID++
	for _, tc := range []struct {
		name string
		a, b []WindowsOwner
		want bool
	}{
		{"steady", []WindowsOwner{raw}, []WindowsOwner{raw}, true},
		{"aliases", []WindowsOwner{raw, raw}, []WindowsOwner{raw, raw}, true},
		{"added", []WindowsOwner{raw}, []WindowsOwner{raw, raw}, false},
		{"closed", []WindowsOwner{raw, raw}, []WindowsOwner{raw}, false},
		{"replaced", []WindowsOwner{raw, raw}, []WindowsOwner{raw, other}, false},
		{"missing", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if stableUDPHandles(tableSnapshot{Rows: tc.a}, tableSnapshot{Rows: tc.b}, r) != tc.want {
				t.Fatal("unexpected handle stability")
			}
		})
	}
}
