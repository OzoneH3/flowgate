package identity

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWineProviderExplicitBuild(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	m, err := parseWineProviders("wine:" + a + ",proton:" + b)
	if err != nil || m[a] != "wine" || m[b] != "proton" {
		t.Fatal(m, err)
	}
	if m, err = parseWineProviders(""); m != nil || err != nil {
		t.Fatal("enabled without an operator pin")
	}
	for _, bad := range []string{"wine:", a, "wine:*", "wine:" + a + ",proton:" + a, "unknown:" + b, "wine:" + strings.ToUpper(a), "proton:" + b + ","} {
		if _, err = parseWineProviders(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}
func TestWineObjectFrame(t *testing.T) {
	s := Socket{Cookie: "6500000000000000", Inode: 32523}
	for _, bad := range []string{"ffffffffffffffff", "0000000000000000", "", "xx"} {
		if _, ok := objectRequest(Socket{Cookie: bad, Inode: s.Inode}, false); ok {
			t.Error(bad)
		}
	}
	q, _ := objectRequest(s, false)
	w, _ := objectRequest(s, true)
	raw := make([]byte, 64)
	copy(raw, q[:])
	for i, v := range []uint64{32, 134430111297746250, 2626, 17123} {
		binary.LittleEndian.PutUint64(raw[32+8*i:], v)
	}
	got, ok := decodeWineObject(q, raw)
	if !ok || got != (wineObject{32, 134430111297746250, 2626, 17123}) {
		t.Fatal(got)
	}
	if _, ok = decodeWineObject(w, raw); ok {
		t.Fatal("a query response cannot install a watch")
	}
	for i := 0; i < 8; i++ {
		for _, wrong := range []uint64{0, ^uint64(0)} {
			altered := append([]byte(nil), raw...)
			binary.LittleEndian.PutUint64(altered[8*i:], wrong)
			if _, ok = decodeWineObject(q, altered); ok {
				t.Fatalf("bad word %d", i)
			}
		}
	}
	for i := 0; i < len(raw); i++ {
		if _, ok = decodeWineObject(q, raw[:i]); ok {
			t.Fatal("truncated")
		}
	}
}

func TestWineProviderBound(t *testing.T) {
	var pins []string
	for _, digit := range []string{"1", "2", "3", "4", "5"} {
		pins = append(pins, "wine:"+strings.Repeat(digit, 64))
	}
	if _, err := parseWineProviders(strings.Join(pins[:4], ",")); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{strings.Join(pins, ","), pins[0] + "00", "wine:", pins[0] + ",proton:" + strings.TrimPrefix(pins[0], "wine:")} {
		if _, err := parseWineProviders(value); err == nil {
			t.Fatal("accepted invalid pins")
		}
	}
}

func TestWineProviderInterruptedWait(t *testing.T) {
	for _, tc := range []struct {
		name       string
		interrupts int
		step       time.Duration
		want       error
		calls      int
	}{
		{"resume", 1, 5 * time.Millisecond, nil, 2},
		{"expired", 1, 12 * time.Millisecond, unix.ETIMEDOUT, 1},
		{"ready too late", 0, 12 * time.Millisecond, unix.ETIMEDOUT, 1},
		{"storm", 4, time.Millisecond, unix.EINTR, 3},
		{"timeout", 0, 0, unix.ETIMEDOUT, 1},
		{"other error", 0, 0, unix.EBADF, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(pair[0])
			defer unix.Close(pair[1])
			req, _ := objectRequest(Socket{Cookie: "6500000000000000", Inode: 32523}, true)
			now := time.Unix(1, 0)
			calls := 0
			err = requestWineObject(pair[0], req, func() time.Time { return now }, func(p []unix.PollFd, ts *unix.Timespec, sig *unix.Sigset_t) (int, error) {
				if len(p) != 1 || int(p[0].Fd) != pair[0] || p[0].Revents != 0 || time.Duration(ts.Nano()) != 12*time.Millisecond-time.Duration(calls)*tc.step {
					t.Fatal(p, ts, calls)
				}
				calls++
				now = now.Add(tc.step)
				if calls == 1 {
					var got [32]byte
					if n, e := unix.Read(pair[1], got[:]); e != nil || n != 32 || got != req {
						t.Fatal(n, e, got)
					}
				}
				if calls <= tc.interrupts {
					p[0].Revents = unix.POLLIN
					return -1, unix.EINTR
				}
				switch tc.name {
				case "timeout":
					return 0, nil
				case "other error":
					return -1, unix.EBADF
				}
				if e := unix.Send(pair[1], []byte{1}, unix.MSG_NOSIGNAL); e != nil {
					t.Fatal(e)
				}
				return unix.Ppoll(p, ts, sig)
			})
			if err != tc.want || calls != tc.calls {
				t.Fatal(err, calls)
			}
			if _, err = unix.Read(pair[1], req[:]); err != unix.EAGAIN {
				t.Fatalf("request repeated: %v", err)
			}
		})
	}
}
