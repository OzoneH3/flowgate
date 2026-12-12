package identity

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestActivityRecheckBindsOneSurvivingNativeDescriptor(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrInet4{}); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	sockets, err := SocketsLimited(2048)
	if err != nil {
		t.Fatal(err)
	}
	var s Socket
	for _, v := range sockets {
		if uint64(v.Inode) == st.Ino {
			s = v
		}
	}
	pid := os.Getpid()
	c := ActivityCollector{cache: map[int]cachedActivityProcess{}}
	p, err := c.inspect(pid, time.Now())
	if err != nil || !exactNativeHolder(p) || s.Inode == 0 {
		t.Fatal(p, s, err)
	}
	key := fmt.Sprintf("socket:[%d]", s.Inode)
	h := Holder{TGID: pid, GroupStart: p.Start, Proven: true, Socket: key, FDPath: fmt.Sprintf("/proc/%d/task/%d/fd/%d", pid, pid, fd)}
	want := map[string][]int{key: {0}}
	for _, test := range []string{"survivor", "changed cookie", "new endpoint", "wrong uid", "namespace", "second row", "short dump", "denied read", "split tables", "unproven", "new process", "different image", "shared", "reuse during dump"} {
		t.Run(test, func(t *testing.T) {
			rows := []ActivityRow{{Socket: s}}
			census := HolderCensus{Complete: true, Holders: []Holder{h}}
			result := holderIdentities{SocketIssues: map[string]string{key: "descriptor_changed"}}
			c.cache[pid] = cachedActivityProcess{p, time.Now()}
			switch test {
			case "denied read":
				result.SocketIssues[key] = "descriptor_unreadable"
			case "split tables":
				census.Holders = append(census.Holders, h)
			case "unproven":
				census.Holders[0].Proven = false
			case "new process":
				census.Holders[0].GroupStart += "0"
			case "different image":
				fake := p
				fake.Application.Revision = "changed"
				fake.ExecutableRevision = "changed"
				fake.Application.Key = ApplicationKey(fake.UID, fake.Application)
				c.cache[pid] = cachedActivityProcess{fake, time.Now()}
			case "shared":
				rows[0].Owners = []string{"other"}
			}
			c.recheckNativeDescriptors(rows, want, census, result, func(limit int) ([]Socket, error) {
				if limit != 2048 {
					t.Fatal(limit)
				}
				fresh := s
				switch test {
				case "changed cookie":
					fresh.Cookie = "aaaaaaaaaaaaaaaa"
				case "new endpoint":
					fresh.Local = fresh.Remote
				case "wrong uid":
					fresh.UID++
				case "namespace":
					fresh.NetNS += "1"
				case "second row":
					return []Socket{s, s}, nil
				case "short dump":
					return []Socket{s}, unix.EIO
				case "reuse during dump":
					other, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
					if e != nil {
						t.Fatal(e)
					}
					defer unix.Close(other)
					if e = unix.Dup3(other, fd, unix.O_CLOEXEC); e != nil {
						t.Fatal(e)
					}
				}
				return []Socket{fresh}, nil
			})
			r := rows[0]
			if test == "survivor" {
				if r.CheckedHolder == nil || r.CheckedHolder.PID != pid || r.CheckedHolder.Start != p.Start || r.CheckedHolder.Executable != p.Executable ||
					len(r.Owners) != 0 || r.DisplayApplication != nil || r.RuntimeApplication != nil {
					t.Fatal(r)
				}
			} else if r.CheckedHolder != nil {
				t.Fatal("unconfirmed holder", r)
			}
		})
	}
}
