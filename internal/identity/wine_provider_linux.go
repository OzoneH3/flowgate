package identity

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Only the operator can select a provider build. The label is for display.
// The daemon compares the digest to /proc/PID/exe at observer attachment.
func parseWineProviders(value string) (map[string]string, error) {
	if value == "" {
		return nil, nil
	}
	builds := make(map[string]string)
	for _, item := range strings.Split(value, ",") {
		kind, hash, ok := strings.Cut(item, ":")
		decoded, err := hex.DecodeString(hash)
		if !ok || (kind != "wine" && kind != "proton") || err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != hash || builds[hash] != "" || len(builds) >= 4 {
			return nil, errors.New("expected 1..4 distinct wine:sha256 or proton:sha256 server digests")
		}
		builds[hash] = kind
	}
	return builds, nil
}

const wineObjectMagic = 0x31475746

type wineObject struct {
	windows uint32
	created uint64
	client  int
	channel uint32
}

func objectRequest(s Socket, watch bool) (request [32]byte, ok bool) {
	var raw [8]byte
	if len(s.Cookie) != 16 || s.Inode == 0 {
		return request, false
	}
	if _, err := hex.Decode(raw[:], []byte(s.Cookie)); err != nil {
		return request, false
	}
	// inet_diag carries the native low and high u32 words, in that order.
	cookie := uint64(binary.NativeEndian.Uint32(raw[:4])) | uint64(binary.NativeEndian.Uint32(raw[4:]))<<32
	if cookie == 0 || cookie == math.MaxUint64 {
		return request, false
	}
	op := uint64(1)
	if watch {
		op = 2
	}
	for i, v := range [...]uint64{wineObjectMagic, op, cookie, uint64(s.Inode)} {
		binary.LittleEndian.PutUint64(request[8*i:], v)
	}
	return request, true
}

func decodeWineObject(request [32]byte, reply []byte) (wineObject, bool) {
	if len(reply) != 64 || !bytes.Equal(request[:], reply[:32]) {
		return wineObject{}, false
	}
	wid := binary.LittleEndian.Uint64(reply[32:])
	created := binary.LittleEndian.Uint64(reply[40:])
	pid := binary.LittleEndian.Uint64(reply[48:])
	inode := binary.LittleEndian.Uint64(reply[56:])
	if wid == 0 || wid > math.MaxUint32 || created == 0 || created > math.MaxInt64 || pid == 0 || pid > math.MaxInt32 || inode == 0 || inode > math.MaxUint32 {
		return wineObject{}, false
	}
	return wineObject{uint32(wid), created, int(pid), uint32(inode)}, true
}

// The address is only a rendezvous hint. Both peer and actual message
// credentials must name the pinned non-root server. No descriptors are
// received from the runtime. An accepted watch is owned by one permission.
func queryWineObject(b Process, s Socket, watch bool) (wineObject, int, error) {
	request, ok := objectRequest(s, watch)
	if !ok || b.PID <= 0 || b.UID == 0 || b.PIDNS != link("/proc/self/ns/pid") || b.NetNS != NetNS() {
		return wineObject{}, -1, errors.New("unverified local server or socket")
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return wineObject{}, -1, err
	}
	keep := false
	defer func() {
		if !keep {
			unix.Close(fd)
		}
	}()
	addr := &unix.SockaddrUnix{Name: fmt.Sprintf("@flowgate.wine.v1.%d", b.PID)}
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		return wineObject{}, -1, err
	}
	if err = unix.Connect(fd, addr); err != nil {
		return wineObject{}, -1, err
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || int(peer.Pid) != b.PID || peer.Uid != b.UID {
		return wineObject{}, -1, errors.New("provider peer changed")
	}
	if err = requestWineObject(fd, request, time.Now, unix.Ppoll); err != nil {
		return wineObject{}, -1, err
	}
	var raw [64]byte
	control := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	n, m, flags, _, err := unix.Recvmsg(fd, raw[:], control, unix.MSG_CMSG_CLOEXEC)
	// Even a malformed response must not leak ancillary descriptors.
	messages, parseErr := unix.ParseSocketControlMessage(control[:max(0, m)])
	for _, msg := range messages {
		if msg.Header.Level == unix.SOL_SOCKET && msg.Header.Type == unix.SCM_RIGHTS {
			extra, _ := unix.ParseUnixRights(&msg)
			for _, i := range extra {
				unix.Close(i)
			}
		}
	}
	if err != nil || parseErr != nil || len(messages) != 1 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n != len(raw) {
		return wineObject{}, -1, errors.New("no exclusive Windows socket handle")
	}
	sender, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil || *sender != *peer {
		return wineObject{}, -1, errors.New("provider sender changed")
	}
	obj, ok := decodeWineObject(request, raw[:])
	if !ok || obj.client == b.PID {
		return wineObject{}, -1, errors.New("invalid execution snapshot")
	}
	if watch {
		keep = true
		return obj, fd, nil
	}
	return obj, -1, nil
}

// A watch request allocates server state. Send it exactly once. A signal can
// interrupt the wait, but must never restart either the request or the budget.
func requestWineObject(fd int, request [32]byte, now func() time.Time, wait func([]unix.PollFd, *unix.Timespec, *unix.Sigset_t) (int, error)) error {
	if err := unix.Send(fd, request[:], unix.MSG_NOSIGNAL); err != nil {
		return err
	}
	deadline := now().Add(12 * time.Millisecond)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for attempt := 0; attempt < 3; attempt++ {
		left := deadline.Sub(now())
		if left <= 0 {
			return unix.ETIMEDOUT
		}
		timeout := unix.NsecToTimespec(int64(left))
		poll[0].Revents = 0
		n, err := wait(poll, &timeout, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 || !now().Before(deadline) {
			return unix.ETIMEDOUT
		}
		if n != 1 || poll[0].Revents&unix.POLLIN == 0 {
			return errors.New("provider unavailable")
		}
		return nil
	}
	return unix.EINTR
}
