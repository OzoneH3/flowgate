package readiness

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nft's JSON representation of an xt match or target omits its masks.
// Read the rule by handle from the same namespace. Keep the existing
// independent startup checks (including the nft-backed xt export).
var needMarkProof = errors.New("phase-a opaque mark needs kernel confirmation")

type markRule struct {
	family, table, chain string
	handle               uint64
	names                []string
}

func checkOpaqueRules(ctx context.Context, boundary string) error {
	ctx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	until, _ := ctx.Deadline()
	if err = c.SetDeadline(until); err != nil {
		return err
	}
	return stableMarkProof(ctx, boundary, func() (uint32, error) {
		attrs, err := nftRead(c, unix.NFPROTO_UNSPEC, unix.NFT_MSG_GETGEN, unix.NFT_MSG_NEWGEN, nil)
		if err != nil {
			return 0, err
		}
		id := attrs[unix.NFTA_GEN_ID]
		if len(id) != 4 {
			return 0, errors.New("missing nft generation")
		}
		return binary.BigEndian.Uint32(id), nil
	}, func() ([]byte, error) { return Run(ctx, "nft", "-j", "list", "ruleset") }, func(r markRule) error { return r.verify(c) })
}

func stableMarkProof(ctx context.Context, boundary string, generation func() (uint32, error), snapshot func() ([]byte, error), proof func(markRule) error) error {
	before, err := generation()
	if err != nil {
		return err
	}
	b, err := snapshot()
	if err != nil {
		return err
	}
	count := 0
	if err = inspectGuestRules(b, boundary, func(r markRule) error {
		count++
		if count > 64 || ctx.Err() != nil {
			return errors.New("mark inspection limit")
		}
		return proof(r)
	}); err != nil {
		return err
	}
	after, err := generation()
	if err != nil {
		return err
	}
	if count == 0 || before != after {
		return errors.New("phase-a nft ownership changed while inspecting")
	}
	return ctx.Err()
}

// All NFTA integers use network byte order. The xt private payload uses
// the kernel's native byte order (linux/netfilter/xt_connmark.h).
func nftRead(c *netlink.Conn, family byte, get, want uint16, attrs []netlink.Attribute) (map[uint16][]byte, error) {
	b, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return nil, err
	}
	typ := func(v uint16) netlink.HeaderType { return netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | v) }
	m, err := c.Execute(netlink.Message{Header: netlink.Header{Type: typ(get), Flags: netlink.Request}, Data: append([]byte{family, 0, 0, 0}, b...)})
	if err != nil {
		return nil, err
	}
	if len(m) != 1 || m[0].Header.Type != typ(want) || m[0].Header.Flags&netlink.DumpInterrupted != 0 ||
		len(m[0].Data) < 4 || m[0].Data[0] != family || m[0].Data[1] != 0 {
		return nil, errors.New("invalid nft ownership reply")
	}
	return fields(m[0].Data[4:])
}

// Reject missing or duplicate data before interpreting a rule.
func fields(b []byte) (map[uint16][]byte, error) {
	attrs, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		return nil, err
	}
	m := make(map[uint16][]byte, len(attrs))
	for _, a := range attrs {
		t := a.Type &^ (netlink.Nested | netlink.NetByteOrder)
		if _, ok := m[t]; ok {
			return nil, errors.New("ambiguous nft attribute")
		}
		m[t] = a.Data
	}
	return m, nil
}

func (r markRule) verify(c *netlink.Conn) error {
	family := map[string]byte{"ip": unix.NFPROTO_IPV4, "ip6": unix.NFPROTO_IPV6}[r.family]
	if family == 0 || r.handle == 0 || r.table == "" || r.chain == "" || strings.IndexByte(r.table+r.chain, 0) >= 0 {
		return errors.New("incomplete xt rule locator")
	}
	key := []netlink.Attribute{
		{Type: unix.NFTA_RULE_TABLE, Data: []byte(r.table + "\x00")},
		{Type: unix.NFTA_RULE_CHAIN, Data: []byte(r.chain + "\x00")},
		{Type: unix.NFTA_RULE_HANDLE, Data: binary.BigEndian.AppendUint64(nil, r.handle)},
	}
	attrs, err := nftRead(c, family, unix.NFT_MSG_GETRULE, unix.NFT_MSG_NEWRULE, key)
	if err != nil {
		return err
	}
	return r.check(attrs)
}

func (r markRule) check(attrs map[uint16][]byte) error {
	h := attrs[unix.NFTA_RULE_HANDLE]
	if string(attrs[unix.NFTA_RULE_TABLE]) != r.table+"\x00" || string(attrs[unix.NFTA_RULE_CHAIN]) != r.chain+"\x00" ||
		len(h) != 8 || binary.BigEndian.Uint64(h) != r.handle {
		return errors.New("xt rule identity changed")
	}
	exprs, err := netlink.UnmarshalAttributes(attrs[unix.NFTA_RULE_EXPRESSIONS])
	if err != nil {
		return err
	}
	var seen []string
	for _, expr := range exprs {
		if expr.Type&^netlink.Nested != unix.NFTA_LIST_ELEM {
			return errors.New("invalid nft expression list")
		}
		e, err := fields(expr.Data)
		if err != nil {
			return err
		}
		name := string(e[unix.NFTA_EXPR_NAME])
		if name != "match\x00" && name != "target\x00" {
			continue
		}
		xt, err := fields(e[unix.NFTA_EXPR_DATA])
		if err != nil {
			return err
		}
		// NFTA_{MATCH,TARGET}_{NAME,REV,INFO} share these numbers.
		const xtName, xtRev, xtInfo = 1, 2, 3
		switch n := string(xt[xtName]); n {
		case "CLASSIFY\x00":
			return errors.New("xt priority owner")
		case "connmark\x00", "CONNMARK\x00":
			if len(xt) != 3 || len(xt[xtRev]) != 4 || !validXT(name, n, binary.BigEndian.Uint32(xt[xtRev]), xt[xtInfo]) {
				return fmt.Errorf("unproven %s revision or masks", n[:len(n)-1])
			}
			seen = append(seen, n[:len(n)-1])
		}
	}
	if len(seen) == 0 || !slices.Equal(seen, r.names) {
		return errors.New("xt mark expressions disagree")
	}
	return nil
}

// Only admit explicit masked matches and unshifted, symmetric SAVE/RESTORE.
// A full copy, SET, unequal masks or even one owned bit remains unsupported.
func validXT(kind, name string, rev uint32, b []byte) bool {
	word := binary.NativeEndian.Uint32
	switch {
	case kind == "match\x00" && name == "connmark\x00" && rev == 1:
		if len(b) != 12 && len(b) != 16 {
			return false
		}
		mask := word(b[4:8])
		return mask != 0 && mask&guestCTMask == 0 && word(b[:4])&^mask == 0 && b[8] <= 1
	case kind == "target\x00" && name == "CONNMARK\x00" && (rev == 1 || rev == 2):
		if len(b) != 16 {
			return false
		}
		mask := word(b[4:8])
		mode := b[12]
		if rev == 2 {
			if b[12] > 1 || b[13] != 0 {
				return false
			}
			mode = b[14]
		}
		return (mode == 1 || mode == 2) && word(b[:4]) == 0 && mask != 0 && mask == word(b[8:12]) && mask&guestCTMask == 0
	}
	return false
}
