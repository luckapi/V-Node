package hop

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	nft "github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"golang.org/x/sys/unix"
)

func checkSockets(s span) error {
	for _, path := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		defer f.Close()
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			fields := strings.Fields(scan.Text())
			if len(fields) < 2 {
				continue
			}
			_, p, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			v, err := strconv.ParseInt(p, 16, 32)
			if err != nil {
				return err
			}
			if int(v) >= s.low && int(v) <= s.high {
				return fmt.Errorf("UDP port %d already bound", v)
			}
		}
		if err := scan.Err(); err != nil {
			return err
		}
	}
	return nil
}

func name(raw string, port int) string { return fmt.Sprintf("xbhop_%s_%d", raw, port) }

func install(r span, port int, old string, oldPort int) (func() error, error) {
	// Serialize cooperating nodes in the same network namespace.
	guard, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@xbnode-hop-install", Net: "unix"})
	if err != nil {
		return nil, err
	}
	defer guard.Close()
	if err = checkSockets(r); err != nil {
		return nil, err
	}
	c, err := nft.New(nft.AsLasting())
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.CloseLasting()
		}
	}()
	tables, err := c.ListTablesOfFamily(nft.TableFamilyIPv4)
	if err != nil {
		return nil, err
	}
	for _, t := range tables {
		if !strings.HasPrefix(t.Name, "xbhop_") || old != "" && t.Name == name(old, oldPort) {
			continue
		}
		raw, _, _ := strings.Cut(strings.TrimPrefix(t.Name, "xbhop_"), "_")
		other, e := parse(raw)
		if e == nil && other.low <= r.high && r.low <= other.high {
			return nil, fmt.Errorf("UDP range conflicts with %s", t.Name)
		}
	}
	// NFT_TABLE_F_OWNER ties cleanup to this netlink socket, even on SIGKILL.
	const owner = 2
	table := c.CreateTable(&nft.Table{Name: name(fmt.Sprintf("%d-%d", r.low, r.high), port), Family: nft.TableFamilyIPv4, Flags: owner})
	chain := c.AddChain(&nft.Chain{Name: "inbound", Table: table, Type: nft.ChainTypeNAT, Hooknum: nft.ChainHookPrerouting, Priority: nft.ChainPriorityRef(-99)})
	be := binaryutil.BigEndian
	c.AddRule(&nft.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: be.PutUint16(uint16(r.low))},
		&expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: be.PutUint16(uint16(r.high))},
		&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagDADDR: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
		&expr.Counter{},
		&expr.Immediate{Register: 1, Data: be.PutUint16(uint16(port))},
		&expr.Redir{RegisterProtoMin: 1, RegisterProtoMax: 1},
	}})
	if err = c.Flush(); err != nil {
		return nil, fmt.Errorf("install nftables UDP redirect: %w", err)
	}
	ok = true
	return c.CloseLasting, nil
}
