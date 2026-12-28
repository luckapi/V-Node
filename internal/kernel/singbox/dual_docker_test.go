package singbox

import (
	"bytes"
	"context"
	"fmt"
	"github.com/luckapi/v-node/internal/device"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/model"
	"github.com/luckapi/v-node/internal/panel"
	"github.com/google/uuid"
	Mx "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

type labSource struct {
	N.Dialer
	index int
}

func (d labSource) DialContext(ctx context.Context, network string, dst Mx.Socksaddr) (net.Conn, error) {
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(d.index+2))}
	return (&net.Dialer{LocalAddr: local}).DialContext(ctx, network, dst.String())
}

// Two separate kernel processes, one subscription, one disposable panel DB.
func TestDualDocker(t *testing.T) {
	dir := os.Getenv("LAB_SYNC")
	if dir == "" {
		t.Skip("requires isolated Panel lab")
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	index, e := strconv.Atoi(os.Getenv("LAB_INDEX"))
	must(e)
	node, e := strconv.Atoi(os.Getenv("LAB_SOURCE"))
	must(e)
	uid, e := strconv.Atoi(os.Getenv("LAB_USER"))
	must(e)
	barrier := func(name string) {
		must(os.WriteFile(fmt.Sprintf("%s/%s%d", dir, name, index), nil, 0600))
		for range 500 {
			if _, e := os.Stat(fmt.Sprintf("%s/%s%d", dir, name, 1-index)); e == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("barrier timeout", name)
	}
	c := panel.NewClient(config.PanelConfig{URL: os.Getenv("LAB_URL"), NodeID: node, Token: os.Getenv("LAB_AGENT"), BearerToken: true})
	c.AcceptEgress = true
	hs, e := c.Handshake()
	must(e)
	cfg := config.KernelConfig{Type: "singbox", LogLevel: "error", ConfigDir: t.TempDir()}
	nc, e := c.GetConfig()
	must(e)
	spec, e := model.NodeSpecFromPanelValidated(nc, cfg)
	must(e)
	spec.ListenIP = "127.0.0.1"
	spec.ServerPort += index
	spec.CustomRouteRules = []model.CustomRouteRule{{Match: model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}}, Action: model.RouteAction{Type: "direct"}}}
	pull := func() []model.UserSpec {
		c.ResetETags()
		u, e := c.GetUsers()
		must(e)
		return model.UserSpecsFromPanel(u)
	}
	users := pull()
	var key string
	for _, u := range users {
		if u.ID == uid && u.DeviceLimit == map[bool]int{true: 2, false: 1}[os.Getenv("LAB_RESTORED") < "2"] {
			key = u.UUID
		}
	}
	if key == "" {
		t.Fatal("missing user or device limit")
	}
	phase := os.Getenv("LAB_RESTORED")
	source := index
	if phase == "5" {
		source += 2
		if index == 1 {
			barrier("oldest")
		}
	}
	if phase == "2" || phase == "3" || phase == "4" {
		if phase == "3" || phase == "4" {
			source = 0
		} else if index == 1 {
			barrier("lease")
		}
	}
	gate := c.DeviceGate(hs)
	if gate == nil {
		t.Fatal("Panel lease negotiation failed")
	}
	go gate.Run(t.Context())
	s := New(cfg)
	s.SetDeviceGate(&device.Gate{Panel: gate})
	s.SetDeviceLimitFunc(func(id string) (int, bool) { return 1, id == key })
	must(s.Start(spec, users, kernel.TLSCert{}))
	defer s.Stop()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	must(e)
	defer l.Close()
	go func() {
		conn, e := l.Accept()
		if e == nil {
			defer conn.Close()
			io.Copy(conn, conn)
		}
	}()
	d := socks.NewClient(labSource{N.SystemDialer, source}, Mx.ParseSocksaddr(fmt.Sprintf("127.0.0.1:%d", spec.ServerPort)), socks.Version5, key, key)
	stream, e := d.DialContext(t.Context(), "tcp", Mx.ParseSocksaddr(l.Addr().String()))
	must(e)
	defer stream.Close()
	buf := bytes.Repeat([]byte("a"), 512)
	must(stream.SetDeadline(time.Now().Add(3 * time.Second)))
	_, e = stream.Write(buf)
	must(e)
	_, e = io.ReadFull(stream, buf)
	if phase == "2" && index == 1 {
		if e == nil || os.IsTimeout(e) {
			t.Fatal("expected second IP rejection", e)
		}
		barrier("denied")
		return
	}
	if e != nil {
		g, n := s.BlockHits()
		t.Fatalf("echo: %v, blocks=%d/%d", e, g, n)
	}
	if phase == "2" {
		barrier("lease")
		barrier("denied")
	}
	if phase == "5" {
		if index == 0 {
			barrier("oldest")
		}
		barrier("grace")
		must(stream.SetDeadline(time.Now().Add(9 * time.Second)))
		if index == 0 {
			if _, err := stream.Read(buf); err == nil || os.IsTimeout(err) {
				t.Fatal("oldest stream not disconnected", err)
			}
			if drop, ok := gate.Acquire(t.Context(), uid, "127.0.0.4", 1); ok {
				drop()
				t.Fatal("evicted IP reclaimed full slot")
			}
		} else {
			time.Sleep(6 * time.Second)
			_, err := stream.Write(buf)
			must(err)
			_, err = io.ReadFull(stream, buf)
			must(err)
		}
		return
	}
	if phase == "4" {

		barrier("shared")

		stream.SetDeadline(time.Now().Add(8 * time.Second))
		if _, e = stream.Read(buf); e == nil || os.IsTimeout(e) {
			t.Fatal("not disconnected", e)
		}
		if _, ok := gate.Acquire(t.Context(), uid, "127.0.0.2", 1); ok {
			t.Fatal("reclaimed during hold")
		}
		return
	}
	if phase != "0" {
		return
	}
	barrier("connected")
	m, _, _, e := s.GetUserTraffic(t.Context())
	must(e)
	// Echo completion may precede the other goroutine's accounting update.
	deadline := time.Now().Add(time.Second)
	for (m[uid][0] < 512 || m[uid][1] < 512) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		m, _, _, e = s.GetUserTraffic(t.Context())
		must(e)
	}
	if m[uid] != [2]int64{512, 512} {
		t.Fatal("unexpected accounting", m[uid])
	}
	batch := uuid.NewString()
	for range 2 {
		must(c.ReportBatch(batch, m, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil))
	}
	barrier("sent")
	next := pull()
	for _, u := range next {
		if u.ID == uid {
			t.Fatal("over quota user still authorized")
		}
	}
	_, _, e = s.UpdateUsers(next)
	must(e)
	// Mirror service.applyUserUpdate: removing credentials alone does not
	// close existing SOCKS streams.
	must(s.CloseUserConnections(t.Context(), key))
	stream.SetDeadline(time.Now().Add(time.Second))
	if _, e = stream.Write(buf); e == nil {
		_, e = stream.Read(buf)
		if e == nil || os.IsTimeout(e) {
			t.Fatal("no confirmed close", e)
		}
	}
}
