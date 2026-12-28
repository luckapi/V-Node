//go:build with_quic && with_utls

package singbox

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/model"
	"github.com/google/uuid"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestTUICFirstPayload(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	port := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	id := uuid.New()
	cert := runtimeCertificate(t)
	s := New(config.KernelConfig{LogLevel: "error", ConfigDir: t.TempDir()})
	node := &model.NodeSpec{Protocol: "tuic", ServerPort: port, CongestionControl: "bbr", CustomRouteRules: []model.CustomRouteRule{{Match: model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}}, Action: model.RouteAction{Type: "direct"}}}}
	if err = s.Start(node, []model.UserSpec{{ID: 1, UUID: id.String()}}, cert); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cfg, err := tls.NewClient(ctx, logger.NOP(), "localhost", option.OutboundTLSOptions{Enabled: true, ServerName: "localhost", Certificate: []string{string(cert.CertPEM)}, ALPN: []string{"h3"}})
	if err != nil {
		t.Fatal(err)
	}
	cl, err := tuic.NewClient(tuic.ClientOptions{Context: ctx, Dialer: N.SystemDialer, ServerAddress: singM.ParseSocksaddr(addr), TLSConfig: cfg, UUID: id, Password: id.String(), CongestionControl: "bbr"})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.CloseWithError(nil)
	target := nw3Echo(t, "tcp")
	c, err := cl.DialConn(ctx, singM.ParseSocksaddr(target.HostPort()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	for _, size := range []int{1024, 4096} {
		payload := bytes.Repeat([]byte{0x3c}, size)
		if _, err = c.Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, size)
		if n, err := io.ReadFull(c, got); err != nil || !bytes.Equal(payload, got) {
			t.Fatalf("echo %d/%d: %v", n, size, err)
		}
	}
}
