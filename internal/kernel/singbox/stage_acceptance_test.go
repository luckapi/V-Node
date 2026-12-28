//go:build with_quic && with_utls && linux

package singbox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/kernel/singbox/nw3"
	"github.com/luckapi/v-node/internal/model"
	"github.com/ohmycggk/nowhere-go/vector"
	"github.com/ohmycggk/nowhere-go/wire"
)

// Run in a private Linux network namespace. Only localhost is in the SAN.
func TestStageNW3(t *testing.T) {
	cert := runtimeCertificate(t)
	user := model.UserSpec{ID: 17, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}
	key, err := nw3.SharedKey(user.UUID)
	if err != nil {
		t.Fatal(err)
	}
	target := nw3Echo(t, "tcp")
	pool := func(c kernel.TLSCert) *x509.CertPool {
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM(c.CertPEM) {
			t.Fatal("certificate")
		}
		return p
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.2"} {
		t.Run(host, func(t *testing.T) {
			l, e := net.Listen("tcp", host+":0")
			if e != nil {
				t.Fatal(e)
			}
			addr := l.Addr().String()
			node := model.NodeSpec{Protocol: "nw3", ListenIP: host, ServerPort: l.Addr().(*net.TCPAddr).Port,
				Network: "tcp", TLS: 1, ServerName: "localhost",
				NetworkSettings:  map[string]any{"nw3_version": "3.6.1", "morph": false},
				CustomRouteRules: []model.CustomRouteRule{{Match: model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}}, Action: model.RouteAction{Type: "direct"}}}}
			l.Close()
			s := New(config.KernelConfig{LogLevel: "error", ConfigDir: t.TempDir()})
			users := []model.UserSpec{user}
			if e = s.Start(&node, users, cert); e != nil {
				t.Fatal(e)
			}
			defer s.Stop()
			open := func(sni string, trust kernel.TLSCert) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				client, e := vector.New(vector.Config{SharedKey: key, PortalAddr: addr, TLS: &tls.Config{RootCAs: pool(trust), ServerName: sni, MinVersion: tls.VersionTLS13, NextProtos: []string{wire.ALPN}}, DialTCP: func(ctx context.Context, a string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", a)
				}})
				if e != nil {
					return nil, e
				}
				t.Cleanup(func() { client.Close() })
				return client.OpenTCP(ctx, target)
			}
			echo := func(c net.Conn) error {
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, e := c.Write([]byte("ack")); e != nil {
					return e
				}
				var b [3]byte
				if _, e := io.ReadFull(c, b[:]); e != nil {
					return e
				}
				if string(b[:]) != "ack" {
					return fmt.Errorf("bad echo")
				}
				return nil
			}
			probe := func(name string, trust kernel.TLSCert, want bool) {
				t.Helper()
				c, e := open(name, trust)
				if e == nil {
					e = echo(c)
					c.Close()
				}
				if (e == nil) != want {
					t.Fatalf("SNI=%s want=%v err=%v", name, want, e)
				}
			}
			probe("localhost", cert, true)
			probe("wrong.test", cert, false)
			rotated := runtimeCertificate(t)
			if e = s.Reload(&node, users, rotated); e != nil {
				t.Fatal(e)
			}
			probe("localhost", rotated, true)
			probe("localhost", cert, false)
			guarded := node
			guarded.CustomRoutes = []M{{"xb_block": "global", "local_guard": true}}
			if e = s.Reload(&guarded, users, rotated); e != nil {
				t.Fatal(e)
			}
			probe("localhost", rotated, false)
			if g, _ := s.BlockHits(); g == 0 {
				t.Fatal("guard did not account for rejected echo")
			}
			if e = s.Reload(&node, users, rotated); e != nil {
				t.Fatal(e)
			}
			c, e := open("localhost", rotated)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			if e = echo(c); e != nil {
				t.Fatal(e)
			}
			if _, _, e = s.UpdateUsers(nil); e != nil {
				t.Fatal(e)
			}
			if e = echo(c); e == nil {
				t.Fatal("revoked session still active")
			}
			probe("localhost", rotated, false)
			if _, _, e = s.UpdateUsers(users); e != nil {
				t.Fatal(e)
			}
			probe("localhost", rotated, true)
		})
	}
}
