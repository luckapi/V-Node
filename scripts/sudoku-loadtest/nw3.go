package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/luckapi/v-node/internal/kernel/singbox/nw3"
	"github.com/ohmycggk/nowhere-go/vector"
	"github.com/ohmycggk/nowhere-go/wire"
)

func nw3TCPDialer(addr, echo, certPath string) (func(int, bool) (net.Conn, error), error) {
	pem, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("invalid NW3 test certificate")
	}
	tlsConfig := &tls.Config{
		RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13,
		NextProtos: []string{wire.ALPN},
	}
	endpoint, err := netip.ParseAddrPort(echo)
	if err != nil {
		return nil, err
	}
	target, err := wire.NewIPTarget(endpoint.Addr(), endpoint.Port())
	if err != nil {
		return nil, err
	}
	return func(id int, _ bool) (net.Conn, error) {
		key, err := nw3.SharedKey(userUUID(id))
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		client, err := vector.New(vector.Config{
			SharedKey: key, PortalAddr: addr, Morph: true, TLS: tlsConfig,
			DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				if err == nil {
					deadline, _ := ctx.Deadline()
					_ = conn.SetDeadline(deadline)
				}
				return conn, err
			},
		})
		if err != nil {
			return nil, err
		}
		conn, err := client.OpenTCP(ctx, target)
		if err == nil {
			_ = conn.SetDeadline(time.Time{})
		}
		return conn, err
	}, nil
}
