package exitprobe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
	S "github.com/sagernet/sing/protocol/socks/socks5"
)

func TestPrivateProbe(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1", "::ffff:10.1.1.1", "169.254.169.254", "100.64.1.1", "192.0.2.1", "fc00::1"} {
		if Run(t.Context(), Target{Host: host, Port: 1080}).Status != "blocked" {
			t.Fatal(host)
		}
	}
}

func TestLocalSOCKS(t *testing.T) {
	trace := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/trace" {
			t.Error("wrong path")
		}
		io.WriteString(w, "ip=1.1.1.1\nloc=AU\n")
	}))
	defer trace.Close()
	roots := x509.NewCertPool()
	roots.AddCert(trace.Certificate())
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	sock, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer sock.Close()
	go func() {
		b := make([]byte, 2048)
		for range 2 {
			n, peer, e := sock.ReadFrom(b)
			if e != nil || n <= 10 {
				return
			}
			var q, a dns.Msg
			if q.Unpack(b[10:n]) != nil || q.Question[0].Name != "example.com." {
				return
			}
			a.SetReply(&q)
			packet, _ := a.Pack()
			sock.WriteTo(append(b[:10], packet...), peer)
		}
	}()
	handle := func(c net.Conn) {
		defer c.Close()
		rd := bufio.NewReader(c)
		if _, e := S.ReadAuthRequest(rd); e != nil {
			return
		}
		S.WriteAuthResponse(c, S.AuthResponse{Method: S.AuthTypeUsernamePassword})
		u, e := S.ReadUsernamePasswordAuthRequest(rd)
		if e != nil {
			return
		}
		if u.Username != "demo" || u.Password != "test" {
			S.WriteUsernamePasswordAuthResponse(c, S.UsernamePasswordAuthResponse{Status: 1})
			return
		}
		S.WriteUsernamePasswordAuthResponse(c, S.UsernamePasswordAuthResponse{})
		r, e := S.ReadRequest(rd)
		if e != nil {
			return
		}
		bind := M.SocksaddrFromNet(sock.LocalAddr())
		if r.Command == S.CommandUDPAssociate {
			S.WriteResponse(c, S.Response{Bind: bind})
			io.Copy(io.Discard, c)
			return
		}
		if r.Destination.String() != "example.com:443" {
			return
		}
		up, e := net.Dial("tcp", trace.Listener.Addr().String())
		if e != nil {
			return
		}
		defer up.Close()
		S.WriteResponse(c, S.Response{Bind: bind})
		go io.Copy(up, c)
		io.Copy(c, up)
	}
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go handle(c)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	test := func(password string) Result {
		return probe(ctx, Target{Username: "demo", Password: password}, netip.MustParseAddrPort(ln.Addr().String()), &tls.Config{ServerName: "example.com", RootCAs: roots})
	}
	if r := test("wrong"); r.Status != "auth" || r.Authenticated {
		t.Fatal(r)
	}
	if r := test("test"); !r.Valid() || r.Status != "ok" || r.IP != "1.1.1.1" || r.Country != "AU" {
		t.Fatal(r)
	}
	r := probe(ctx, Target{Username: "demo", Password: "test"}, netip.MustParseAddrPort(ln.Addr().String()), &tls.Config{ServerName: "unreachable.test", RootCAs: roots})
	if r.Status != "domain" || !r.UDP || r.TCP {
		t.Fatal(r)
	}
}
