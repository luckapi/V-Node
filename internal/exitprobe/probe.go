// Package exitprobe tests one explicitly configured SOCKS5 endpoint.
// Keep in sync between Panel and V-Node (checked by make egress-lab).
package exitprobe

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	S "github.com/sagernet/sing/protocol/socks/socks5"
)

type Target struct {
	Host, Username, Password string
	Port                     int
}
type Job struct {
	ID     string
	Target Target
}
type Result struct {
	Status                                     string
	Latency                                    int64
	IP, Country                                string
	Connected, Authenticated, Domain, TCP, UDP bool
}
type Reply struct {
	ID     string
	Result Result
}

func (r Result) Valid() bool {
	switch r.Status {
	case "resolve", "blocked", "connect", "auth", "domain", "https", "udp", "ok":
	default:
		return false
	}
	if r.Country != "" && (len(r.Country) != 2 || strings.Trim(r.Country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "") {
		return false
	}
	if r.IP != "" {
		a, e := netip.ParseAddr(r.IP)
		if e != nil || !public(a) {
			return false
		}
	}
	return r.Latency >= 0 && r.Latency <= 9000 && (r.Status != "ok" || r.Connected && r.Authenticated && r.Domain && r.TCP && r.UDP && r.IP != "")
}
func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return false
	}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "168.63.129.16/32", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "2001:db8::/32"} {
		if netip.MustParsePrefix(s).Contains(a) {
			return false
		}
	}
	return true
}

// Resolve once at the testing source, then pin both connections to one public IP.
func Run(ctx context.Context, t Target) Result {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if t.Port < 1 || t.Port > 65535 || len(t.Host) > 253 || t.Host == "" || len(t.Username) > 255 || len(t.Password) > 255 || (t.Username == "") != (t.Password == "") {
		return Result{Status: "blocked"}
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", t.Host)
	if e != nil || len(ips) == 0 {
		return Result{Status: "resolve"}
	}
	for _, ip := range ips {
		if !public(ip) {
			return Result{Status: "blocked"}
		}
	}
	for _, ip := range ips {
		r := probe(ctx, t, netip.AddrPortFrom(ip.Unmap(), uint16(t.Port)), &tls.Config{ServerName: "www.cloudflare.com", MinVersion: tls.VersionTLS12})
		if r.Connected || ctx.Err() != nil {
			return r
		}
	}
	return Result{Status: "connect"}
}

func login(c net.Conn, t Target) bool {
	method := S.AuthTypeNotRequired
	if t.Username != "" {
		method = S.AuthTypeUsernamePassword
	}
	if S.WriteAuthRequest(c, S.AuthRequest{Methods: []byte{method}}) != nil {
		return false
	}
	rd := bufio.NewReader(c)
	a, e := S.ReadAuthResponse(rd)
	if e != nil || a.Method != method {
		return false
	}
	if method == S.AuthTypeNotRequired {
		return true
	}
	if S.WriteUsernamePasswordAuthRequest(c, S.UsernamePasswordAuthRequest{Username: t.Username, Password: t.Password}) != nil {
		return false
	}
	res, e := S.ReadUsernamePasswordAuthResponse(rd)
	return e == nil && res.Status == S.UsernamePasswordStatusSuccess
}
func probe(ctx context.Context, t Target, addr netip.AddrPort, conf *tls.Config) (r Result) {
	var d = net.Dialer{Timeout: 3 * time.Second}
	start := time.Now()
	c, e := d.DialContext(ctx, "tcp", addr.String())
	if e != nil {
		return Result{Status: "connect"}
	}
	defer c.Close()
	r = Result{Connected: true, Latency: max(1, time.Since(start).Milliseconds()), Status: "auth"}
	end, _ := ctx.Deadline()
	c.SetDeadline(end)
	if !login(c, t) {
		return r
	}
	r.Authenticated = true
	// HTTPS and UDP use separate SOCKS connections. A blocked trace site
	// must not mask a working UDP relay.
	packet := make(chan bool, 1)
	go func() { packet <- udp(ctx, t, addr) }()
	defer func() {
		r.UDP = <-packet
		if r.TCP && r.UDP {
			r.Status = "ok"
		}
	}()
	r.Status = "domain"
	if S.WriteRequest(c, S.Request{Command: S.CommandConnect, Destination: M.ParseSocksaddr(conf.ServerName + ":443")}) != nil {
		return r
	}
	reply, e := S.ReadResponse(bufio.NewReader(c))
	if e != nil || reply.ReplyCode != S.ReplyCodeSuccess {
		return r
	}
	r.Domain = true
	r.Status = "https"
	secure := tls.Client(c, conf)
	if secure.HandshakeContext(ctx) != nil {
		return r
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+conf.ServerName+"/cdn-cgi/trace", nil)
	req.Close = true
	if req.Write(secure) != nil {
		return r
	}
	res, e := http.ReadResponse(bufio.NewReader(io.LimitReader(secure, 16384)), req)
	if e != nil {
		return r
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return r
	}
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "ip":
			if ip, e := netip.ParseAddr(v); e == nil && public(ip) {
				r.IP = ip.String()
			}
		case "loc":
			if len(v) == 2 && strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" {
				r.Country = v
			}
		}
	}
	if r.IP == "" || sc.Err() != nil {
		return r
	}
	r.TCP = true
	r.Status = "udp"
	return r
}

// Only use the authenticated peer's UDP relay. Do not follow an arbitrary
// BND.ADDR to another host or accept a TCP response as proof of UDP.
func udp(ctx context.Context, t Target, addr netip.AddrPort) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	d := net.Dialer{}
	c, e := d.DialContext(ctx, "tcp", addr.String())
	if e != nil {
		return false
	}
	defer c.Close()
	end, _ := ctx.Deadline()
	c.SetDeadline(end)
	if !login(c, t) || S.WriteRequest(c, S.Request{Command: S.CommandUDPAssociate, Destination: M.ParseSocksaddr("0.0.0.0:0")}) != nil {
		return false
	}
	res, e := S.ReadResponse(bufio.NewReader(c))
	if e != nil || res.ReplyCode != S.ReplyCodeSuccess || res.Bind.Port == 0 || res.Bind.IsDomain() || (!res.Bind.Addr.IsUnspecified() && res.Bind.Addr.Unmap() != addr.Addr()) {
		return false
	}
	conn, e := d.DialContext(ctx, "udp", netip.AddrPortFrom(addr.Addr(), res.Bind.Port).String())
	if e != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(end)
	dst := M.ParseSocksaddr("1.1.1.1:53")
	pc := socks.NewAssociatePacketConn(conn, dst, c)
	var q, a dns.Msg
	q.SetQuestion("example.com.", dns.TypeA)
	raw, e := q.Pack()
	if e != nil {
		return false
	}
	if _, e = pc.Write(raw); e != nil {
		return false
	}
	buf := make([]byte, 4096)
	n, from, e := pc.ReadFrom(buf)
	return e == nil && from != nil && from.String() == dst.String() && a.Unpack(buf[:n]) == nil && a.Response && a.Id == q.Id && len(a.Question) == 1 && a.Question[0] == q.Question[0]
}
