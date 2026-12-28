package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/model"
	"github.com/luckapi/v-node/internal/panel"
	"github.com/google/uuid"
	"github.com/miekg/dns"
	Mx "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

// Launched only by Panel's isolated egress-lab Compose project.
func TestEgressDocker(t *testing.T) {
	url := os.Getenv("LAB_URL")
	if url == "" {
		t.Skip("requires egress-lab")
	}
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	number := func(key string) int { v, e := strconv.Atoi(os.Getenv(key)); check(e); return v }
	src, dst, uid := number("LAB_SOURCE"), number("LAB_DEST"), number("LAB_USER")
	const transit = 2147483647
	ctx := t.Context()
	var hits, proxyHits atomic.Int64
	startDNS := func(addr string, hits *atomic.Int64) {
		socket, e := net.ListenPacket("udp4", addr+":53")
		check(e)
		srv := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			if len(q.Question) == 1 && q.Question[0].Qtype == dns.TypeA {
				hits.Add(1)
				m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(127, 0, 0, 1)}}
			}
			w.WriteMsg(m)
		})}
		go srv.ActivateAndServe()
		t.Cleanup(func() { srv.Shutdown() })
	}
	startDNS("127.0.0.2", &hits)
	startDNS("127.0.0.3", &proxyHits)
	tcp, e := net.Listen("tcp4", "127.0.0.1:19333")
	check(e)
	defer tcp.Close()
	udp, e := net.ListenPacket("udp4", "127.0.0.1:19333")
	check(e)
	defer udp.Close()
	go func() {
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, e := udp.ReadFrom(buf)
			if e != nil {
				return
			}
			udp.WriteTo(buf[:n], a)
		}
	}()
	cfg := config.KernelConfig{Type: "singbox", ManagedPanel: true, PanelBlocks: true, LogLevel: "info", ConfigDir: t.TempDir()}
	client := func(id int, key string) *panel.Client {
		c := panel.NewClient(config.PanelConfig{URL: url, NodeID: id, Token: os.Getenv(key), BearerToken: true})
		c.AcceptEgress = true
		c.PanelBlocks = true
		_, e := c.Handshake()
		check(e)
		return c
	}
	in, out := client(src, "LAB_ENTRY"), client(dst, "LAB_EXIT")
	fetch := func(c *panel.Client) *model.NodeSpec {
		nc, e := c.GetConfig()
		check(e)
		if nc == nil {
			t.Fatal("stale ETag")
		}
		s, e := model.NodeSpecFromPanelValidated(nc, cfg)
		check(e)
		return s
	}
	users := func(c *panel.Client) []model.UserSpec {
		u, e := c.GetUsers()
		check(e)
		return model.UserSpecsFromPanel(u)
	}
	entry, exit, ext := New(cfg), New(cfg), New(cfg)
	spec, exitSpec := fetch(in), fetch(out)
	customers, relays := users(in), users(out)
	var key string
	for _, u := range customers {
		if u.ID == uid {
			key = u.UUID
		}
	}
	if key == "" || len(spec.SplitDNS) == 0 || len(exitSpec.CustomRoutes) > 0 {
		t.Fatalf("bootstrap users=%d dns=%d exit routes=%d", len(customers), len(spec.SplitDNS), len(exitSpec.CustomRoutes))
	}
	check(exit.Start(exitSpec, relays, kernel.TLSCert{}))
	defer exit.Stop()
	mock := *exitSpec
	mock.SplitDNS = append([]panel.DNSRule(nil), exitSpec.SplitDNS...)
	mock.SplitDNS[0].Server = "127.0.0.3"
	mock.ServerPort = 19113
	check(ext.Start(&mock, []model.UserSpec{{ID: 77, UUID: "external-user"}}, kernel.TLSCert{}))
	defer ext.Stop()
	check(entry.Start(spec, customers, kernel.TLSCert{}))
	defer entry.Stop()
	dial := socks.NewClient(N.SystemDialer, Mx.ParseSocksaddr("127.0.0.1:19111"), socks.Version5, key, key)
	payload := bytes.Repeat([]byte("ping"), 128)
	echo := func(network, domain string) error {
		timeout, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		c, e := dial.DialContext(timeout, network, Mx.ParseSocksaddr(domain+":19333"))
		if e != nil {
			return e
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, e = c.Write(payload); e != nil {
			return e
		}
		b := make([]byte, len(payload))
		if network == "udp" {
			// The SOCKS wrapper reads the datagram including its address header.
			b = make([]byte, 2048)
			n, err := c.Read(b)
			if err != nil {
				return err
			}
			b = b[:n]
		} else if _, e = io.ReadFull(c, b); e != nil {
			return e
		}
		if !bytes.Equal(b, payload) {
			return fmt.Errorf("payload mismatch")
		}
		return nil
	}
	totals := func(s *SingBox, id int) int64 {
		m, _, _, e := s.GetUserTraffic(ctx)
		check(e)
		return m[id][0] + m[id][1]
	}
	probe := func(domain, via string) {
		t.Helper()
		for _, netw := range []string{"tcp", "udp"} {
			a, b := totals(ext, 77), totals(exit, transit)
			t.Log(netw, domain, via)
			check(echo(netw, domain))
			time.Sleep(40 * time.Millisecond)
			external, relay := totals(ext, 77)-a, totals(exit, transit)-b
			if (external > 0) != (via == "proxy") || (relay > 0) != (via == "relay") {
				t.Fatalf("unexpected path proxy=%d relay=%d", external, relay)
			}
		}
	}
	type rule struct {
		Node          int
		Group, Target string
	}
	var plan struct {
		Revision int
		Proxies  []json.RawMessage
		Rules    []rule
	}
	api := func(method string, want int) {
		t.Helper()
		var body io.Reader
		if method == "PUT" {
			b, e := json.Marshal(plan)
			check(e)
			body = bytes.NewReader(b)
		}
		req, e := http.NewRequest(method, url+"/v1/admin/egress", body)
		check(e)
		req.Header.Set("X-Panel-Admin", os.Getenv("LAB_ADMIN"))
		req.Header.Set("Content-Type", "application/json")
		r, e := http.DefaultClient.Do(req)
		check(e)
		defer r.Body.Close()
		if r.StatusCode != want {
			t.Fatalf("egress %s: %d", method, r.StatusCode)
		}
		if want == 200 {
			check(json.NewDecoder(r.Body).Decode(&plan))
		}
	}
	api("GET", 200)
	// The lab proxy resolves to loopback in Compose. Both real testing
	// sources must reject it before dialing, even with a saved password.
	for _, source := range []int{0, src} {
		body, e := json.Marshal(map[string]any{"Source": source, "Revision": plan.Revision, "Proxy": plan.Proxies[0]})
		check(e)
		req, e := http.NewRequest("POST", url+"/v1/admin/egress/probe", bytes.NewReader(body))
		check(e)
		req.Header.Set("X-Panel-Admin", os.Getenv("LAB_ADMIN"))
		done := make(chan *http.Response, 1)
		go func() { r, _ := http.DefaultClient.Do(req); done <- r }()
		tick := time.NewTicker(100 * time.Millisecond)
		timeout := time.After(5 * time.Second)
		var res *http.Response
	wait:
		for {
			select {
			case res = <-done:
				break wait
			case <-tick.C:
				cfg, err := in.GetConfig()
				check(err)
				if cfg != nil {
					t.Fatal("probe invalidated config ETag")
				}
			case <-timeout:
				t.Fatal("probe timeout")
			}
		}
		tick.Stop()
		if res == nil || res.StatusCode != 200 {
			t.Fatal("probe request failed")
		}
		var result struct {
			Saved bool
			Check struct {
				Source           int
				Status, Instance string
			}
		}
		check(json.NewDecoder(res.Body).Decode(&result))
		res.Body.Close()
		if !result.Saved || result.Check.Status != "blocked" || result.Check.Source != source || source != 0 && result.Check.Instance != "entry" {
			t.Fatal(result)
		}
		t.Log("probe", source, result.Check.Instance, result.Check.Status)
	}
	api("GET", 200)
	if !bytes.Contains(plan.Proxies[0], []byte(`"Instance":"entry"`)) {
		t.Fatal("probe was not retained")
	}
	proxyRule, defaultRule := plan.Rules[0], plan.Rules[1]
	request := func(method, path string, body io.Reader, result any) {
		t.Helper()
		req, e := http.NewRequest(method, url+"/v1/admin/"+path, body)
		check(e)
		req.Header.Set("X-Panel-Admin", os.Getenv("LAB_ADMIN"))
		req.Header.Set("Content-Type", "application/json")
		res, e := http.DefaultClient.Do(req)
		check(e)
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("%s %s: %d", method, path, res.StatusCode)
		}
		check(json.NewDecoder(res.Body).Decode(result))
	}
	change := func(rules ...rule) {
		before := totals(entry, uid)
		var nodes []map[string]any
		request("GET", "nodes", nil, &nodes)
		for _, node := range nodes {
			if node["ID"] != float64(src) {
				continue
			}
			for i := range rules {
				rules[i].Node = 0
			}
			node["Egress"] = map[string]any{"Revision": plan.Revision, "Rules": rules}
			data, e := json.Marshal(node)
			check(e)
			request("PUT", fmt.Sprintf("nodes/%d", src), bytes.NewReader(data), &node)
			break
		}
		api("GET", 200)
		check(entry.Reload(fetch(in), customers, kernel.TLSCert{}))
		if after := totals(entry, uid); after != before {
			t.Fatalf("counter before/after reload %d/%d", before, after)
		}
	}
	for _, host := range []string{"global.via.test", "x.deny.via.test"} {
		for _, network := range []string{"tcp", "udp"} {
			if echo(network, host) == nil {
				t.Fatalf("blocked %s %s escaped via proxy", network, host)
			}
		}
	}
	if g, n := entry.BlockHits(); g != 2 || n != 2 || hits.Load() != 0 || proxyHits.Load() != 0 || totals(entry, uid) != 0 {
		t.Fatalf("block hits=%d/%d DNS=%d/%d traffic=%d", g, n, hits.Load(), proxyHits.Load(), totals(entry, uid))
	}
	probe("first.via.test", "proxy")
	if proxyHits.Load() == 0 || hits.Load() != 0 {
		t.Fatalf("unexpected DNS path local=%d remote=%d", hits.Load(), proxyHits.Load())
	}
	probe("localhost", "relay")
	report := func(c *panel.Client, s *SingBox, id int) {
		m, _, _, e := s.GetUserTraffic(ctx)
		check(e)
		if m[id][0] == 0 || m[id][1] == 0 {
			t.Fatal("empty traffic", m[id])
		}
		t.Logf("traffic %d %v", id, m[id])
		batch := uuid.NewString()
		g, n := s.BlockHits()
		for range 2 {
			check(c.ReportBatch(batch, m, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, map[string]any{"block_global": g, "block_node": n}))
		}
	}
	plan.Rules = append(plan.Rules, rule{Node: dst, Target: defaultRule.Target})
	api("PUT", 409)
	change(rule{Group: proxyRule.Group, Target: defaultRule.Target}, rule{Target: "direct"})
	probe("second.via.test", "relay")
	probe("localhost", "direct")
	change(rule{Node: src, Target: proxyRule.Target})
	guard := func(enabled bool) {
		t.Helper()
		var settings map[string]any
		request("GET", "network", nil, &settings)
		settings["Rules"].(map[string]any)["BlockLocal"] = enabled
		raw, err := json.Marshal(settings)
		check(err)
		request("PUT", "network", bytes.NewReader(raw), &settings)
		check(entry.Reload(fetch(in), customers, kernel.TLSCert{}))
	}
	guard(true)
	beforeTraffic, beforeProxy := totals(entry, uid), proxyHits.Load()
	for _, host := range []string{"127.0.0.1", "private.via.test"} {
		for _, network := range []string{"tcp", "udp"} {
			if echo(network, host) == nil {
				t.Fatalf("local guard missed %s %s", network, host)
			}
		}
	}
	g, n := entry.BlockHits()
	if g != 6 || n != 2 || hits.Load() == 0 || proxyHits.Load() != beforeProxy || totals(entry, uid) != beforeTraffic {
		t.Fatalf("local guard: hits=%d/%d dns=%d/%d traffic delta=%d", g, n, hits.Load(), proxyHits.Load(), totals(entry, uid)-beforeTraffic)
	}
	t.Log("local guard: TCP/UDP literal and split DNS blocked, zero bytes charged")
	guard(false)
	localBefore, remoteBefore := hits.Load(), proxyHits.Load()
	probe("third.via.test", "direct")
	if hits.Load() <= localBefore || proxyHits.Load() != remoteBefore {
		t.Fatal("default proxy took precedence over split DNS")
	}
	probe("localhost", "proxy")
	// Changing only the resolver must update the active DNS transport.
	next := *entry.nodeConfig
	next.SplitDNS = append([]panel.DNSRule(nil), next.SplitDNS...)
	next.SplitDNS[0].Server = "127.0.0.3"
	check(entry.Reload(&next, customers, kernel.TLSCert{}))
	probe("changed.via.test", "direct")
	if proxyHits.Load() <= remoteBefore {
		t.Fatal("old DNS transport still in use")
	}
	// Report after several changes, not just before the first reload.
	if totals(entry, uid) != 14*2*int64(len(payload)) || totals(exit, transit) != 4*2*int64(len(payload)) {
		t.Fatal("unexpected cumulative traffic")
	}
	report(in, entry, uid)
	report(out, exit, transit)
	change(proxyRule)
	ext.Stop()
	for _, network := range []string{"tcp", "udp"} {
		if echo(network, "down.via.test") == nil {
			t.Fatal(network, "proxy failure escaped via direct")
		}
	}
	change()
	probe("last.via.test", "direct")
	remaining := users(out)
	for _, u := range remaining {
		if u.ID == transit {
			t.Fatal("orphaned credential")
		}
	}
	_, removed, err := exit.UpdateUsers(remaining)
	check(err)
	if removed != 1 {
		t.Fatal("unexpected revocations", removed)
	}
	auth := func(password string) error {
		c := socks.NewClient(N.SystemDialer, Mx.ParseSocksaddr("127.0.0.1:19112"), socks.Version5, password, password)
		timeout, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		conn, e := c.DialContext(timeout, "tcp", Mx.ParseSocksaddr("last.via.test:19333"))
		if e == nil {
			conn.Close()
		}
		return e
	}
	for _, u := range relays {
		if u.ID == transit && auth(u.UUID) == nil {
			t.Fatal("old transit credential still accepted")
		}
	}
	check(auth(key))
	change(defaultRule)
	rebound := users(out)
	_, _, err = exit.UpdateUsers(rebound)
	check(err)
	for _, user := range relays {
		if user.ID == transit && auth(user.UUID) == nil {
			t.Fatal("rebind revived old credentials")
		}
	}
	probe("rebound.via.test", "direct")
	probe("localhost", "relay")
	if hits.Load() == 0 {
		t.Fatal("no direct DNS request")
	}
	t.Log("DNS queries panel/proxy", hits.Load(), proxyHits.Load())
	// The duplicate local domain must survive both inheritance changes.
	for _, skip := range []bool{true, false} {
		var nodes []map[string]any
		request("GET", "nodes", nil, &nodes)
		for _, node := range nodes {
			if node["ID"] != float64(src) {
				continue
			}
			node["Network"].(map[string]any)["SkipGlobalBlock"] = skip
			data, err := json.Marshal(node)
			check(err)
			request("PUT", fmt.Sprintf("nodes/%d", src), bytes.NewReader(data), &node)
			break
		}
		check(entry.Reload(fetch(in), customers, kernel.TLSCert{}))
		g, n := entry.BlockHits()
		if echo("tcp", "global.via.test") == nil {
			t.Fatal("duplicate domain escaped")
		}
		if skip {
			n++
		} else {
			g++
		}
		if x, y := entry.BlockHits(); x != g || y != n {
			t.Fatalf("skip=%v hits=%d/%d want=%d/%d", skip, x, y, g, n)
		}
		t.Log("duplicate domain charged to node only when skipping global:", skip)
	}
}
