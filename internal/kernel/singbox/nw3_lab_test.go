//go:build with_quic && with_utls

package singbox

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/wire"
)

// Opt-in probe for a real V-Node in its own isolated network namespace.
func TestNW3DockerLab(t *testing.T) {
	if os.Getenv("NW3_DOCKER_LAB") != "1" {
		t.Skip("local Docker only")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2048))
	link, e := url.Parse(string(raw))
	if err != nil || e != nil || link.Scheme != "nowhere" || len(link.User.Username()) != 32 {
		t.Fatal("expected NW3 subscription on stdin")
	}
	q := link.Query()
	if q.Get("cipher") != "chacha" || q.Get("grade") != "full" || q.Get("morph") != "1" {
		t.Fatal("unexpected lab profile")
	}
	ip := net.ParseIP(os.Getenv("ECHO_IP"))
	if ip == nil || !ip.Equal(net.ParseIP("192.0.2.11")) && !ip.Equal(net.ParseIP("192.0.2.12")) {
		t.Fatal("invalid lab address")
	}
	address := "127.0.0.1:18441"
	target := net.JoinHostPort(ip.String(), "19991")
	if os.Getenv("NW3_HOST_PROBE") == "1" {
		if link.Host != "127.0.0.1:18441" && link.Host != "127.0.0.1:18442" {
			t.Fatal("non-local entry")
		}
		address = link.Host
	} else {
		ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		target = ln.Addr().String()
		go func() {
			for {
				c, e := ln.Accept()
				if e != nil {
					return
				}
				go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
			}
		}()
	}
	for _, transport := range []string{"tcp", "udp"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			// Explicit ChaCha/Full/Target instead of the library's AES/Core defaults.
			client := nw3ProfileClient(t, address, link.User.Username(), transport, true, false)
			if os.Getenv("NW3_APPLE_CHECK") == "1" {
				dst, err := wire.NewDomainTarget("captive.apple.com", 80)
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				conn, err := client.OpenTCP(ctx, dst)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(start.Add(6 * time.Second))
				if os.Getenv("NW3_DOUBLE_HEAD") == "1" {
					probeAppleLatency(t, conn)
					return
				}
				req, err := http.NewRequestWithContext(ctx, "GET", "http://captive.apple.com/hotspot-detect.html", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Close = true
				if err = req.Write(conn); err != nil {
					t.Fatal(err)
				}
				res, err := http.ReadResponse(bufio.NewReader(conn), req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
				if err != nil || res.StatusCode != 200 || !bytes.Contains(body, []byte("<BODY>Success</BODY>")) {
					t.Fatalf("unexpected response: HTTP %d, bytes=%d, err=%v", res.StatusCode, len(body), err)
				}
				t.Log("Apple Success", time.Since(start))
				return
			}
			stream, err := client.OpenTCP(ctx, nw3Target(t, target))
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			stream.SetDeadline(time.Now().Add(5 * time.Second))
			payload := bytes.Repeat([]byte("NW3-test"), 1024)
			if _, err = stream.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err = io.ReadFull(stream, got); err != nil || !bytes.Equal(got, payload) {
				t.Fatal("echo mismatch", err)
			}
		})
	}
}

// Match the two HEADs on one stream. Check both the single-read assumption
// and the actual HTTP boundaries so a split response isn't mistaken for EOF.
func probeAppleLatency(t *testing.T, conn net.Conn) {
	t.Helper()
	reader := bufio.NewReader(conn)
	for i, extra := range []string{"", "Connection: close\r\n"} {
		start := time.Now()
		if _, err := io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: captive.apple.com\r\n"+extra+"\r\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.Peek(1); err != nil {
			t.Fatalf("HEAD %d: %v", i+1, err)
		}
		first, _ := reader.Peek(reader.Buffered())
		complete := bytes.Contains(first, []byte("\r\n\r\n"))
		res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodHead})
		if err != nil {
			t.Fatalf("HEAD %d: %v", i+1, err)
		}
		res.Body.Close()
		t.Logf("HEAD %d: HTTP %d, close=%t firstRead=%d complete=%t elapsed=%s", i+1, res.StatusCode, res.Close, len(first), complete, time.Since(start))
		if res.StatusCode != http.StatusOK {
			t.Fail()
		}
	}
}
