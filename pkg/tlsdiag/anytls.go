// Package tlsdiag reports opt-in handshake results without logging peer data.
package tlsdiag

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/luckapi/v-node/internal/nlog"
	"golang.org/x/time/rate"
)

var enabled = func() bool {
	value, ok := os.LookupEnv("VNODE_ANYTLS_DIAGNOSTICS")
	if !ok {
		value = os.Getenv("XBNODE_ANYTLS_DIAGNOSTICS")
	}
	return value == "1"
}()
var limit = rate.NewLimiter(10, 20)

type stateReader interface {
	ConnectionState() tls.ConnectionState
}

type tlsConn interface {
	net.Conn
	stateReader
}

func AnyTLS(port int, raw net.Conn, conn tlsConn, err error) net.Conn {
	if err != nil {
		if enabled {
			report(port, outcome(nil, err))
		}
		return raw
	}
	if !enabled {
		return conn
	}
	result := outcome(conn, nil)
	if result == "tls_without_ech" {
		// The peer can send ech_required after its TLS 1.3 Finished.
		return &firstRead{Conn: conn, port: port}
	}
	report(port, result)
	return conn
}

type firstRead struct {
	net.Conn
	port int
	once sync.Once
}

func (c *firstRead) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 || err != nil {
		c.once.Do(func() {
			switch {
			case n > 0:
				report(c.port, "tls_without_ech")
			case outcome(nil, err) == "ech_rejected":
				report(c.port, "ech_rejected")
			default:
				report(c.port, "tls_no_data")
			}
		})
	}
	return n, err
}

func report(port int, result string) {
	if limit.Allow() {
		nlog.ForNode("anytls", port).Info("TLS handshake", "result", result)
	}
}

func outcome(conn stateReader, err error) string {
	if err != nil {
		// Go TCP TLS wraps alert 121 as a private alert type in net.OpError.
		// Do not infer ECH rejection from EOF, timeouts or general TLS errors.
		if errors.Is(err, tls.AlertError(121)) || strings.HasSuffix(err.Error(), "tls: encrypted client hello required") {
			return "ech_rejected"
		}
		return "tls_failed"
	}
	if conn == nil {
		return "tls_failed"
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete {
		return "tls_failed"
	}
	if state.ECHAccepted {
		return "ech_accepted"
	}
	return "tls_without_ech"
}
