package tlsdiag

import (
	"crypto/tls"
	"errors"
	"io"
	"testing"
)

type testConn struct{ state tls.ConnectionState }

func (c testConn) ConnectionState() tls.ConnectionState { return c.state }

func TestOutcome(t *testing.T) {
	for _, tc := range []struct {
		conn stateReader
		err  error
		want string
	}{
		{testConn{tls.ConnectionState{HandshakeComplete: true, ECHAccepted: true}}, nil, "ech_accepted"},
		{testConn{tls.ConnectionState{HandshakeComplete: true}}, nil, "tls_without_ech"},
		{testConn{}, nil, "tls_failed"},
		{nil, io.EOF, "tls_failed"},
		{nil, tls.AlertError(121), "ech_rejected"},
		{nil, errors.New("remote error: tls: encrypted client hello required"), "ech_rejected"},
	} {
		if got := outcome(tc.conn, tc.err); got != tc.want {
			t.Errorf("got %s, want %s", got, tc.want)
		}
	}
}
