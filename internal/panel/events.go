package panel

import (
	"context"
	"errors"
	"github.com/gorilla/websocket"
	"net/http"
	"net/url"
	"time"
)

type EventPolicy struct {
	Enabled                         bool
	Pull, Push, Fallback, Heartbeat int
}
type Update struct {
	EventPolicy
	Online  bool
	Revoked bool
}

func (p EventPolicy) Valid() bool {
	return p.Pull >= 5 && p.Pull <= 600 && p.Push >= 5 && p.Push <= 60 && p.Fallback >= 5 && p.Fallback <= p.Pull && p.Fallback <= 60 && p.Heartbeat >= 5 && p.Heartbeat <= 60
}

var ErrRevoked = errors.New("instance credential rejected")

// The WS only signals invalidation; both the initial snapshot and updates
// pass through the normal authenticated HTTP validators and ETags.
func (c *Client) Events(ctx context.Context, p EventPolicy, updates chan<- Update) {
	emit := func(on bool) bool {
		select {
		case updates <- Update{EventPolicy: p, Online: on}:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for ctx.Err() == nil {
		if p.Enabled {
			c.listen(ctx, p, emit)
		}
		if !emit(false) {
			return
		}
		delay := time.Duration(p.Fallback) * time.Second
		if !p.Enabled {
			delay = time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		hs, e := c.Handshake()
		if errors.Is(e, ErrRevoked) {
			select {
			case updates <- Update{Revoked: true}:
			case <-ctx.Done():
			}
			return
		}
		if e == nil && hs.Events != nil && hs.Events.Valid() {
			p = *hs.Events
		}
	}
}

func (c *Client) listen(ctx context.Context, p EventPolicy, emit func(bool) bool) {
	u, e := url.Parse(c.baseURL + "/api/v2/server/events")
	if e != nil || u.User != nil || u.RawQuery != "" {
		return
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	default:
		return
	}
	d := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	conn, res, e := d.DialContext(ctx, u.String(), http.Header{"Authorization": {"Bearer " + c.token}})
	if e != nil {
		if res != nil {
			res.Body.Close()
		}
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadLimit(128)
	deadline := func() { conn.SetReadDeadline(time.Now().Add(time.Duration(p.Heartbeat) * 3 * time.Second)) }
	deadline()
	ping := conn.PingHandler()
	conn.SetPingHandler(func(data string) error { deadline(); return ping(data) })
	if !emit(true) {
		return
	}
	for {
		kind, msg, e := conn.ReadMessage()
		if e != nil || kind != websocket.TextMessage || string(msg) != "sync" {
			return
		}
		deadline()
		if !emit(true) {
			return
		}
	}
}
