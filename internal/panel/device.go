package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/luckapi/v-node/internal/device"
	"io"
	"net"
	"net/http"
	"net/url"
)

func Unavailable(err error) bool {
	var status bearerError
	if errors.As(err, &status) {
		return status == 502 || status == 503 || status == 504
	}
	var request *url.Error
	if !errors.As(err, &request) {
		return false
	}
	// net/http exposes no sentinel when a pooled connection closes
	// immediately before a non-replayable POST. Never retry that POST here.
	if request.Err != nil && request.Err.Error() == "http: server closed idle connection" {
		return true
	}
	var opErr *net.OpError
	var dnsErr *net.DNSError
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &opErr) || errors.As(err, &dnsErr)
}

func (c *Client) DeviceGate(hs *HandshakeResponse) *device.PanelGate {
	if !c.bearerToken || hs.DeviceLeases != 1 {
		return nil
	}
	return device.NewPanel(c.deviceExchange)
}

func (c *Client) deviceExchange(ctx context.Context, op string, entries []device.Entry) ([]bool, error) {
	data, err := json.Marshal(map[string]any{"node_id": c.nodeID, "op": op, "entries": entries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v2/server/device-leases", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		if Unavailable(err) {
			return nil, device.ErrLeaseUnavailable
		}
		return nil, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 401, 403:
		return nil, device.ErrLeaseAuth
	case 502, 503, 504:
		return nil, device.ErrLeaseUnavailable
	case 200:
	default:
		return nil, fmt.Errorf("device API: %d", res.StatusCode)
	}
	var out []bool
	if err = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&out); err != nil {
		return nil, err
	}
	if len(out) != len(entries) {
		return nil, fmt.Errorf("device result count mismatch")
	}
	return out, nil
}
