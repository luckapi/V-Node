package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/luckapi/v-node/internal/exitprobe"
)

// A hint can accompany a 304. Probes are not configuration changes and
// must not delay configuration, user polling or accounting.
func (c *Client) startProbes() {
	if !c.probing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.probing.Store(false)
		var jobs []exitprobe.Job
		if !c.probeRPC(exitprobe.Reply{}, &jobs) || len(jobs) > 4 {
			return
		}
		var wg sync.WaitGroup
		for _, job := range jobs {
			wg.Go(func() {
				result := exitprobe.Run(context.Background(), job.Target)
				c.probeRPC(exitprobe.Reply{ID: job.ID, Result: result}, nil)
			})
		}
		wg.Wait()
	}()
}

func (c *Client) probeRPC(reply exitprobe.Reply, out *[]exitprobe.Job) bool {
	raw, err := json.Marshal(reply)
	if err != nil {
		return false
	}
	req, err := http.NewRequest("POST", c.baseURL+"/api/v2/server/egress-probe", bytes.NewReader(raw))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Transport: c.httpClient.Transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false
	}
	return out == nil || json.NewDecoder(io.LimitReader(res.Body, 32768)).Decode(out) == nil
}
