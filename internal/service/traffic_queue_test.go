package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/tracker"
)

type backlogKernel struct{ fakeKernel }

func (k *backlogKernel) GetUserTraffic(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	v := [2]int64{12345678, 23456789}
	if !k.running {
		v[0] += 17
		v[1] += 23
	}
	traffic := make(map[int][2]int64, batchEntries)
	for i := 1; i <= batchEntries; i++ {
		traffic[i] = v
	}
	return traffic, nil, 0, nil
}

func TestFullQueueCrashRecovery(t *testing.T) {
	const env = "XB_TEST_FULL_QUEUE_CHILD"
	cfg := &config.Config{}
	if dir := os.Getenv(env); dir != "" {
		cfg.Kernel.ConfigDir = dir
		q, err := openTrafficQueue(cfg)
		if err != nil {
			t.Fatal(err)
		}
		k := &backlogKernel{fakeKernel{running: true}}
		s := newTestService(&k.fakeKernel)
		s.kernel, s.queue, s.tracker = k, q, tracker.New()
		for n := 1; n <= 150; n++ {
			s.trackAndEnforce(t.Context())
			if !k.running {
				batch, err := q.next()
				if err != nil || !q.pressured() || s.startKernel(nil, nil) {
					t.Fatal("pressure did not stop listener", err)
				}
				if err := os.WriteFile(filepath.Join(dir, "pending"), []byte(fmt.Sprint(n, " ", batch.id)), 0600); err != nil {
					t.Fatal(err)
				}
				p, err := os.FindProcess(os.Getpid())
				if err != nil {
					t.Fatal(err)
				}
				t.Fatal(p.Kill())
			}
			// Simulate a new sampling interval with fresh cumulative counters.
			s.tracker = tracker.New()
		}
		t.Fatal("watermark not reached")
	}
	dir := t.TempDir()
	cfg.Kernel.ConfigDir = dir
	cmd := exec.Command(os.Args[0], "-test.run=^TestFullQueueCrashRecovery$")
	cmd.Env = append(os.Environ(), env+"="+dir)
	output, err := cmd.CombinedOutput()
	if err == nil || cmd.ProcessState == nil || cmd.ProcessState.Exited() {
		t.Fatalf("child did not crash: %v %s", err, output)
	}
	data, err := os.ReadFile(filepath.Join(dir, "pending"))
	if err != nil {
		t.Fatalf("missing crash marker: %v %s", err, output)
	}
	var windows int
	var id string
	if _, err := fmt.Sscan(string(data), &windows, &id); err != nil {
		t.Fatal(err)
	}
	q, err := openTrafficQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	if !q.pressured() {
		t.Fatal("pressure not restored")
	}
	for i := 0; i <= windows; i++ {
		b, err := q.next()
		if err != nil || len(b.traffic) != batchEntries || i == 0 && b.id != id {
			t.Fatal("incomplete batch", i, err)
		}
		want := [2]int64{12345678, 23456789}
		if i == windows {
			want = [2]int64{17, 23}
		}
		for u := 1; u <= batchEntries; u++ {
			if b.traffic[u] != want {
				t.Fatal("wrong delta", i, u)
			}
		}
		if err := q.confirm(b.id); err != nil {
			t.Fatal(err)
		}
	}
	if q.hasData() || q.pressured() {
		t.Fatal("queue not cleared")
	}
	t.Log("recovered full windows plus drain", windows, batchEntries)
}

func TestQueueBacklog(t *testing.T) {
	cfg := &config.Config{}
	cfg.Kernel.ConfigDir = t.TempDir()
	q, err := openTrafficQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	baseline := q.db.Stats()
	initial := baseline.TxStats.GetWrite()
	if err := q.append(trafficWindow{}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.next(); err != nil {
		t.Fatal(err)
	}
	stats := q.db.Stats()
	if stats.TxStats.GetWrite() != initial {
		t.Fatal("idle queue wrote pages")
	}
	const users = 1895
	values := map[int][2]int64{}
	for i := 1; i <= users; i++ {
		values[i] = [2]int64{int64(i), int64(2 * i)}
	}
	for i := range 132 {
		if err := q.append(trafficWindow{At: int64(5 * i), Traffic: values}); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(q.db.Path())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("queue permissions")
	}
	t.Logf("132 windows x 1895 users: %d bytes", info.Size())
	p := &batchTestPanel{support: true}
	s := newTestService(&fakeKernel{running: true})
	s.source, s.sink, s.tracker, s.queue = p, p, tracker.New(), q
	if err := s.sendReportBurst(); err == nil {
		t.Fatal("expected lost reply")
	}
	if err := q.confirm("wrong"); err == nil {
		t.Fatal("unexpected confirmation")
	}
	for range 10 {
		if !q.hasData() {
			break
		}
		before := len(p.reports)
		if err := s.sendReportBurst(); err != nil {
			t.Fatal(err)
		}
		if len(p.reports)-before > 4 {
			t.Fatal("unbounded burst")
		}
	}
	if q.hasData() || p.reports[0].TrafficBatchID != p.reports[1].TrafficBatchID {
		t.Fatal("lost retry")
	}
	totals := make(map[int][2]int64)
	for _, r := range p.reports[1:] {
		for id, d := range r.Traffic {
			v := totals[id]
			totals[id] = [2]int64{v[0] + d[0], v[1] + d[1]}
		}
	}
	for id, d := range values {
		if totals[id] != [2]int64{132 * d[0], 132 * d[1]} {
			t.Fatal("incorrect billing", id)
		}
	}
}

func TestQueueIdentityAndSplit(t *testing.T) {
	cfg := &config.Config{}
	cfg.Kernel.ConfigDir = t.TempDir()
	cfg.Panel.Token = "one"
	q, err := openTrafficQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := map[int][2]int64{}
	for i := 1; i <= batchEntries+1; i++ {
		values[i] = [2]int64{1, 2}
	}
	if err := q.append(trafficWindow{At: 5, Traffic: values}); err != nil {
		t.Fatal(err)
	}
	if err := q.db.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Panel.Token = "two"
	if other, err := openTrafficQueue(cfg); err == nil {
		other.db.Close()
		t.Fatal("cross-instance replay")
	}
	cfg.Panel.Token = "one"
	q, err = openTrafficQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	for _, want := range []int{batchEntries, 1} {
		b, e := q.next()
		if e != nil || len(b.traffic) != want {
			t.Fatal("incorrect split", e)
		}
		if err := q.confirm(b.id); err != nil {
			t.Fatal(err)
		}
	}
	if q.hasData() {
		t.Fatal("stale records")
	}
}
