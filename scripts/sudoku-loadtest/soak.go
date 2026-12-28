package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type billingLedger struct {
	sync.Mutex
	expected, reported map[string][2]int64
	rejected, accepted int
	lostACK            bool
	receipts           map[string][32]byte
	duplicates         int
}

type reportFault int

const (
	noReportFault reportFault = iota
	faultBeforeCommit
	faultAfterCommit
	invalidBatch
)

func newBillingLedger(lostACK bool) *billingLedger {
	return &billingLedger{expected: map[string][2]int64{}, reported: map[string][2]int64{}, lostACK: lostACK}
}

func (b *billingLedger) expect(id, sent, recv int) {
	if sent == 0 && recv == 0 {
		return
	}
	b.Lock()
	defer b.Unlock()
	k := strconv.Itoa(id)
	p := b.expected[k]
	b.expected[k] = [2]int64{p[0] + int64(sent), p[1] + int64(recv)}
}

func (b *billingLedger) record(id string, delta map[string][2]int64) reportFault {
	b.Lock()
	defer b.Unlock()
	var hash [32]byte
	if b.receipts != nil {
		if id == "" {
			return invalidBatch
		}
		body, _ := json.Marshal(delta)
		hash = sha256.Sum256(body)
		if previous, ok := b.receipts[id]; ok {
			if previous != hash {
				return invalidBatch
			}
			b.duplicates++
			return noReportFault
		}
	}
	fault := noReportFault
	if b.rejected == 0 {
		b.rejected++
		if !b.lostACK {
			return faultBeforeCommit
		}
		fault = faultAfterCommit
	}
	b.accepted++
	if b.receipts != nil {
		b.receipts[id] = hash
	}
	for id, pair := range delta {
		p := b.reported[id]
		b.reported[id] = [2]int64{p[0] + pair[0], p[1] + pair[1]}
	}
	return fault
}

func (b *billingLedger) counts() (users, missing, extra, over, under, accepted, rejected int, sent, recv int64) {
	b.Lock()
	defer b.Unlock()
	for id, want := range b.expected {
		got, ok := b.reported[id]
		if !ok {
			missing++
		}
		if got[0] > want[0] || got[1] > want[1] {
			over++
		}
		if got[0] < want[0] || got[1] < want[1] {
			under++
		}
		sent += want[0]
		recv += want[1]
	}
	for id := range b.reported {
		if _, ok := b.expected[id]; !ok {
			extra++
		}
	}
	return len(b.expected), missing, extra, over, under, b.accepted, b.rejected, sent, recv
}

func runSoak(duration, rotationInterval time.Duration, concurrency int, dial func(int, bool) (net.Conn, error),
	exchange func(net.Conn, []byte) (int, int, error), probe func(int) error,
	rev *atomic.Int64, billing, targetBytes *billingLedger, metrics func(string), read func(string) string) error {
	conns := make([]net.Conn, concurrency)
	closeAll := func() {
		for i, c := range conns {
			if c != nil {
				_ = c.Close()
				conns[i] = nil
			}
		}
	}
	defer closeAll()
	start := time.Now()
	nextRotate := start.Add(rotationInterval)
	rounds, updates := 0, 1
	var ioErrors atomic.Int64
	for time.Since(start) < duration {
		if read("memory.max") == "" {
			return errors.New("isolated node cgroup disappeared")
		}
		if !time.Now().Before(nextRotate) {
			var want, removed int
			if rev.Load() == 1 {
				rev.Store(0)
				want, removed = users, users+rotated
			} else {
				rev.Store(1)
				want, removed = users+rotated, users
			}
			time.Sleep(12 * time.Second)
			if err := probe(want); err != nil {
				return fmt.Errorf("new user after rotation: %w", err)
			}
			if err := probe(removed); err == nil {
				return errors.New("revoked user reconnected")
			}
			updates++
			nextRotate = nextRotate.Add(rotationInterval)
		}
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		for i, c := range conns {
			if c != nil {
				continue
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				conn, err := dial(1+i*13, i%2 == 0)
				if err != nil {
					ioErrors.Add(1)
					fmt.Printf("SOAK_IO round=%d id=%d stage=dial error=%v\n", rounds+1, 1+i*13, err)
					return
				}
				conns[i] = conn
			}(i)
		}
		wg.Wait()
		for i, c := range conns {
			if c == nil {
				continue
			}
			wg.Add(1)
			go func(i int, c net.Conn) {
				defer wg.Done()
				payload := bytes.Repeat([]byte{byte(i + 1)}, 1024+17*i+(rounds%11))
				binary.BigEndian.PutUint32(payload, uint32(1+i*13))
				sent, recv, err := exchange(c, payload)
				billing.expect(1+i*13, sent, recv)
				if err != nil {
					ioErrors.Add(1)
					fmt.Printf("SOAK_IO round=%d id=%d stage=echo sent=%d received=%d error=%v\n", rounds+1, 1+i*13, sent, recv, err)
					_ = c.Close()
					conns[i] = nil
				}
			}(i, c)
		}
		wg.Wait()
		rounds++
		metrics(fmt.Sprintf("SOAK_PROGRESS rounds=%d rotations=%d io_errors=%d", rounds, updates, ioErrors.Load()))
		if left := duration - time.Since(start); left > 0 {
			time.Sleep(min(left, 30*time.Second))
		}
	}
	closeAll()
	// Allow several tracker/report intervals after the last bytes, including quiet ticks.
	time.Sleep(25 * time.Second)
	users, missing, extra, over, under, accepted, rejected, sent, recv := billing.counts()
	billing.printDifferences(targetBytes)
	metrics("SOAK_FINAL")
	fmt.Printf("SOAK_RESULT rounds=%d rotations=%d io_errors=%d billing_users=%d missing_users=%d extra_users=%d over_users=%d under_users=%d uploaded=%d downloaded=%d accepted_reports=%d injected_faults=%d lost_ack=%t events=%q\n",
		rounds, updates, ioErrors.Load(), users, missing, extra, over, under, sent, recv, accepted, rejected, billing.lostACK, read("memory.events"))
	billing.Lock()
	dedup, duplicates := billing.receipts != nil, billing.duplicates
	billing.Unlock()
	if billing.lostACK && dedup {
		fmt.Printf("BILLING_DEDUP_REPLAYS=%d\n", duplicates)
		if missing+extra+over+under == 0 && ioErrors.Load() == 0 && duplicates > 0 && rejected == 1 &&
			strings.Contains(read("memory.events"), "\noom_kill 0") {
			fmt.Println("BILLING_LOST_ACK_DEDUP_VERIFIED")
			return nil
		}
		return errors.New("lost-ack deduplicated billing did not reconcile")
	}
	if billing.lostACK {
		if over > 0 && missing+extra+under == 0 && ioErrors.Load() == 0 {
			fmt.Println("BILLING_DUPLICATE_AFTER_LOST_ACK_REPRODUCED")
			return nil
		}
		return errors.New("lost-ack reproduction did not cleanly reproduce duplicate accounting")
	}
	if missing+extra+over+under != 0 || accepted == 0 || rejected != 1 || ioErrors.Load() != 0 ||
		!strings.Contains(read("memory.events"), "\noom_kill 0") {
		return errors.New("soak or per-user reconciliation failed")
	}
	return nil
}

func (b *billingLedger) printDifferences(target *billingLedger) {
	b.Lock()
	defer b.Unlock()
	target.Lock()
	defer target.Unlock()
	for id, client := range b.expected {
		echo, reported := target.expected[id], b.reported[id]
		if client != echo || client != reported {
			fmt.Printf("SOAK_BYTES id=%s client=%v target=%v panel=%v\n", id, client, echo, reported)
		}
	}
}
