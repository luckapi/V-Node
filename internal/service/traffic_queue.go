package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/google/uuid"
	bolt "github.com/sagernet/bbolt"
)

// Only store non-empty windows. The head batch boundary is committed before
// network I/O, so a lost response never changes the body of a retry.
type trafficQueue struct{ db *bolt.DB }

const (
	queueBytes   = 16 << 20 // pause listeners at this encoded payload watermark
	markerIDLen  = 36       // canonical UUID, followed by the last uint64 sequence
	batchEntries = 8192
)

var (
	recordsKey  = []byte("windows")
	metadataKey = []byte("meta")
	pendingKey  = []byte("pending")
	bindingKey  = []byte("binding")
	sizeKey     = []byte("size")
)

func openTrafficQueue(cfg *config.Config) (*trafficQueue, error) {
	dir := cfg.Kernel.ConfigDir
	if dir == "" {
		return nil, errors.New("missing traffic state directory")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(filepath.Join(dir, "vxxpn-traffic.db"), 0600, &bolt.Options{Timeout: time.Second, NoFreelistSync: true})
	if err != nil {
		return nil, err
	}
	db.AllocSize = 256 << 10
	p := cfg.Panel
	binding := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s", p.URL, p.NodeID, p.Token)))
	err = db.Update(func(tx *bolt.Tx) error {
		m, e := tx.CreateBucketIfNotExists(metadataKey)
		if e != nil {
			return e
		}
		b, e := tx.CreateBucketIfNotExists(recordsKey)
		if e != nil {
			return e
		}
		if bytes.Equal(m.Get(bindingKey), binding[:]) {
			return nil
		}
		if k, _ := b.Cursor().First(); k != nil || m.Get(pendingKey) != nil {
			return errors.New("unreported traffic belongs to a different VxxPN credential")
		}
		return m.Put(bindingKey, binding[:])
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &trafficQueue{db}, nil
}

func queueSize(m *bolt.Bucket) uint64 {
	if value := m.Get(sizeKey); value != nil {
		return binary.BigEndian.Uint64(value)
	}
	return 0
}

// Only the service loop produces windows. Allow the crossing sample and
// stop/drain delta to commit, then require room before starting a listener.
func (q *trafficQueue) pressured() bool {
	var size uint64
	err := q.db.View(func(tx *bolt.Tx) error {
		size = queueSize(tx.Bucket(metadataKey))
		return nil
	})
	return err != nil || size >= queueBytes
}

func (q *trafficQueue) append(w trafficWindow) error {
	if len(w.Traffic) == 0 {
		return nil
	}
	return q.db.Update(func(tx *bolt.Tx) error {
		m, b := tx.Bucket(metadataKey), tx.Bucket(recordsKey)
		size := queueSize(m)
		write := func(chunk trafficWindow) error {
			data, e := json.Marshal(chunk)
			if e != nil {
				return e
			}
			size += uint64(len(data))
			seq, e := b.NextSequence()
			if e != nil {
				return e
			}
			return b.Put(binary.BigEndian.AppendUint64(nil, seq), data)
		}
		if len(w.Traffic) <= batchEntries {
			if err := write(w); err != nil {
				return err
			}
		} else {
			part := trafficWindow{At: w.At, Traffic: make(map[int][2]int64)}
			for id, v := range w.Traffic {
				part.Traffic[id] = v
				if len(part.Traffic) == batchEntries {
					if err := write(part); err != nil {
						return err
					}
					part.Traffic = make(map[int][2]int64)
				}
			}
			if len(part.Traffic) > 0 {
				if e := write(part); e != nil {
					return e
				}
			}
		}
		return m.Put(sizeKey, binary.BigEndian.AppendUint64(nil, size))
	})
}

func (q *trafficQueue) hasData() bool {
	var ok bool
	_ = q.db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(recordsKey).Cursor().First()
		ok = k != nil
		return nil
	})
	return ok
}

func (q *trafficQueue) next() (trafficBatch, error) {
	var batch trafficBatch
	// Reporting is single-consumer. Retrying a pending batch or sending an
	// idle heartbeat must not create a write transaction.
	var empty, retry bool
	err := q.db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(recordsKey).Cursor().First()
		empty = k == nil
		retry = tx.Bucket(metadataKey).Get(pendingKey) != nil
		return nil
	})
	if err != nil || empty && !retry {
		return batch, err
	}
	run := q.db.Update
	if retry {
		run = q.db.View
	}
	err = run(func(tx *bolt.Tx) error {
		m := tx.Bucket(metadataKey)
		pending := m.Get(pendingKey)
		var end []byte
		if pending != nil {
			if len(pending) != markerIDLen+8 {
				return errors.New("invalid pending traffic marker")
			}
			batch.id = string(pending[:markerIDLen])
			end = pending[markerIDLen:]
		}
		c := tx.Bucket(recordsKey).Cursor()
		batch.traffic = make(map[int][2]int64)
		entries := 0
		var last []byte
		for k, v := c.First(); k != nil; k, v = c.Next() {
			if pending == nil && len(batch.windows) >= 120 {
				break
			}
			var w trafficWindow
			if err := json.Unmarshal(v, &w); err != nil {
				return err
			}
			if pending == nil && entries+len(w.Traffic) > batchEntries {
				break
			}
			entries += len(w.Traffic)
			batch.windows = append(batch.windows, w)
			for id, d := range w.Traffic {
				sum := batch.traffic[id]
				batch.traffic[id] = [2]int64{sum[0] + d[0], sum[1] + d[1]}
			}
			last = k
			if bytes.Equal(last, end) {
				break
			}
		}
		if last == nil || pending != nil && !bytes.Equal(last, end) {
			return errors.New("incomplete traffic batch")
		}
		if pending != nil {
			return nil
		}
		batch.id = uuid.NewString()
		return m.Put(pendingKey, append([]byte(batch.id), last...))
	})
	return batch, err
}

func (q *trafficQueue) confirm(id string) error {
	return q.db.Update(func(tx *bolt.Tx) error {
		m, b := tx.Bucket(metadataKey), tx.Bucket(recordsKey)
		pending := bytes.Clone(m.Get(pendingKey))
		if len(pending) != markerIDLen+8 || string(pending[:markerIDLen]) != id {
			return errors.New("traffic confirmation mismatch")
		}
		size := queueSize(m)
		c := b.Cursor()
		for {
			k, v := c.First()
			if k == nil || bytes.Compare(k, pending[markerIDLen:]) > 0 {
				return errors.New("traffic boundary missing")
			}
			last := bytes.Equal(k, pending[markerIDLen:])
			size -= uint64(len(v))
			if e := c.Delete(); e != nil {
				return e
			}
			if last {
				break
			}
		}
		if e := m.Put(sizeKey, binary.BigEndian.AppendUint64(nil, size)); e != nil {
			return e
		}
		return m.Delete(pendingKey)
	})
}
