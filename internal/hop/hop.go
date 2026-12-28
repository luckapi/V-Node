// Package hop owns per-instance Hysteria UDP redirects.
package hop

import (
	"fmt"
	"strconv"
	"strings"
)

type span struct{ low, high int }

func parse(raw string) (span, error) {
	l, h, ok := strings.Cut(raw, "-")
	lo, e1 := strconv.Atoi(l)
	hi, e2 := strconv.Atoi(h)
	if !ok || e1 != nil || e2 != nil || lo < 1024 || hi > 65535 || lo >= hi || fmt.Sprintf("%d-%d", lo, hi) != raw {
		return span{}, fmt.Errorf("invalid UDP port range %q", raw)
	}
	return span{lo, hi}, nil
}

type Manager struct {
	active string
	port   int
	close  func() error
}

func (m *Manager) Close() error {
	if m.close == nil {
		return nil
	}
	err := m.close()
	*m = Manager{}
	return err
}

// The local reservation limits what a remote configuration may redirect.
func (m *Manager) Apply(raw string, port int, allowed string) error {
	if m.port != 0 && m.port != port {
		if err := m.Close(); err != nil {
			return err
		}
	}
	if raw == "" {
		return m.Close()
	}
	if raw == m.active && port == m.port {
		return nil
	}
	r, err := parse(raw)
	if err != nil {
		return err
	}
	a, err := parse(allowed)
	if err != nil || r.low < a.low || r.high > a.high {
		return fmt.Errorf("UDP range %s outside local VNODE_HOP_PORTS reservation", raw)
	}
	if port < 1 || port > 65535 || port >= r.low && port <= r.high {
		return fmt.Errorf("invalid or overlapping service port %d", port)
	}
	closeRule, err := install(r, port, m.active, m.port)
	if err != nil {
		return err
	}
	err = m.Close()
	m.active, m.port, m.close = raw, port, closeRule
	return err
}
