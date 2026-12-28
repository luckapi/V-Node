package singbox

import (
	N "github.com/sagernet/sing/common/network"
	"testing"
)

type meterPacket struct {
	N.PacketConn
	closed bool
}

func (p *meterPacket) Close() error { p.closed = true; return nil }
func TestMeterCloseUser(t *testing.T) {
	c := NewConnTracker(0)
	c.SetUserMap(map[string]int{"a": 1, "b": 2})
	tcp, other := &testConn{}, &testConn{}
	udp := &meterPacket{}
	c.RoutedConnection(t.Context(), tcp, testInboundContext("a", "1.1.1.1"), nil, nil)
	c.RoutedPacketConnection(t.Context(), udp, testInboundContext("a", "1.1.1.1"), nil, nil)
	c.RoutedConnection(t.Context(), other, testInboundContext("b", "1.1.1.2"), nil, nil)
	c.SetUserMap(map[string]int{"b": 2})
	if c.CloseByUUID("a") != 2 || !tcp.closed || !udp.closed || other.closed {
		t.Fatal("wrong connection scope")
	}
}
