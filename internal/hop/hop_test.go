package hop

import (
	"os"
	"testing"
)

func TestGuard(t *testing.T) {
	var m Manager
	for _, v := range []string{"0-1", "2-65536", "20000-20000", "20005-20001", "20000-20100", "20200-20300", "20000-20010;"} {
		if m.Apply(v, 20001, "20000-20100") == nil {
			t.Fatal(v)
		}
	}
}
func TestNetNS(t *testing.T) {
	if os.Getenv("XB_HOP_ISOLATED_TEST") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	var m, n Manager
	defer m.Close()
	defer n.Close()
	apply := func(raw string) {
		t.Helper()
		if e := m.Apply(raw, 18445, "28450-28459"); e != nil {
			t.Fatal(e)
		}
	}
	apply("28450-28454")
	apply("28450-28454")
	if e := n.Apply("28453-28456", 18446, "28450-28459"); e == nil {
		t.Fatal("overlap accepted")
	}
	apply("28451-28459")
	apply("")
	apply("28451-28459")
}
