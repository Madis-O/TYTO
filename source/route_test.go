//route_test.go  TYTO default interface tests
// Picks the default route with the lowest metric, no default = error.

package source

import (
	"strings"
	"testing"
)

const routes = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wlan0	00000000	0100000A	0003	0	0	600	00000000	0	0	0
eth0	00000000	0100000A	0003	0	0	100	00000000	0	0	0
eth0	0000000A	00000000	0001	0	0	100	00FFFFFF	0	0	0
`

func TestDefaultIface(t *testing.T) {
	got, err := defaultIface(strings.NewReader(routes))
	if err != nil || got != "eth0" {
		t.Fatalf("want eth0, got %q %v", got, err)
	}
}

func TestDefaultIfaceNone(t *testing.T) {
	only := strings.SplitN(routes, "\n", 2)[0] + "\neth0	0000000A	00000000	0001	0	0	100	00FFFFFF	0	0	0\n"
	if _, err := defaultIface(strings.NewReader(only)); err == nil {
		t.Fatal("no default route should error")
	}
}

// this is claude assisted. alien shit.
