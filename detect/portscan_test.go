//portscan_test.go  TYTO portscan tests
// A real scan fires once, dns replies dont fire at all.
package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/event"
)

var (
	scanner = netip.MustParseAddr("10.0.0.66")
	victim  = netip.MustParseAddr("10.0.0.5")
	dnsSrv  = netip.MustParseAddr("192.0.2.53")
	t0      = time.Unix(1700000000, 0)
)

// feeds everything, counts how often it fired
func countFires(d Detector, evs []event.Event) int {
	n := 0
	for _, ev := range evs {
		if _, fired := d.Feed(ev); fired {
			n++
		}
	}
	return n
}

func TestPortScanFiresOnce(t *testing.T) {
	var evs []event.Event
	// 50 ports in 5s, way over the threshold, cooldown should keep it at 1
	for i := 0; i < 50; i++ {
		evs = append(evs, event.Event{
			V: event.Version, TS: t0.Add(time.Duration(i) * 100 * time.Millisecond),
			Proto: "tcp", SrcIP: scanner, DstIP: victim,
			SrcPort: 40000, DstPort: uint16(1 + i), TCPFlags: "SYN",
		})
	}
	if n := countFires(&PortScan{}, evs); n != 1 {
		t.Fatalf("50 port syn scan: want 1 alert, got %d", n)
	}
}

func TestPortScanIgnoresDNSReplies(t *testing.T) {
	var evs []event.Event
	// dns server answering from 53 to a bunch of random high client ports
	for i := 0; i < 30; i++ {
		evs = append(evs, event.Event{
			V: event.Version, TS: t0.Add(time.Duration(i) * 50 * time.Millisecond),
			Proto: "udp", SrcIP: dnsSrv, DstIP: victim,
			SrcPort: 53, DstPort: uint16(33000 + i*311),
		})
	}
	if n := countFires(&PortScan{}, evs); n != 0 {
		t.Fatalf("dns replies: want 0 alerts, got %d", n)
	}
}
