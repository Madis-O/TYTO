//portscan_test.go  TYTO portscan tests
// A real scan fires once, dns replies dont fire at all.

package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

var (
	scanner = netip.MustParseAddr("10.0.0.66")
	victim  = netip.MustParseAddr("10.0.0.5")
	dnsSrv  = netip.MustParseAddr("192.0.2.53")
	t0      = time.Unix(1700000000, 0)
)

// feeds everything, gives back every alert that fired
func collect(d Detector, evs []event.Event) []alert.Alert {
	var got []alert.Alert
	for _, ev := range evs {
		if a, fired := d.Feed(ev); fired {
			got = append(got, a)
		}
	}
	return got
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
	got := collect(&PortScan{}, evs)
	if len(got) != 1 {
		t.Fatalf("50 port syn scan: want 1 alert, got %d", len(got))
	}
	a := got[0]
	if a.V != alert.Version || a.Detector != "portscan" || a.Sev != alert.SevHigh || a.Conf != alert.SevHigh {
		t.Errorf("wrong header fields: %+v", a)
	}
	if a.Src != scanner || a.Dst != victim {
		t.Errorf("wrong src/dst: %s -> %s", a.Src, a.Dst)
	}
	if a.Mitre != "Discovery T1046" {
		t.Errorf("wrong mitre: %q", a.Mitre)
	}
	if a.Next != "is 10.0.0.66 yours? if not, isolate it" {
		t.Errorf("wrong next: %q", a.Next)
	}
	if a.TLDR != "portscan from 10.0.0.66: 20 ports on 10.0.0.5 in 1.9s" {
		t.Errorf("wrong tldr: %q", a.TLDR)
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
	if got := collect(&PortScan{}, evs); len(got) != 0 {
		t.Fatalf("dns replies: want 0 alerts, got %d", len(got))
	}
}
