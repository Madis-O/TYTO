//dns_test.go  TYTO dns detector tests
// Tunneling and dga fire once, normal browsing and chromes random probes dont.

package detect

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

var laptop = netip.MustParseAddr("10.0.0.20")

func q(i int, domain, rcode string) event.Event {
	return event.Event{
		V: event.Version, TS: t0.Add(time.Duration(i) * time.Second),
		Source: "dnslog", Proto: "dns", SrcIP: laptop, Domain: domain, RCode: rcode,
	}
}

func randomName(seed int) string {
	b := make([]byte, 12)
	x := uint32(seed*7919 + 1)
	for i := range b {
		x = x*1103515245 + 12345
		b[i] = 'a' + byte((x>>16)%26)
	}
	return string(b)
}

func TestDNSTunnelFiresOnce(t *testing.T) {
	var evs []event.Event
	for i := 0; i < 30; i++ {
		evs = append(evs, q(i, fmt.Sprintf("%s%04d.x7f2.example.com", "aGVsbG8gd29ybGQgZGF0YQ", i), "NOERROR"))
	}
	got := collect(&DNS{}, evs)
	if len(got) != 1 || got[0].Mitre != "Command and Control T1071.004" {
		t.Fatalf("30 long subdomains: want 1 tunneling alert, got %+v", got)
	}
}

func TestDNSNormalBrowsing(t *testing.T) {
	var evs []event.Event
	for i := 0; i < 50; i++ {
		evs = append(evs, q(i, []string{"www.example.com", "cdn.example.com", "api.example.org", "example.net"}[i%4], "NOERROR"))
	}
	if got := collect(&DNS{}, evs); len(got) != 0 {
		t.Fatalf("normal browsing: want 0 alerts, got %d", len(got))
	}
}

func TestDNSDGAFiresHigh(t *testing.T) {
	var evs []event.Event
	for i := 0; i < 15; i++ {
		evs = append(evs, q(i, randomName(i)+".com", "NXDOMAIN"))
	}
	got := collect(&DNS{}, evs)
	if len(got) != 1 {
		t.Fatalf("15 random nxdomains: want 1 dga alert, got %d", len(got))
	}
	if got[0].Mitre != "Command and Control T1568.002" || got[0].Conf != alert.SevHigh {
		t.Errorf("wrong dga alert: %+v", got[0])
	}
}

func TestDNSChromeProbesQuiet(t *testing.T) {
	var evs []event.Event
	for i := 0; i < 20; i++ {
		evs = append(evs, q(i, randomName(i), "NXDOMAIN"))
	}
	evs = append(evs, q(30, "exmaple.com", "NXDOMAIN"), q(31, "gogle.com", "NXDOMAIN"))
	if got := collect(&DNS{}, evs); len(got) != 0 {
		t.Fatalf("probes + typos: want 0 alerts, got %d", len(got))
	}
}
