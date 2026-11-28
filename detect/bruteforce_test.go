//bruteforce_test.go  TYTO brute force tests
// Hammering SSH fires once, the same hammering on port 80 doesnt

package detect

import (
	"testing"
	"time"

	"github.com/Madis-O/TYTO/event"
)

// 15 SYNs a second apart, all from scanner to victim on one port
func synBurst(port uint16) []event.Event {
	var evs []event.Event
	for i := 0; i < 15; i++ {
		evs = append(evs, event.Event{
			V: event.Version, TS: t0.Add(time.Duration(i) * time.Second),
			Proto: "tcp", SrcIP: scanner, DstIP: victim,
			SrcPort: uint16(50000 + i), DstPort: port, TCPFlags: "SYN",
		})
	}
	return evs
}

func TestBruteForceSSHFiresOnce(t *testing.T) {
	got := collect(&BruteForce{}, synBurst(22))
	if len(got) != 1 {
		t.Fatalf("15 syns to 22: want 1 alert, got %d", len(got))
	}
	if got[0].Detector != "bruteforce" || got[0].Mitre != "Credential Access T1110" || got[0].Conf != "med" {
		t.Errorf("wrong alert: %+v", got[0])
	}
}

func TestBruteForceIgnoresWeb(t *testing.T) {
	if got := collect(&BruteForce{}, synBurst(80)); len(got) != 0 {
		t.Fatalf("15 syns to 80: want 0 alerts, got %d", len(got))
	}
}
