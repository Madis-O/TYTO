//incident_test.go  TYTO incident tests
// Same attacker gets one id, worse means full card again, 30 min quiet gets a new id and replays get the same id.

package incident

import (
	"net/netip"
	"regexp"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/alert"
)

var (
	attacker = netip.MustParseAddr("10.0.0.66")
	other    = netip.MustParseAddr("192.0.2.10")
	t0       = time.Unix(1700000000, 0)
)

func al(min int, src netip.Addr, det, sev, conf string) alert.Alert {
	return alert.Alert{V: alert.Version, TS: t0.Add(time.Duration(min) * time.Minute), Src: src, Detector: det, Sev: sev, Conf: conf}
}

func TestIncidentGroupsSameSrc(t *testing.T) {
	g := &Grouper{}
	a1, full1 := g.Add(al(0, attacker, "portscan", alert.SevHigh, alert.SevHigh))
	a2, full2 := g.Add(al(2, attacker, "bruteforce", alert.SevMed, alert.SevMed))
	if a1.Incident == "" || a1.Incident != a2.Incident {
		t.Fatalf("same attacker should share an id: %q vs %q", a1.Incident, a2.Incident)
	}
	if !full1 || full2 {
		t.Fatalf("want full card then short line, got %v %v", full1, full2)
	}
}

func TestIncidentWorseShowsCard(t *testing.T) {
	g := &Grouper{}
	g.Add(al(0, attacker, "honeyport", alert.SevHigh, alert.SevMed))
	if _, full := g.Add(al(1, attacker, "honeyport", alert.SevHigh, alert.SevHigh)); !full {
		t.Fatal("conf med -> high should show the full card again")
	}
}

func TestIncidentClosesAfterQuiet(t *testing.T) {
	g := &Grouper{}
	a1, _ := g.Add(al(0, attacker, "portscan", alert.SevHigh, alert.SevHigh))
	a2, full := g.Add(al(31, attacker, "portscan", alert.SevHigh, alert.SevHigh))
	if a1.Incident == a2.Incident || !full {
		t.Fatalf("31 min quiet should start a new incident with a full card: %q %q %v", a1.Incident, a2.Incident, full)
	}
}

func TestIncidentSplitsBySrc(t *testing.T) {
	g := &Grouper{}
	a1, _ := g.Add(al(0, attacker, "portscan", alert.SevHigh, alert.SevHigh))
	a2, _ := g.Add(al(0, other, "portscan", alert.SevHigh, alert.SevHigh))
	if a1.Incident == a2.Incident {
		t.Fatal("different attackers should get different incidents")
	}
}

func TestIncidentIDShapeAndReplay(t *testing.T) {
	a := al(0, attacker, "portscan", alert.SevHigh, alert.SevHigh)
	id1, _ := (&Grouper{}).Add(a)
	id2, _ := (&Grouper{}).Add(a)
	if !regexp.MustCompile(`^TYTO-INC-20231114-[0-9A-F]{6}$`).MatchString(id1.Incident) {
		t.Fatalf("bad id shape: %q", id1.Incident)
	}
	if id1.Incident != id2.Incident {
		t.Fatalf("same alert should give the same id: %q vs %q", id1.Incident, id2.Incident)
	}
}
