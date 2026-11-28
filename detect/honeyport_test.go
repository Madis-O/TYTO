//honeyport_test.go  TYTO honeyport tests
// One touch fires med, a 2nd decoy fires high, the rest stays quiet. Normal traffic never fires.

package detect

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

// decoys on 10.0.0.5:2222, 10.0.0.5:3306, 10.0.0.5:5900
func testHoney(t *testing.T) *HoneyPort {
	path := filepath.Join(t.TempDir(), "honey.json")
	raw := `[{"ip":"10.0.0.5","port":2222,"note":"fake ssh"},{"ip":"10.0.0.5","port":3306},{"ip":"10.0.0.5","port":5900}]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := LoadHoneyPort(path)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func syn(sec int, port uint16, flags string) event.Event {
	return event.Event{
		V: event.Version, TS: t0.Add(time.Duration(sec) * time.Second),
		Proto: "tcp", SrcIP: scanner, DstIP: victim,
		SrcPort: 50000, DstPort: port, TCPFlags: flags,
	}
}

func TestHoneyPortEscalates(t *testing.T) {
	// same decoy twice, then 2 more decoys
	evs := []event.Event{syn(0, 2222, "SYN"), syn(1, 2222, "SYN"), syn(2, 3306, "SYN"), syn(3, 5900, "SYN")}
	got := collect(testHoney(t), evs)
	if len(got) != 2 {
		t.Fatalf("want 2 alerts (first touch + escalation), got %d", len(got))
	}
	if got[0].Conf != alert.SevMed || got[0].TLDR != "honeyport: 10.0.0.66 touched decoy 10.0.0.5:2222 (fake ssh)" {
		t.Errorf("first alert wrong: %+v", got[0])
	}
	if got[1].Conf != alert.SevHigh || got[1].Sev != alert.SevHigh {
		t.Errorf("2nd decoy should be high conf: %+v", got[1])
	}
}

func TestHoneyPortIgnoresNormal(t *testing.T) {
	// real port, and the decoy box answering back
	evs := []event.Event{syn(0, 22, "SYN"), syn(1, 2222, "SYN,ACK"), syn(2, 2222, "RST,ACK")}
	if got := collect(testHoney(t), evs); len(got) != 0 {
		t.Fatalf("want 0 alerts, got %d", len(got))
	}
}

func TestHoneyPortNewEpisode(t *testing.T) {
	// 10 min apart = 2 separate touches, both fire
	evs := []event.Event{syn(0, 2222, "SYN"), syn(600, 2222, "SYN")}
	if got := collect(testHoney(t), evs); len(got) != 2 {
		t.Fatalf("want 2 alerts, got %d", len(got))
	}
}

func TestHoneyPortNoFile(t *testing.T) {
	h, err := LoadHoneyPort(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(h, []event.Event{syn(0, 2222, "SYN")}); len(got) != 0 {
		t.Fatalf("no decoys: want 0 alerts, got %d", len(got))
	}
}

func TestHoneyPortBadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "honey.json")
	os.WriteFile(path, []byte(`[{"ip":"10.0.0.5"}]`), 0o600)
	if _, err := LoadHoneyPort(path); err == nil {
		t.Fatal("decoy without port should error")
	}
}
