//firstseen_test.go  TYTO first seen tests
// Learns both directions then survives a save + load, forgets quiet IPs unless told not to with tyto -seen-days 0

package enrich

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

var (
	box      = netip.MustParseAddr("10.0.0.5")
	attacker = netip.MustParseAddr("10.0.0.66")
	other    = netip.MustParseAddr("192.0.2.10")
	t0       = time.Unix(1700000000, 0).UTC()
	day      = 24 * time.Hour
)

func ev(ts time.Time, src, dst netip.Addr) event.Event {
	return event.Event{V: event.Version, TS: ts, Proto: "tcp", SrcIP: src, DstIP: dst}
}

func TestFirstSeenBothDirections(t *testing.T) {
	f, _ := LoadFirstSeen("", 30, 1000)
	f.Seen(ev(t0, attacker, box))
	f.Seen(ev(t0.Add(27*day), box, other))
	a := f.Enrich(alert.Alert{Src: box})
	if !a.FirstSeen.Equal(t0) {
		t.Fatalf("box first seen: want %s, got %s", t0, a.FirstSeen)
	}
}

func TestFirstSeenMemoryOnly(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	f, _ := LoadFirstSeen("", 30, 1000)
	f.Seen(ev(t0, attacker, box))
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Fatalf("memory only wrote %d files", len(files))
	}
}

func TestFirstSeenSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firstseen.json")
	f, _ := LoadFirstSeen(path, 30, 1000)
	f.Seen(ev(t0, attacker, box))
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	g, err := LoadFirstSeen(path, 30, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if a := g.Enrich(alert.Alert{Src: attacker}); !a.FirstSeen.Equal(t0) {
		t.Fatalf("after reload: want %s, got %s", t0, a.FirstSeen)
	}
}

func forgetRun(t *testing.T, keepDays int) alert.Alert {
	path := filepath.Join(t.TempDir(), "firstseen.json")
	f, _ := LoadFirstSeen(path, keepDays, 1000)
	f.Seen(ev(t0, attacker, box))
	f.Seen(ev(t0.Add(31*day), other, box))
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	return f.Enrich(alert.Alert{Src: attacker})
}

func TestFirstSeenForgets(t *testing.T) {
	if a := forgetRun(t, 30); !a.FirstSeen.IsZero() {
		t.Fatalf("31 days quiet with 30 day keep: should be forgotten, got %s", a.FirstSeen)
	}
}

func TestFirstSeenKeepForever(t *testing.T) {
	if a := forgetRun(t, 0); !a.FirstSeen.Equal(t0) {
		t.Fatalf("-seen-days 0: should never forget, got %s", a.FirstSeen)
	}
}

func TestFirstSeenBadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firstseen.json")
	os.WriteFile(path, []byte(`{"not an ip":{}}`), 0o600)
	if _, err := LoadFirstSeen(path, 30, 1000); err == nil {
		t.Fatal("bad ip in file should error")
	}
}
