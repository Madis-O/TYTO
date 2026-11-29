//blocklist_test.go  TYTO blocklist tests
// Every line format loads, out to a bad ip = high once, a bad ip knocking = med, dns hits subdomains too.

package detect

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

var bad = netip.MustParseAddr("192.0.2.66")

func testBlocklist(t *testing.T) *Blocklist {
	dir := t.TempDir()
	list := "# feodo style\n192.0.2.66\n\nevil.example  # comment\n0.0.0.0 malware.example\n"
	os.WriteFile(filepath.Join(dir, "test.txt"), []byte(list), 0o600)
	os.WriteFile(filepath.Join(dir, "notes.md"), []byte("not a list"), 0o600)
	b, err := LoadBlocklist(dir)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pkt(sec int, src, dst netip.Addr, dport uint16, flags string) event.Event {
	return event.Event{V: event.Version, TS: t0.Add(time.Duration(sec) * time.Second),
		Proto: "tcp", SrcIP: src, DstIP: dst, SrcPort: 50000, DstPort: dport, TCPFlags: flags}
}

func TestBlocklistLoads(t *testing.T) {
	b := testBlocklist(t)
	if len(b.ips) != 1 || len(b.domains) != 2 {
		t.Fatalf("want 1 ip + 2 domains, got %d + %d", len(b.ips), len(b.domains))
	}
}

func TestBlocklistBadLine(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x.txt"), []byte("notanything\n"), 0o600)
	if _, err := LoadBlocklist(dir); err == nil {
		t.Fatal("junk line should error")
	}
}

func TestBlocklistNoFolder(t *testing.T) {
	if _, err := LoadBlocklist(filepath.Join(t.TempDir(), "nope")); err != nil {
		t.Fatal(err)
	}
}

func TestBlocklistOutbound(t *testing.T) {
	// a whole conversation: syn out, syn-ack back, data both ways
	evs := []event.Event{
		pkt(0, laptop, bad, 443, "SYN"), pkt(0, bad, laptop, 50000, "SYN,ACK"),
		pkt(1, laptop, bad, 443, "ACK"), pkt(2, bad, laptop, 50000, "PSH,ACK"),
	}
	got := collect(testBlocklist(t), evs)
	if len(got) != 1 {
		t.Fatalf("one conversation: want 1 alert, got %d", len(got))
	}
	if got[0].Sev != alert.SevHigh || got[0].Src != laptop || got[0].Dst != bad {
		t.Errorf("outbound should be high with our box as src: %+v", got[0])
	}
}

func TestBlocklistInbound(t *testing.T) {
	got := collect(testBlocklist(t), []event.Event{pkt(0, bad, victim, 22, "SYN")})
	if len(got) != 1 || got[0].Sev != alert.SevMed || got[0].Src != bad {
		t.Fatalf("bad ip knocking: want 1 med alert with it as src, got %+v", got)
	}
}

func TestBlocklistDNS(t *testing.T) {
	evs := []event.Event{q(0, "cdn.evil.example", "NOERROR"), q(1, "malware.example", "NOERROR"), q(2, "www.example.com", "NOERROR")}
	if got := collect(testBlocklist(t), evs); len(got) != 2 {
		t.Fatalf("want 2 dns hits (subdomain + hosts line), got %d", len(got))
	}
}
