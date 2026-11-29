//pcap_test.go  TYTO evidence tests
// Lead up + live packets land in one file, recording stops when the incident closes, snap and cap hold.

package sink

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/ring"
	"github.com/gopacket/gopacket/pcapgo"
)

var (
	attacker = netip.MustParseAddr("10.0.0.66")
	box      = netip.MustParseAddr("10.0.0.5")
	bystand  = netip.MustParseAddr("192.0.2.10")
	t0       = time.Unix(1700000000, 0)
	id       = "TYTO-INC-20231114-ABCDEF"
)

func sec(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }

// reads the incident pcap back, gives the captured lengths of each packet
func readBack(t *testing.T, dir string) []int {
	f, err := os.Open(filepath.Join(dir, id+".pcap"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var lens []int
	for {
		_, ci, err := r.ReadPacketData()
		if err != nil {
			return lens
		}
		lens = append(lens, ci.CaptureLength)
	}
}

func TestEvidLeadUpAndLive(t *testing.T) {
	dir := t.TempDir()
	e := NewEvid(dir, 1<<20, 0, 30*time.Minute)
	t.Cleanup(e.Close)
	rb := ring.New(time.Minute, 1<<20)
	rb.Push(sec(0), attacker, box, make([]byte, 60))
	rb.Push(sec(1), bystand, box, make([]byte, 60)) // not the attacker, stays out

	if err := e.Alert(alert.Alert{TS: sec(2), Src: attacker, Incident: id}, rb.For(attacker)); err != nil {
		t.Fatal(err)
	}
	e.Packet(sec(3), box, attacker, make([]byte, 60)) // reply, both directions count
	e.Packet(sec(4), bystand, box, make([]byte, 60))  // nope
	e.Packet(sec(5), attacker, box, make([]byte, 60))

	if got := readBack(t, dir); len(got) != 3 {
		t.Fatalf("want 1 lead up + 2 live packets, got %d", len(got))
	}
}

func TestEvidStopsWhenClosed(t *testing.T) {
	dir := t.TempDir()
	e := NewEvid(dir, 1<<20, 0, 30*time.Minute)
	t.Cleanup(e.Close)
	e.Alert(alert.Alert{TS: sec(0), Src: attacker, Incident: id}, nil)
	e.Packet(sec(60), attacker, box, make([]byte, 60))
	e.Packet(sec(31*60), attacker, box, make([]byte, 60)) // 31 min after the alert, incident is closed
	if got := readBack(t, dir); len(got) != 1 {
		t.Fatalf("want only the packet inside the incident, got %d", len(got))
	}
}

func TestEvidSnap(t *testing.T) {
	dir := t.TempDir()
	e := NewEvid(dir, 1<<20, 40, 30*time.Minute)
	t.Cleanup(e.Close)
	e.Alert(alert.Alert{TS: sec(0), Src: attacker, Incident: id}, nil)
	e.Packet(sec(1), attacker, box, make([]byte, 1500))
	if got := readBack(t, dir); len(got) != 1 || got[0] != 40 {
		t.Fatalf("snap 40: want one 40 byte packet, got %v", got)
	}
}

func TestEvidCap(t *testing.T) {
	dir := t.TempDir()
	e := NewEvid(dir, 24+2*(16+100), 0, 30*time.Minute) // room for exactly 2 packets
	t.Cleanup(e.Close)
	e.Alert(alert.Alert{TS: sec(0), Src: attacker, Incident: id}, nil)
	for i := 1; i <= 5; i++ {
		e.Packet(sec(i), attacker, box, make([]byte, 100))
	}
	if got := readBack(t, dir); len(got) != 2 {
		t.Fatalf("cap fits 2 packets, got %d", len(got))
	}
}
