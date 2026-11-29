//replay_test.go  TYTO replay tests
// Builds a fake portscan pcap, replays it, portscan should fire once.

package source

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/detect"
	"github.com/Madis-O/TYTO/event"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// 30 SYNs from 10.0.0.66 to 30 ports on 10.0.0.5, 100ms apart. lives in a temp dir, never in the repo
// ng = write it as pcapng like wireshark does
func fakeScan(t *testing.T, ng bool) string {
	path := filepath.Join(t.TempDir(), "scan.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var w interface {
		WritePacket(gopacket.CaptureInfo, []byte) error
	}
	if ng {
		nw, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatal(err)
		}
		defer nw.Flush()
		w = nw
	} else {
		pw := pcapgo.NewWriter(f)
		if err := pw.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			t.Fatal(err)
		}
		w = pw
	}
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < 30; i++ {
		eth := &layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 0x66},
			DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 0x05},
			EthernetType: layers.EthernetTypeIPv4,
		}
		ip := &layers.IPv4{
			Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP,
			SrcIP: net.IP{10, 0, 0, 66}, DstIP: net.IP{10, 0, 0, 5},
		}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: layers.TCPPort(1 + i), SYN: true}
		tcp.SetNetworkLayerForChecksum(ip)

		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		ci := gopacket.CaptureInfo{
			Timestamp:     t0.Add(time.Duration(i) * 100 * time.Millisecond),
			CaptureLength: len(data), Length: len(data),
		}
		if err := w.WritePacket(ci, data); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestReplayPortScan(t *testing.T) { replayScan(t, false) }

func TestReplayPcapng(t *testing.T) { replayScan(t, true) }

func replayScan(t *testing.T, ng bool) {
	ps := &detect.PortScan{}
	var evs, alerts int
	err := Replay(fakeScan(t, ng), func(ev event.Event, _ []byte) {
		evs++
		if ev.Source != "replay" {
			t.Errorf("source: want replay, got %q", ev.Source)
		}
		if _, fired := ps.Feed(ev); fired {
			alerts++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if evs != 30 || alerts != 1 {
		t.Fatalf("want 30 events + 1 alert, got %d + %d", evs, alerts)
	}
}

func TestReplayMissingFile(t *testing.T) {
	if err := Replay("nope.pcap", func(event.Event, []byte) {}); err == nil {
		t.Fatal("missing file should error, got nil")
	}
}
