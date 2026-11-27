//main.go  TYTO seed
// Opens a raw socket on one interface, decodes ipv4 tcp/udp into Events and prints them. Linux only.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/event"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func main() {
	iface := flag.String("i", "vmbr2", "interface to sniff")
	flag.Parse()
	log.SetFlags(0)

	// raw sockets need root, no point going further without it
	if os.Geteuid() != 0 {
		log.Fatal("tyto: need root, run with sudo")
	}

	// pure go AF_PACKET socket, no cgo/libpcap bullshit, Linux only
	h, err := pcapgo.NewEthernetHandle(*iface)
	if err != nil {
		log.Fatalf("tyto: cant open %q: %v", *iface, err)
	}
	defer h.Close()

	for {
		data, ci, err := h.ReadPacketData()
		if err != nil {
			log.Fatalf("tyto: read on %q died: %v", *iface, err)
		}
		ev, ok := decode(data, ci.Timestamp)
		if !ok {
			continue // arp, ipv6, icmp etc, skip for now
		}
		fmt.Printf("v=%d ts=%s proto=%s src=%s sport=%d dst=%s dport=%d flags=%s\n",
			ev.V, ev.TS.Format(time.RFC3339Nano), ev.Proto,
			ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.TCPFlags)
	}
}

// ethernet -> ipv4 -> tcp/udp, anything else = false
func decode(data []byte, ts time.Time) (event.Event, bool) {
	pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)

	ip, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	if !ok {
		return event.Event{}, false
	}
	ev := event.Event{V: event.Version, TS: ts, SrcIP: ip.SrcIP, DstIP: ip.DstIP}

	switch t := pkt.TransportLayer().(type) {
	case *layers.TCP:
		ev.Proto = "tcp"
		ev.SrcPort, ev.DstPort = uint16(t.SrcPort), uint16(t.DstPort)
		ev.TCPFlags = tcpFlags(t)
	case *layers.UDP:
		ev.Proto = "udp"
		ev.SrcPort, ev.DstPort = uint16(t.SrcPort), uint16(t.DstPort)
	default:
		return event.Event{}, false
	}
	return ev, true
}

// SYN,ACK style, gopacket gives bools so just stack them
func tcpFlags(t *layers.TCP) string {
	var f []string
	if t.FIN {
		f = append(f, "FIN")
	}
	if t.SYN {
		f = append(f, "SYN")
	}
	if t.RST {
		f = append(f, "RST")
	}
	if t.PSH {
		f = append(f, "PSH")
	}
	if t.ACK {
		f = append(f, "ACK")
	}
	if t.URG {
		f = append(f, "URG")
	}
	if t.ECE {
		f = append(f, "ECE")
	}
	if t.CWR {
		f = append(f, "CWR")
	}
	return strings.Join(f, ",")
}
