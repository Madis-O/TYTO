//decode.go  TYTO packet decoder
// Turns raw ethernet bytes into Events. Shared by sniff and replay, builds everywhere.

package source

import (
	"net/netip"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/event"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// ethernet -> ipv4 -> tcp/udp, anything else = false
func decode(data []byte, ts time.Time) (event.Event, bool) {
	pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)

	ip, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	if !ok {
		return event.Event{}, false
	}
	// AddrFromSlice copies, so the event doesnt hang on to data
	src, ok1 := netip.AddrFromSlice(ip.SrcIP)
	dst, ok2 := netip.AddrFromSlice(ip.DstIP)
	if !ok1 || !ok2 {
		return event.Event{}, false
	}
	ev := event.Event{V: event.Version, TS: ts, SrcIP: src, DstIP: dst}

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
