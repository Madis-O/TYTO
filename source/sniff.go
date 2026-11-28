//sniff.go  TYTO packet source
// Opens a raw socket on one interface, decodes ipv4 tcp/udp into Events and hands each to emit. Linux only.

package source

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/event"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// blocks forever, only comes back with an error
func Sniff(iface string, emit func(event.Event)) error {
	// raw sockets need root, no point going further without it
	if os.Geteuid() != 0 {
		return errors.New("need root, run with sudo")
	}

	// pure go AF_PACKET socket, no cgo/libpcap bullshit, Linux only
	h, err := pcapgo.NewEthernetHandle(iface)
	if err != nil {
		return fmt.Errorf("cant open %q: %v", iface, err)
	}
	defer h.Close()

	for {
		data, ci, err := h.ReadPacketData()
		if err != nil {
			return fmt.Errorf("read on %q died: %v", iface, err)
		}
		ev, ok := decode(data, ci.Timestamp)
		if !ok {
			continue // arp, ipv6, icmp etc, skip for now
		}
		emit(ev)
	}
}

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
