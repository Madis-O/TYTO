//sniff_linux.go  TYTO live packet source
// Opens a raw socket on one interface and hands each decoded Event to emit. Linux only.

package source

import (
	"errors"
	"fmt"
	"os"

	"github.com/Madis-O/TYTO/event"
	"github.com/gopacket/gopacket/pcapgo"
)

// blocks forever, only comes back with an error
func Sniff(iface string, emit func(event.Event, []byte)) error {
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
		ev.Source = "sniff"
		emit(ev, data)
	}
}
