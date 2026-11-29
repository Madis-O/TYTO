//replay.go  TYTO pcap replay source
// Reads packets from a pcap file instead of a live interface. No root, runs anywhere.

package source

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Madis-O/TYTO/event"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// reads the whole file then returns, nil means got to the end fine
func Replay(path string, emit func(event.Event, []byte)) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cant open %s: %v", path, err)
	}
	defer f.Close()

	// plain pcap only. wireshark saves pcapng by default so save as pcap, found out the hard way.
	r, err := pcapgo.NewReader(f)
	if err != nil {
		return fmt.Errorf("%s isnt a pcap (pcapng wont work): %v", path, err)
	}
	// decode expects ethernet and anything else would just give 0 events quietly
	if r.LinkType() != layers.LinkTypeEthernet {
		return fmt.Errorf("%s is %s, need ethernet (tcpdump -i any gives linux sll)", path, r.LinkType())
	}

	for {
		data, ci, err := r.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read on %s died: %v", path, err)
		}
		ev, ok := decode(data, ci.Timestamp)
		if !ok {
			continue
		}
		ev.Source = "replay"
		emit(ev, data)
	}
}
