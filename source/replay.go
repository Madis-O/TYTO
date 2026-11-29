//replay.go  TYTO pcap replay source
// Reads packets from a pcap file instead of a live interface. No root, runs anywhere.

package source

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Madis-O/TYTO/event"
	"github.com/gopacket/gopacket"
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

	// pcap or pcapng now, wireshark saves pcapng by default (found out the hard way)
	r, err := open(f)
	if err != nil {
		return fmt.Errorf("%s isnt a pcap or pcapng: %v", path, err)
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

// both readers have these two, thats all replay needs
type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
}

// first 4 bytes tell: 0a0d0d0a = pcapng, anything else try plain pcap
func open(f *os.File) (packetReader, error) {
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if string(magic) == "\x0a\x0d\x0d\x0a" {
		return pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	}
	return pcapgo.NewReader(f)
}
