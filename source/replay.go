//replay.go  TYTO pcap replay source
// Reads packets from a pcap file instead of a live interface. Skeleton for now.

package source

import (
	"errors"

	"github.com/Madis-O/TYTO/event"
)

// TODO: open the pcap, decode like Sniff does, emit each Event
func Replay(path string, emit func(event.Event)) error {
	return errors.New("replay not built yet")
}
