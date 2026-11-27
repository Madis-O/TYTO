//event.go  TYTO event struct
// One decoded packet, the thing everything after capture works with.
package event

import (
	"net"
	"time"
)

// bump this when the fields change so old logs stay readable
const Version = 1

type Event struct {
	V        int
	TS       time.Time
	Proto    string // tcp or udp for now
	SrcIP    net.IP
	DstIP    net.IP
	SrcPort  uint16
	DstPort  uint16
	TCPFlags string // empty for udp
}
