//event.go  TYTO event struct
// One decoded packet, the thing everything after capture works with.

package event

import (
	"net/netip"
	"time"
)

// bump this when the fields change so old logs stay readable
const Version = 1

// json keys match the kv keys so both outputs read the same
type Event struct {
	V        int        `json:"v"`
	TS       time.Time  `json:"ts"`
	Proto    string     `json:"proto"` // tcp or udp for now ig
	SrcIP    netip.Addr `json:"src"`   // value type, safe as map key, doesnt point into the packet buffer
	DstIP    netip.Addr `json:"dst"`
	SrcPort  uint16     `json:"sport"`
	DstPort  uint16     `json:"dport"`
	TCPFlags string     `json:"flags"` // empty for udp
}
