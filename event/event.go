//event.go  TYTO event struct
// One thing that happened, a packet or a log line. Everything after the source works with this.

package event

import (
	"net/netip"
	"time"
)

// bump this when the fields change so old logs stay readable
const Version = 3

// json keys match the kv keys so both outputs read the same
type Event struct {
	V        int        `json:"v"`
	TS       time.Time  `json:"ts"`
	Source   string     `json:"source"` // sniff, replay or dnslog
	Proto    string     `json:"proto"`  // tcp or udp for now ig
	SrcIP    netip.Addr `json:"src"`    // value type, safe as map key, doesnt point into the packet buffer
	DstIP    netip.Addr `json:"dst"`
	SrcPort  uint16     `json:"sport"`
	DstPort  uint16     `json:"dport"`
	TCPFlags string     `json:"flags"`  // empty for udp
	Domain   string     `json:"domain"` // only dns has one
	RCode    string     `json:"rcode"`  // NOERROR, NXDOMAIN etc
	// ports and flags stay zero when theres none cus its easier so, dnslog events wont have them either
}
