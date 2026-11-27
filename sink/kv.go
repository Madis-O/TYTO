//kv.go  TYTO key=value sink
// Prints each Event as one key=value line on stdout.
package sink

import (
	"fmt"
	"time"

	"github.com/Madis-O/TYTO/event"
)

func KV(ev event.Event) {
	fmt.Printf("v=%d ts=%s proto=%s src=%s sport=%d dst=%s dport=%d flags=%s\n",
		ev.V, ev.TS.Format(time.RFC3339Nano), ev.Proto,
		ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.TCPFlags)
}
