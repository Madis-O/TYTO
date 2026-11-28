//kv.go  TYTO key=value sink
// Prints Events and Alerts as one key=value line each on stdout.

package sink

import (
	"fmt"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

func KV(ev event.Event) {
	fmt.Printf("v=%d ts=%s proto=%s src=%s sport=%d dst=%s dport=%d flags=%s\n",
		ev.V, ev.TS.Format(time.RFC3339Nano), ev.Proto,
		ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.TCPFlags)
}

// layer 2, text fields get quoted cus they have spaces in them
func KVAlert(a alert.Alert) {
	fmt.Printf("v=%d ts=%s detector=%s sev=%s src=%s dst=%s src_name=%q dst_name=%q tldr=%q mitre=%q next=%q\n",
		a.V, a.TS.Format(time.RFC3339Nano), a.Detector, a.Sev,
		a.Src, a.Dst, a.SrcName, a.DstName, a.TLDR, a.Mitre, a.Next)
}
