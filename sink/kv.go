//kv.go  TYTO key=value sink
// Prints Events and Alerts as one key=value line each, stdout or the -out file.

package sink

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

var out io.Writer = os.Stdout

// machine lines only, cards stays on screen for humans
func SetOut(w io.Writer) {
	out = w
	enc = json.NewEncoder(w)
}

func KV(ev event.Event) {
	fmt.Fprintf(out, "v=%d ts=%s source=%s proto=%s src=%s sport=%d dst=%s dport=%d flags=%s domain=%s rcode=%s\n",
		ev.V, ev.TS.Format(time.RFC3339Nano), ev.Source, ev.Proto,
		addr(ev.SrcIP), ev.SrcPort, addr(ev.DstIP), ev.DstPort, ev.TCPFlags, ev.Domain, ev.RCode)
}

// dns has no dst, beats printing "invalid IP"
func addr(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

// layer 2, text fields get quoted cus they have spaces in them
func KVAlert(a alert.Alert) {
	fmt.Fprintf(out, "v=%d ts=%s incident=%s detector=%s sev=%s conf=%s src=%s dst=%s src_name=%q dst_name=%q first_seen=%s tldr=%q mitre=%q next=%q\n",
		a.V, a.TS.Format(time.RFC3339Nano), a.Incident, a.Detector, a.Sev, a.Conf,
		addr(a.Src), addr(a.Dst), a.SrcName, a.DstName, stamp(a.FirstSeen), a.TLDR, a.Mitre, a.Next)
}

// zero time prints as year 1, nobody wants that
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339Nano)
}
