//card.go  TYTO alert card
// Layer 1, the human readable block per alert. Readable at 2 AM is the goal

package sink

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/Madis-O/TYTO/alert"
)

func Card(a alert.Alert) {
	fmt.Printf("[%s] %s\n", strings.ToUpper(a.Sev), a.Detector)
	fmt.Printf("tl;dr  %s\n", a.TLDR)
	fmt.Printf("who    %s\n", label(a.SrcName, a.Src))
	fmt.Printf("target %s\n", label(a.DstName, a.Dst))
	if !a.FirstSeen.IsZero() {
		fmt.Printf("seen   since %s\n", stamp(a.FirstSeen))
	}
	fmt.Printf("conf   %s\n", a.Conf)
	fmt.Printf("mitre  %s\n", a.Mitre)
	fmt.Printf("next   %s\n", a.Next)
	if a.Incident != "" {
		fmt.Printf("inc    %s\n", a.Incident)
	}
}

// name (the IP) if assets.json knows it, otherwise just the IP
func label(name string, ip netip.Addr) string {
	if name == "" {
		return ip.String()
	}
	return fmt.Sprintf("%s (%s)", name, ip)
}
