//card.go  TYTO alert card
// Layer 1, the human readable block per alert. Readable at 2 AM is the goal

package sink

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/alert"
)

func Card(a alert.Alert) {
	fmt.Printf("[%s] %s\n", strings.ToUpper(a.Sev), a.Detector)
	fmt.Printf("tl;dr  %s\n", a.TLDR)
	fmt.Printf("who    %s\n", label(a.SrcName, a.Src))
	if a.Dst.IsValid() {
		fmt.Printf("target %s\n", label(a.DstName, a.Dst))
	}
	if !a.FirstSeen.IsZero() {
		fmt.Printf("seen   %s\n", seenLine(a.TS.Sub(a.FirstSeen), a.FirstSeen))
	}
	fmt.Printf("conf   %s\n", a.Conf)
	fmt.Printf("mitre  %s\n", a.Mitre)
	fmt.Printf("next   %s\n", a.Next)
	if a.Incident != "" {
		fmt.Printf("inc    %s\n", a.Incident)
	}
}

// one liner for more of the same incident, so its not 500 cards of bullshit
func Update(a alert.Alert) {
	fmt.Printf("+ %s  %s  %s\n", a.Incident, a.Detector, a.TLDR)
}

// under an hour = new, otherwise since when. days once its a day or more
func seenLine(age time.Duration, first time.Time) string {
	if age < time.Hour {
		return fmt.Sprintf("new, first showed up %s ago", age.Round(time.Second))
	}
	if age < 24*time.Hour {
		return fmt.Sprintf("since %s (%s)", first.Format("2006-01-02 15:04"), age.Round(time.Minute))
	}
	return fmt.Sprintf("since %s (%d days)", first.Format("2006-01-02"), int(age.Hours()/24))
}

// name (the IP) if assets.json knows it, otherwise just the IP
func label(name string, ip netip.Addr) string {
	if name == "" {
		return ip.String()
	}
	return fmt.Sprintf("%s (%s)", name, ip)
}
