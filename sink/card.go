//card.go  TYTO alert card
// Layer 1, the human readable block per alert. Readable at 2 AM is the whole point.
package sink

import (
	"fmt"
	"strings"

	"github.com/Madis-O/TYTO/alert"
)

func Card(a alert.Alert) {
	fmt.Printf("[%s] %s\n", strings.ToUpper(a.Sev), a.Detector)
	fmt.Printf("tl;dr  %s\n", a.TLDR)
	fmt.Printf("who    %s\n", a.Src)
	fmt.Printf("target %s\n", a.Dst)
	fmt.Printf("mitre  %s\n", a.Mitre)
	fmt.Printf("next   %s\n", a.Next)
}
