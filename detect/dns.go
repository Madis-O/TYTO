//dns.go  TYTO dns detector
// Fires on weird / high entropy domains (dga, tunneling). Skeleton for now.

package detect

import (
	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

// TODO: needs domains in Event first
type DNS struct{}

func (d *DNS) Name() string { return "dns" }

func (d *DNS) Feed(ev event.Event) (alert.Alert, bool) {
	// TODO: entropy / weirdness logic
	return alert.Alert{}, false
}
