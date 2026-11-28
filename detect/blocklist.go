//blocklist.go  TYTO blocklist detector
// Fires on traffic to or from known bad ips. Skeleton for now.

package detect

import (
	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

// TODO: load the bad ip list
type Blocklist struct{}

func (b *Blocklist) Name() string { return "blocklist" }

func (b *Blocklist) Feed(ev event.Event) (alert.Alert, bool) {
	// TODO: blocklist logic
	return alert.Alert{}, false
}
