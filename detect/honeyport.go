//honeyport.go  TYTO honeyport detector
// Fires on any touch of a decoy ip:port, nobody legit should ever go there. Skeleton for now.

package detect

import (
	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

// TODO: list of decoy ip:ports
type HoneyPort struct{}

func (h *HoneyPort) Name() string { return "honeyport" }

func (h *HoneyPort) Feed(ev event.Event) (alert.Alert, bool) {
	// TODO: honeyport logic
	return alert.Alert{}, false
}
