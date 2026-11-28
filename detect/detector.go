//detector.go  TYTO detector slot
// The interface every detector plugs into. Gets fed Events, says when something is off.

package detect

import (
	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

type Detector interface {
	Name() string
	Feed(ev event.Event) (alert.Alert, bool)
}
