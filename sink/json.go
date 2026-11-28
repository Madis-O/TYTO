//json.go  TYTO json sink
// Same lines as kv.go but as json, one object per line on stdout.

package sink

import (
	"encoding/json"
	"log"
	"os"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

var enc = json.NewEncoder(os.Stdout)

func JSON(ev event.Event) { write(ev) }

func JSONAlert(a alert.Alert) { write(a) }

// if stdout is gone theres nobody to tell quietly, so die
func write(v any) {
	if err := enc.Encode(v); err != nil {
		log.Fatalf("tyto: json sink: %v", err)
	}
}
