//main.go  TYTO central entry point
// Reads flags and wires the packet source into the kv sink. Redone
package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/Madis-O/TYTO/detect"
	"github.com/Madis-O/TYTO/event"
	"github.com/Madis-O/TYTO/sink"
	"github.com/Madis-O/TYTO/source"
)

//FUck. 
func main() {
	iface := flag.String("i", "vmbr2", "interface to sniff")
	flag.Parse()
	log.SetFlags(0)

	// new detector.
	detectors := []detect.Detector{&detect.PortScan{}}

	// every event goes to the sink and through every detector
	emit := func(ev event.Event) {
		sink.KV(ev)
		for _, d := range detectors {
			if alert, fired := d.Feed(ev); fired {
				fmt.Println("[TYTO] " + alert)
			}
		}
	}

	// Sniff only returns when something broke
	if err := source.Sniff(*iface, emit); err != nil {
		log.Fatalf("tyto: %v", err)
	}
}

// well fuck me had to delete a lot (more so moving), anything for cleanlyness huh.