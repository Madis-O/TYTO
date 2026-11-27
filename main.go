//main.go  TYTO central entry point
// Reads flags and wires the packet source into the kv sink. Redone
package main

import (
	"flag"
	"log"

	"github.com/Madis-O/TYTO/sink"
	"github.com/Madis-O/TYTO/source"
)

func main() {
	iface := flag.String("i", "vmbr2", "interface to sniff")
	flag.Parse()
	log.SetFlags(0)

	// Sniff only returns when something broke
	if err := source.Sniff(*iface, sink.KV); err != nil {
		log.Fatalf("tyto: %v", err)
	}
}

// well fuck me had to delete a lot (more so moving), anything for cleanlyness huh.