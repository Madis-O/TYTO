//main.go  TYTO central entry point
// Reads flags and wires the packet source into the kv sink. Redone

package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/Madis-O/TYTO/assets"
	"github.com/Madis-O/TYTO/detect"
	"github.com/Madis-O/TYTO/enrich"
	"github.com/Madis-O/TYTO/event"
	"github.com/Madis-O/TYTO/sink"
	"github.com/Madis-O/TYTO/source"
)

func main() {
	iface := flag.String("i", "vmbr2", "interface to sniff")
	asJSON := flag.Bool("json", false, "machine lines as json instead of key=value")
	verbose := flag.Bool("v", false, "print every event, not just alerts")
	pcap := flag.String("r", "", "replay a pcap file instead of sniffing live")
	seenDays := flag.Int("seen-days", 30, "forget IPs quiet this many days, 0 = never")
	flag.Parse()
	log.SetFlags(0)

	// just optional shit, looked up in the dir you run tyto from
	book, err := assets.Load("assets.json")
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}

	// same deal, no honey.json = no decoys
	honey, err := detect.LoadHoneyPort("honey.json")
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}

	seenPath := "firstseen.json"
	if *pcap != "" {
		seenPath = ""
	}
	seen, err := enrich.LoadFirstSeen(seenPath, *seenDays)
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}
	// ctrl+c or systemd stop, save first then go ig
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		if err := seen.Save(); err != nil {
			log.Fatalf("tyto: %v", err)
		}
		os.Exit(0)
	}()

	// new detector.
	detectors := []detect.Detector{&detect.PortScan{}, &detect.BruteForce{}, honey}

	// pick the line format once, not per packet
	eventLine, alertLine := sink.KV, sink.KVAlert
	if *asJSON {
		eventLine, alertLine = sink.JSON, sink.JSONAlert
	}

	// events only show with -v, alerts always get the card + a machine line
	emit := func(ev event.Event) {
		if *verbose {
			eventLine(ev)
		}
		seen.Seen(ev)
		for _, d := range detectors {
			if a, fired := d.Feed(ev); fired {
				a = book.Enrich(a)
				a = seen.Enrich(a)
				sink.Card(a)
				alertLine(a)
			}
		}
	}

	if *pcap != "" {
		if err := source.Replay(*pcap, emit); err != nil {
			log.Fatalf("tyto: %v", err)
		}
		return
	}

	// Sniff only returns when something broke
	if err := source.Sniff(*iface, emit); err != nil {
		if serr := seen.Save(); serr != nil {
			log.Printf("tyto: %v", serr)
		}
		log.Fatalf("tyto: %v", err)
	}
}

// well fuck me had to delete a lot (more so moving), anything for cleanlyness huh.
