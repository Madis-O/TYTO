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
	"github.com/Madis-O/TYTO/incident"
	"github.com/Madis-O/TYTO/profile"
	"github.com/Madis-O/TYTO/ring"
	"github.com/Madis-O/TYTO/sink"
	"github.com/Madis-O/TYTO/source"
)

func main() {
	iface := flag.String("i", "vmbr2", "interface to sniff")
	asJSON := flag.Bool("json", false, "machine lines as json instead of key=value")
	verbose := flag.Bool("v", false, "print every event, not just alerts")
	pcap := flag.String("r", "", "replay a pcap file instead of sniffing live")
	seenDays := flag.Int("seen-days", 30, "forget IPs quiet this many days, 0 = never")
	prof := flag.String("profile", "server", "server or pi, sets memory + disk limits")
	snap := flag.Int("snap", 0, "cut evidence packets to this many bytes, 0 = full")
	dnsLive := flag.String("dns", "", "follow an adguard querylog.json live")
	dnsReplay := flag.String("dns-replay", "", "read an adguard querylog.json once and stop")
	flag.Parse()
	log.SetFlags(0)

	// server first, pi is opt in cus priorities is priorities. besides pi is limited so the default is server.
	p, err := profile.Get(*prof)
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}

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

	// no folder = no lists, same deal
	bl, err := detect.LoadBlocklist("blocklist")
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}

	replay := *pcap != "" || *dnsReplay != ""
	if replay && *dnsLive != "" {
		log.Fatalf("tyto: pick replay (-r, -dns-replay) or live (-i, -dns), not both")
	}

	seenPath := "firstseen.json"
	if replay {
		seenPath = ""
	}
	seen, err := enrich.LoadFirstSeen(seenPath, *seenDays, p.SeenCap)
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
	detectors := []detect.Detector{&detect.PortScan{}, &detect.BruteForce{}, honey, &detect.DNS{}, bl}

	// pick the line format once, not per packet
	eventLine, alertLine := sink.KV, sink.KVAlert
	if *asJSON {
		eventLine, alertLine = sink.JSON, sink.JSONAlert
	}

	incidents := &incident.Grouper{}
	rb := ring.New(p.RingAge, p.RingBytes)
	evid := sink.NewEvid("evid", p.EvidCap, *snap, incident.Quiet)

	// events only show with -v, alerts get a card or a short line plus always a machine line
	emit := func(ev event.Event, raw []byte) {
		if *verbose {
			eventLine(ev)
		}
		// raw is nil for log sources, nothing to keep then
		if raw != nil {
			rb.Push(ev.TS, ev.SrcIP, ev.DstIP, raw)
			if err := evid.Packet(ev.TS, ev.SrcIP, ev.DstIP, raw); err != nil {
				log.Fatalf("tyto: %v", err)
			}
		}
		seen.Seen(ev)
		for _, d := range detectors {
			if a, fired := d.Feed(ev); fired {
				a = book.Enrich(a)
				a = seen.Enrich(a)
				a, full := incidents.Add(a)
				if full {
					sink.Card(a)
				} else {
					sink.Update(a)
				}
				alertLine(a) // machines always get every alert
				if raw != nil {
					if err := evid.Alert(a, rb.For(a.Src)); err != nil {
						log.Fatalf("tyto: %v", err)
					}
				}
			}
		}
	}

	// one queue, detectors cant handle two sources at once
	type item struct {
		ev  event.Event
		raw []byte
	}
	q := make(chan item, 4096)
	push := func(ev event.Event, raw []byte) { q <- item{ev, raw} }

	if replay {
		// one after another so incident ids stay the same
		go func() {
			if *pcap != "" {
				if err := source.Replay(*pcap, push); err != nil {
					log.Fatalf("tyto: %v", err)
				}
			}
			if *dnsReplay != "" {
				if err := source.DNSLogReplay(*dnsReplay, push); err != nil {
					log.Fatalf("tyto: %v", err)
				}
			}
			close(q)
		}()
	} else {
		live := func(name string, run func() error) {
			go func() {
				err := run()
				if serr := seen.Save(); serr != nil {
					log.Printf("tyto: %v", serr)
				}
				log.Fatalf("tyto: %s: %v", name, err)
			}()
		}
		if *iface != "" {
			live("sniff", func() error { return source.Sniff(*iface, push) })
		}
		if *dnsLive != "" {
			live("dnslog", func() error { return source.DNSLog(*dnsLive, push) })
		}
		if *iface == "" && *dnsLive == "" {
			log.Fatalf("tyto: nothing to watch, give -i and/or -dns")
		}
	}

	for it := range q {
		emit(it.ev, it.raw)
	}
	evid.Close()
}

// well fuck me had to delete a lot (more so moving), anything for cleanlyness huh.
