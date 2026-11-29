//main.go  TYTO central entry point
// Reads flags and wires the packet source into the kv sink. Redone

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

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

// set at build: go build -ldflags "-X main.version=0.3.0"
var version = "dev"

func main() {
	iface := flag.String("i", "auto", "interface to sniff, auto = the default route one, \"\" = off")
	asJSON := flag.Bool("json", false, "machine lines as json instead of key=value")
	verbose := flag.Bool("v", false, "print every event, not just alerts")
	pcap := flag.String("r", "", "replay a pcap file instead of sniffing live")
	seenDays := flag.Int("seen-days", 30, "forget IPs quiet this many days, 0 = never")
	prof := flag.String("profile", "server", "server or pi, sets memory + disk limits")
	snap := flag.Int("snap", 0, "cut evidence packets to this many bytes, 0 = full")
	dnsLive := flag.String("dns", "", "follow an adguard querylog.json live")
	dnsReplay := flag.String("dns-replay", "", "read an adguard querylog.json once and stop")
	dir := flag.String("dir", ".", "where tyto keeps its files (assets.json, honey.json, blocklist/, firstseen.json, evid/)")
	outFile := flag.String("out", "", "machine lines to this file instead of the screen, appended")
	showVersion := flag.Bool("version", false, "print the version and stop")
	flag.Parse()
	log.SetFlags(0)

	if *showVersion {
		fmt.Println("tyto", version)
		return
	}
	at := func(name string) string { return filepath.Join(*dir, name) }

	// server first, pi is opt in cus priorities is priorities. besides pi is limited so the default is server.
	p, err := profile.Get(*prof)
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}

	// just optional shit, looked up in the dir you run tyto from
	book, err := assets.Load(at("assets.json"))
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}

	// same deal, no honey.json = no decoys
	honey, err := detect.LoadHoneyPort(at("honey.json"))
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}

	// env empty = sentinel off. bad keys stop us here, not 10 min later when stuff goes to shit
	sent, err := sink.SentinelFromEnv()
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}
	if sent != nil {
		if err := sent.Check(); err != nil {
			log.Fatalf("tyto: %v", err)
		}
		go sent.Run(10 * time.Second)
	}

	// no folder = no lists, same deal
	bl, err := detect.LoadBlocklist(at("blocklist"))
	if err != nil {
		log.Fatalf("tyto: %v", err)
	}

	replay := *pcap != "" || *dnsReplay != ""
	if replay && *dnsLive != "" {
		log.Fatalf("tyto: pick replay (-r, -dns-replay) or live (-i, -dns), not both")
	}

	seenPath := at("firstseen.json")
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
		if sent != nil {
			if err := sent.Flush(); err != nil {
				log.Fatalf("tyto: last alerts didnt make it to sentinel: %v", err)
			}
		}
		os.Exit(0)
	}()

	// new detector.
	detectors := []detect.Detector{&detect.PortScan{}, &detect.BruteForce{}, honey, &detect.DNS{}, bl}

	if *outFile != "" {
		path := *outFile
		if !filepath.IsAbs(path) {
			path = at(path)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("tyto: cant open %s: %v", path, err)
		}
		defer f.Close()
		sink.SetOut(f)
	}

	// pick the line format once, not per packet
	eventLine, alertLine := sink.KV, sink.KVAlert
	if *asJSON {
		eventLine, alertLine = sink.JSON, sink.JSONAlert
	}

	incidents := &incident.Grouper{}
	rb := ring.New(p.RingAge, p.RingBytes)
	evid := sink.NewEvid(at("evid"), p.EvidCap, *snap, incident.Quiet)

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
				if sent != nil {
					sent.Add(a)
				}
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
		if *iface == "auto" {
			if *iface, err = source.DefaultIface(); err != nil {
				log.Fatalf("tyto: %v", err)
			}
		}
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
		log.Printf("tyto %s, profile %s, sniffing %q, dns %q, files in %s", version, p.Name, *iface, *dnsLive, *dir)
	}

	for it := range q {
		emit(it.ev, it.raw)
	}
	evid.Close()
	if sent != nil {
		if err := sent.Flush(); err != nil {
			log.Fatalf("tyto: last alerts didnt make it to sentinel: %v", err)
		}
	}
}

// well fuck me had to delete a lot (more so moving), anything for cleanlyness huh.
