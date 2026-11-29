//dns.go  TYTO dns detector
// Fires on dns tunneling (lots of long subdomains under one domain) and dga (burst of made up domains that dont exist).

package detect

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

const (
	dnsWindow   = 60 * time.Second
	tunMinSubs  = 20
	tunMinLen   = 20
	dgaMinNX    = 10
	dnsCooldown = 5 * time.Minute
)

type tunKey struct {
	src    netip.Addr
	parent string
}

type DNS struct {
	tun       map[tunKey]map[string]time.Time
	nx        map[netip.Addr]map[string]time.Time
	last      map[string]time.Time
	lastPrune time.Time
}

func (d *DNS) Name() string { return "dns" }

func (d *DNS) Feed(ev event.Event) (alert.Alert, bool) {
	if ev.Proto != "dns" || ev.Domain == "" {
		return alert.Alert{}, false
	}
	if d.tun == nil {
		d.tun, d.nx, d.last = map[tunKey]map[string]time.Time{}, map[netip.Addr]map[string]time.Time{}, map[string]time.Time{}
	}
	d.prune(ev.TS)

	parent, sub := split(ev.Domain)
	if parent == "" {
		return alert.Alert{}, false
	}
	if a, ok := d.tunnel(ev, parent, sub); ok {
		return a, true
	}
	if ev.RCode == "NXDOMAIN" {
		return d.dga(ev, parent)
	}
	return alert.Alert{}, false
}

func (d *DNS) tunnel(ev event.Event, parent, sub string) (alert.Alert, bool) {
	if len(sub) < tunMinLen {
		return alert.Alert{}, false
	}
	k := tunKey{ev.SrcIP, parent}
	if d.tun[k] == nil {
		d.tun[k] = map[string]time.Time{}
	}
	d.tun[k][sub] = ev.TS
	trimSeen(d.tun[k], ev.TS.Add(-dnsWindow))

	ck := "tun|" + ev.SrcIP.String() + "|" + parent
	if len(d.tun[k]) < tunMinSubs || ev.TS.Sub(d.last[ck]) < dnsCooldown {
		return alert.Alert{}, false
	}
	d.last[ck] = ev.TS
	return alert.Alert{
		V: alert.Version, TS: ev.TS, Detector: d.Name(),
		Sev: alert.SevHigh, Conf: alert.SevMed,
		Src: ev.SrcIP,
		TLDR: fmt.Sprintf("dns tunneling from %s: %d long subdomains of %s in %s",
			ev.SrcIP, len(d.tun[k]), parent, dnsWindow),
		Mitre: "Command and Control T1071.004",
		Next:  fmt.Sprintf("check what on %s keeps asking %s, block the domain if its not yours", ev.SrcIP, parent),
	}, true
}

func (d *DNS) dga(ev event.Event, parent string) (alert.Alert, bool) {
	if d.nx[ev.SrcIP] == nil {
		d.nx[ev.SrcIP] = map[string]time.Time{}
	}
	d.nx[ev.SrcIP][parent] = ev.TS
	trimSeen(d.nx[ev.SrcIP], ev.TS.Add(-dnsWindow))

	names := d.nx[ev.SrcIP]
	ck := "dga|" + ev.SrcIP.String()
	if len(names) < dgaMinNX || ev.TS.Sub(d.last[ck]) < dnsCooldown {
		return alert.Alert{}, false
	}
	d.last[ck] = ev.TS

	// random names only push conf up, cdns look random too
	random := 0
	for n := range names {
		if looksRandom(n) {
			random++
		}
	}
	conf := alert.SevMed
	if random*2 >= len(names) {
		conf = alert.SevHigh
	}
	return alert.Alert{
		V: alert.Version, TS: ev.TS, Detector: d.Name(),
		Sev: alert.SevHigh, Conf: conf,
		Src: ev.SrcIP,
		TLDR: fmt.Sprintf("dga from %s: %d made up domains failed in %s (%d look random), like %s",
			ev.SrcIP, len(names), dnsWindow, random, parent),
		Mitre: "Command and Control T1568.002",
		Next:  fmt.Sprintf("%s is probably infected, look for malware on it", ev.SrcIP),
	}, true
}

// naive, co.uk gets it wrong. fine for now
func split(domain string) (parent, sub string) {
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "", ""
	}
	parent = strings.Join(labels[len(labels)-2:], ".")
	sub = strings.Join(labels[:len(labels)-2], ".")
	return parent, sub
}

func looksRandom(parent string) bool {
	name, _, _ := strings.Cut(parent, ".")
	return len(name) >= 8 && entropy(name) >= 3.0
}

func entropy(s string) float64 {
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	h := 0.0
	for _, c := range counts {
		p := float64(c) / float64(len(s))
		h -= p * math.Log2(p)
	}
	return h
}

func trimSeen(m map[string]time.Time, cutoff time.Time) {
	for k, t := range m {
		if t.Before(cutoff) {
			delete(m, k)
		}
	}
}

func (d *DNS) prune(now time.Time) {
	if now.Sub(d.lastPrune) < dnsWindow {
		return
	}
	d.lastPrune = now
	cutoff := now.Add(-dnsWindow)
	for k, m := range d.tun {
		if trimSeen(m, cutoff); len(m) == 0 {
			delete(d.tun, k)
		}
	}
	for k, m := range d.nx {
		if trimSeen(m, cutoff); len(m) == 0 {
			delete(d.nx, k)
		}
	}
	for k, t := range d.last {
		if now.Sub(t) >= dnsCooldown {
			delete(d.last, k)
		}
	}
}
