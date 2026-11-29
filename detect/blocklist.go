//blocklist.go  TYTO blocklist detector
// Reads every .txt in blocklist/ (ips, domains, hosts file lines) and fires when traffic or dns hits one.

package detect

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

const blCooldown = 10 * time.Minute

type Blocklist struct {
	ips       map[netip.Addr]string // -> list file it came from
	domains   map[string]string
	last      map[string]time.Time
	lastPrune time.Time
}

func LoadBlocklist(dir string) (*Blocklist, error) {
	b := &Blocklist{ips: map[netip.Addr]string{}, domains: map[string]string{}, last: map[string]time.Time{}}
	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if err := b.load(f); err != nil {
			return nil, err
		}
	}
	return b, nil
}

func (b *Blocklist) load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cant open %s: %v", path, err)
	}
	defer f.Close()

	name := filepath.Base(path)
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
			continue
		case len(fields) == 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1"):
			// hosts file style, what pihole and urlhaus use
			b.domains[strings.ToLower(fields[1])] = name
		case len(fields) == 1:
			if ip, err := netip.ParseAddr(fields[0]); err == nil {
				b.ips[ip] = name
			} else if strings.Contains(fields[0], ".") {
				b.domains[strings.ToLower(strings.TrimSuffix(fields[0], "."))] = name
			} else {
				return fmt.Errorf("%s:%d: %q isnt an ip or domain", path, n, fields[0])
			}
		default:
			return fmt.Errorf("%s:%d: cant read %q", path, n, line)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read on %s died: %v", path, err)
	}
	return nil
}

func (b *Blocklist) Name() string { return "blocklist" }

func (b *Blocklist) Feed(ev event.Event) (alert.Alert, bool) {
	b.prune(ev.TS)
	if ev.Proto == "dns" {
		return b.dns(ev)
	}
	if list, ok := b.ips[ev.DstIP]; ok {
		return b.hit(ev, ev.SrcIP, ev.DstIP, list, true)
	}
	// inbound only on a fresh knock, replies to our own connection dont count
	if list, ok := b.ips[ev.SrcIP]; ok && isAttempt(ev) {
		return b.hit(ev, ev.DstIP, ev.SrcIP, list, false)
	}
	return alert.Alert{}, false
}

// one key per pair no matter the direction, so a conversation fires once
func (b *Blocklist) hit(ev event.Event, ours, bad netip.Addr, list string, out bool) (alert.Alert, bool) {
	k := ours.String() + "|" + bad.String()
	if ev.TS.Sub(b.last[k]) < blCooldown {
		return alert.Alert{}, false
	}
	b.last[k] = ev.TS

	a := alert.Alert{V: alert.Version, TS: ev.TS, Detector: b.Name(), Conf: alert.SevHigh}
	if out {
		a.Sev, a.Src, a.Dst = alert.SevHigh, ours, bad
		a.TLDR = fmt.Sprintf("%s talked to %s:%d, known bad (%s)", ours, bad, ev.DstPort, list)
		a.Mitre = "Command and Control T1071"
		a.Next = fmt.Sprintf("%s is probably infected, isolate it and look at what made that connection", ours)
	} else {
		a.Sev, a.Src, a.Dst = alert.SevMed, bad, ours
		a.TLDR = fmt.Sprintf("known bad %s knocked on %s:%d (%s)", bad, ours, ev.DstPort, list)
		a.Mitre = "Initial Access T1190"
		a.Next = fmt.Sprintf("check nothing on %s answered %s, block it at the edge", ours, bad)
	}
	return a, true
}

// sub.evil.com counts if evil.com is listed
func (b *Blocklist) dns(ev event.Event) (alert.Alert, bool) {
	for d := ev.Domain; d != ""; {
		if list, ok := b.domains[d]; ok {
			k := ev.SrcIP.String() + "|" + d
			if ev.TS.Sub(b.last[k]) < blCooldown {
				return alert.Alert{}, false
			}
			b.last[k] = ev.TS
			return alert.Alert{
				V: alert.Version, TS: ev.TS, Detector: b.Name(),
				Sev: alert.SevHigh, Conf: alert.SevHigh, Src: ev.SrcIP,
				TLDR:  fmt.Sprintf("%s looked up %s, known bad (%s)", ev.SrcIP, ev.Domain, list),
				Mitre: "Command and Control T1071",
				Next:  fmt.Sprintf("find what on %s asked for it, if it connected after its probably infected", ev.SrcIP),
			}, true
		}
		_, rest, ok := strings.Cut(d, ".")
		if !ok {
			break
		}
		d = rest
	}
	return alert.Alert{}, false
}

func (b *Blocklist) prune(now time.Time) {
	if now.Sub(b.lastPrune) < blCooldown {
		return
	}
	b.lastPrune = now
	for k, t := range b.last {
		if now.Sub(t) >= blCooldown {
			delete(b.last, k)
		}
	}
}
