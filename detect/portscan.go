//portscan.go  TYTO portscan detector
// Flags a source hitting 20+ distinct ports in 10s, one alert per 60s per source.

package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

// imma break down in short what is what
const (
	scanWindow   = 10 * time.Second // how far back we look
	scanMinPorts = 20               // distinct dst ports in the window = scan
	scanCooldown = 60 * time.Second // one alert per source per this long
)

// what one source ip has been up to inside the window
type scanSrc struct {
	ports     map[uint16]time.Time     // dst port -> last hit
	hosts     map[netip.Addr]time.Time // dst ip -> last hit
	lastAlert time.Time
}

type PortScan struct {
	srcs      map[netip.Addr]*scanSrc
	lastPrune time.Time
}

func (p *PortScan) Name() string { return "portscan" }

func (p *PortScan) Feed(ev event.Event) (alert.Alert, bool) {
	if !isAttempt(ev) {
		return alert.Alert{}, false
	}
	// lazy init, main just does &PortScan{}
	if p.srcs == nil {
		p.srcs = map[netip.Addr]*scanSrc{}
	}
	p.prune(ev.TS)

	s := p.srcs[ev.SrcIP]
	if s == nil {
		s = &scanSrc{ports: map[uint16]time.Time{}, hosts: map[netip.Addr]time.Time{}}
		p.srcs[ev.SrcIP] = s
	}
	s.ports[ev.DstPort] = ev.TS
	s.hosts[ev.DstIP] = ev.TS
	oldest := s.trim(ev.TS.Add(-scanWindow))

	if len(s.ports) < scanMinPorts || ev.TS.Sub(s.lastAlert) < scanCooldown {
		return alert.Alert{}, false
	}
	s.lastAlert = ev.TS

	secs := ev.TS.Sub(oldest).Seconds()
	tldr := fmt.Sprintf("portscan from %s: %d ports on %s in %.1fs",
		ev.SrcIP, len(s.ports), ev.DstIP, secs)
	if len(s.hosts) > 1 {
		tldr = fmt.Sprintf("portscan from %s: %d ports across %d hosts in %.1fs",
			ev.SrcIP, len(s.ports), len(s.hosts), secs)
	}
	// multi host scan: Dst is just the last host it hit
	return alert.Alert{
		V:        alert.Version,
		TS:       ev.TS,
		Detector: p.Name(),
		Sev:      alert.SevHigh,
		Conf:     alert.SevHigh, // 20 ports in 10s is no accident
		Src:      ev.SrcIP,
		Dst:      ev.DstIP,
		TLDR:     tldr,
		Mitre:    "Discovery T1046",
		Next:     fmt.Sprintf("is %s yours? if not, isolate it", ev.SrcIP),
	}, true
}

// tcp SYN without ACK = someones knocking, udp has no handshake so every packet counts clearly.
func isAttempt(ev event.Event) bool {
	switch ev.Proto {
	case "tcp":
		return strings.Contains(ev.TCPFlags, "SYN") && !strings.Contains(ev.TCPFlags, "ACK")
	case "udp":
		// low src port = server reply (dns, ntp, quic), not someone scanning
		return ev.SrcPort >= 1024
	}
	return false
}

// drops hits older than cutoff, gives back the oldest hit still in the window (to save your mem)
func (s *scanSrc) trim(cutoff time.Time) time.Time {
	var oldest time.Time
	for port, t := range s.ports {
		if t.Before(cutoff) {
			delete(s.ports, port)
		} else if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	for ip, t := range s.hosts {
		if t.Before(cutoff) {
			delete(s.hosts, ip)
		}
	}
	return oldest
}

// once per window, sweep every source so quiet ones dont sit in memory forever cus in this economy we cant afford that
// keep a source while its cooldown runs, otherwise it could alert again right away which as a SOC analyst you know is not what we want, besides ticket merging is tedious enough as is
func (p *PortScan) prune(now time.Time) {
	if now.Sub(p.lastPrune) < scanWindow {
		return
	}
	p.lastPrune = now
	cutoff := now.Add(-scanWindow)
	for ip, s := range p.srcs {
		s.trim(cutoff)
		if len(s.ports) == 0 && now.Sub(s.lastAlert) >= scanCooldown {
			delete(p.srcs, ip)
		}
	}
}
