//bruteforce.go  TYTO brute force detector
// Flags one source hammering the same login port on the same box, 10+ SYNs in 30s.

package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

// same shit as before but for brute force (honestly dont got much in for brute force, most of the time in my SOC experience its just some lazy ass script kiddie with a TOR IP hammering with a lazy pre made list of users and passwords. in general a shitty IPS could stop it.)
const (
	bfWindow   = 30 * time.Second
	bfMinSYNs  = 10
	bfCooldown = 60 * time.Second
)

// ftp, SSH, TelNet (legacy shit), smb, rdp, vnc. stuff people guess passwords on
var loginPorts = map[uint16]bool{21: true, 22: true, 23: true, 445: true, 3389: true, 5900: true}

// one src hitting one port on one dst
type bfKey struct {
	src, dst netip.Addr
	port     uint16
}

type bfState struct {
	hits      []time.Time // SYN times, oldest first
	lastAlert time.Time
}

type BruteForce struct {
	keys      map[bfKey]*bfState
	lastPrune time.Time
}

func (b *BruteForce) Name() string { return "bruteforce" }

func (b *BruteForce) Feed(ev event.Event) (alert.Alert, bool) {
	if ev.Proto != "tcp" || !loginPorts[ev.DstPort] ||
		!strings.Contains(ev.TCPFlags, "SYN") || strings.Contains(ev.TCPFlags, "ACK") {
		return alert.Alert{}, false
	}
	if b.keys == nil {
		b.keys = map[bfKey]*bfState{}
	}
	b.prune(ev.TS)

	k := bfKey{ev.SrcIP, ev.DstIP, ev.DstPort}
	st := b.keys[k]
	if st == nil {
		st = &bfState{}
		b.keys[k] = st
	}
	st.hits = append(st.hits, ev.TS)
	st.trim(ev.TS.Add(-bfWindow))

	if len(st.hits) < bfMinSYNs || ev.TS.Sub(st.lastAlert) < bfCooldown {
		return alert.Alert{}, false
	}
	st.lastAlert = ev.TS

	secs := ev.TS.Sub(st.hits[0]).Seconds()
	return alert.Alert{
		V:        alert.Version,
		TS:       ev.TS,
		Detector: b.Name(),
		Sev:      alert.SevMed,
		Conf:     alert.SevMed, // could be a chatty legit client too or just your claude code trying to connect lmao.
		Src:      ev.SrcIP,
		Dst:      ev.DstIP,
		TLDR: fmt.Sprintf("bruteforce from %s: %d SYNs to %s:%d in %.1fs",
			ev.SrcIP, len(st.hits), ev.DstIP, ev.DstPort, secs),
		Mitre: "Credential Access T1110",
		Next:  fmt.Sprintf("check auth logs on %s for %s, block it if its not yours", ev.DstIP, ev.SrcIP),
	}, true
}

func (st *bfState) trim(cutoff time.Time) {
	i := 0
	for i < len(st.hits) && st.hits[i].Before(cutoff) {
		i++
	}
	st.hits = st.hits[i:]
}

func (b *BruteForce) prune(now time.Time) {
	if now.Sub(b.lastPrune) < bfWindow {
		return
	}
	b.lastPrune = now
	cutoff := now.Add(-bfWindow)
	for k, st := range b.keys {
		st.trim(cutoff)
		if len(st.hits) == 0 && now.Sub(st.lastAlert) >= bfCooldown {
			delete(b.keys, k)
		}
	}
}
