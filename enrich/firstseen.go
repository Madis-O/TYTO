//firstseen.go  TYTO first seen enricher
// Learns every ip from both sides of every event, stamps the attackers first seen on alerts. Context only, never fires.

package enrich

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

const saveEvery = 5 * time.Minute // wall clock, dont hammer the sd card and ofc keeps it alive for longer.

type seen struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// mutex cus the ctrl+c save runs on another goroutine
type FirstSeen struct {
	mu       sync.Mutex
	path     string
	keep     time.Duration // forget after this long quiet, 0 = never
	ips      map[netip.Addr]*seen
	cap      int // safety net so a pi doesnt run out of memory (got something cooking for my pi people. but for Dns specifically tho. still.) comes from the profile now
	newest   time.Time
	lastSave time.Time
}

// missing file = fresh start. broken file = error
func LoadFirstSeen(path string, keepDays, cap int) (*FirstSeen, error) {
	f := &FirstSeen{
		path:     path,
		keep:     time.Duration(keepDays) * 24 * time.Hour,
		cap:      cap,
		ips:      map[netip.Addr]*seen{},
		lastSave: time.Now(),
	}
	if path == "" {
		return f, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cant read %s: %v", path, err)
	}

	var m map[string]*seen
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("bad json in %s: %v", path, err)
	}
	for k, s := range m {
		ip, err := netip.ParseAddr(k)
		if err != nil {
			return nil, fmt.Errorf("bad ip %q in %s: %v", k, path, err)
		}
		f.ips[ip] = s
	}
	return f, nil
}

func (f *FirstSeen) Seen(ev event.Event) {
	f.mu.Lock()
	f.note(ev.SrcIP, ev.TS)
	f.note(ev.DstIP, ev.TS)
	if ev.TS.After(f.newest) {
		f.newest = ev.TS
	}
	due := f.path != "" && time.Since(f.lastSave) >= saveEvery
	f.mu.Unlock()

	if due {
		if err := f.Save(); err != nil {
			log.Fatalf("tyto: %v", err)
		}
	}
}

func (f *FirstSeen) note(ip netip.Addr, ts time.Time) {
	if !ip.IsValid() {
		return // dnslog events may not have a dst
	}
	if s := f.ips[ip]; s != nil {
		s.Last = ts
		return
	}
	if len(f.ips) >= f.cap {
		f.evict()
	}
	f.ips[ip] = &seen{First: ts, Last: ts}
}

func (f *FirstSeen) Enrich(a alert.Alert) alert.Alert {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.ips[a.Src]; s != nil {
		a.FirstSeen = s.First
	}
	return a
}

// forgets the quiet ones, then writes to a tmp file and rename so a crash mid write cant wreck the real one (from past experience. Pi makes you tougher lol)
func (f *FirstSeen) Save() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastSave = time.Now()
	if f.path == "" {
		return nil
	}
	f.forget()

	m := make(map[string]*seen, len(f.ips))
	for ip, s := range f.ips {
		m[ip.String()] = s
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("cant encode first seen: %v", err)
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("cant write %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, f.path); err != nil {
		return fmt.Errorf("cant replace %s: %v", f.path, err)
	}
	return nil
}

func (f *FirstSeen) forget() {
	if f.keep == 0 {
		return
	}
	cutoff := f.newest.Add(-f.keep)
	for ip, s := range f.ips {
		if s.Last.Before(cutoff) {
			delete(f.ips, ip)
		}
	}
}

// cap hit, drop the quietest 10% in one go so a flood doesnt make us sort every packet
func (f *FirstSeen) evict() {
	all := make([]netip.Addr, 0, len(f.ips))
	for ip := range f.ips {
		all = append(all, ip)
	}
	sort.Slice(all, func(i, j int) bool { return f.ips[all[i]].Last.Before(f.ips[all[j]].Last) })
	for _, ip := range all[:len(all)/10] {
		delete(f.ips, ip)
	}
}
