//honeyport.go  TYTO honeyport detector
// Fires on a SYN to a decoy ip:port from honey.json. Nobody legit should ever go there.

package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/event"
)

// quiet this long after the last touch means new episode, alerts again
const hpQuiet = 5 * time.Minute

type decoy struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
	Note string `json:"note"` // optional, shows on the card tho
}

// what one src has touched this episode
type hpSrc struct {
	touched map[netip.AddrPort]bool
	last    time.Time
	alerted bool
	high    bool
}

type HoneyPort struct {
	decoys    map[netip.AddrPort]string // decoy -> note
	srcs      map[netip.Addr]*hpSrc
	lastPrune time.Time
}

// no file means no decoys, detector just sits there cucking it. broken file means error self spoken shit
func LoadHoneyPort(path string) (*HoneyPort, error) {
	h := &HoneyPort{decoys: map[netip.AddrPort]string{}, srcs: map[netip.Addr]*hpSrc{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cant read %s: %v", path, err)
	}

	var list []decoy
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("bad json in %s: %v", path, err)
	}
	for _, d := range list {
		ip, err := netip.ParseAddr(d.IP)
		if err != nil {
			return nil, fmt.Errorf("bad ip %q in %s: %v", d.IP, path, err)
		}
		if d.Port == 0 {
			return nil, fmt.Errorf("decoy %s in %s has no port", d.IP, path)
		}
		h.decoys[netip.AddrPortFrom(ip, d.Port)] = d.Note
	}
	return h, nil
}

func (h *HoneyPort) Name() string { return "honeyport" }

func (h *HoneyPort) Feed(ev event.Event) (alert.Alert, bool) {
	if ev.Proto != "tcp" || !strings.Contains(ev.TCPFlags, "SYN") || strings.Contains(ev.TCPFlags, "ACK") {
		return alert.Alert{}, false
	}
	hit := netip.AddrPortFrom(ev.DstIP, ev.DstPort)
	note, ok := h.decoys[hit]
	if !ok {
		return alert.Alert{}, false
	}
	h.prune(ev.TS)

	s := h.srcs[ev.SrcIP]
	if s == nil || ev.TS.Sub(s.last) >= hpQuiet {
		s = &hpSrc{touched: map[netip.AddrPort]bool{}}
		h.srcs[ev.SrcIP] = s
	}
	s.touched[hit] = true
	s.last = ev.TS

	// first touch fires med. second different decoy fires once more as high, thats hunting not a typo. rest stays shushed
	conf := alert.SevMed
	switch {
	case !s.alerted:
		s.alerted = true
	case len(s.touched) >= 2 && !s.high:
	default:
		return alert.Alert{}, false
	}
	if len(s.touched) >= 2 {
		s.high = true
		conf = alert.SevHigh
	}

	what := hit.String()
	if note != "" {
		what = fmt.Sprintf("%s (%s)", hit, note)
	}
	tldr := fmt.Sprintf("honeyport: %s touched decoy %s", ev.SrcIP, what)
	if len(s.touched) > 1 {
		tldr = fmt.Sprintf("honeyport: %s touched %d decoys, latest %s", ev.SrcIP, len(s.touched), what)
	}
	return alert.Alert{
		V:        alert.Version,
		TS:       ev.TS,
		Detector: h.Name(),
		Sev:      alert.SevHigh,
		Conf:     conf,
		Src:      ev.SrcIP,
		Dst:      ev.DstIP,
		TLDR:     tldr,
		Mitre:    "Discovery T1046",
		Next:     fmt.Sprintf("nothing legit goes to a decoy. find out what %s is and what else its touching", ev.SrcIP),
	}, true
}

// drop srcs that went quiet so they dont pile up which is essentially a memory leak if left unchecked
func (h *HoneyPort) prune(now time.Time) {
	if now.Sub(h.lastPrune) < hpQuiet {
		return
	}
	h.lastPrune = now
	for ip, s := range h.srcs {
		if now.Sub(s.last) >= hpQuiet {
			delete(h.srcs, ip)
		}
	}
}
