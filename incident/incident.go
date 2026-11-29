//incident.go  TYTO incidents
// Groups alerts from the same attacker into one incident so one attack = one ticket.

package incident

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/alert"
)

const Quiet = 30 * time.Minute

type Incident struct {
	ID          string
	Src         netip.Addr
	First, Last time.Time
	Sev, Conf   string // highest so far
	Count       int
}

type Grouper struct {
	open      map[netip.Addr]*Incident
	lastPrune time.Time
}

var rank = map[string]int{alert.SevLow: 1, alert.SevMed: 2, alert.SevHigh: 3}

func (g *Grouper) Add(a alert.Alert) (alert.Alert, bool) {
	if g.open == nil {
		g.open = map[netip.Addr]*Incident{}
	}
	g.prune(a.TS)

	inc := g.open[a.Src]
	if inc == nil || a.TS.Sub(inc.Last) >= Quiet {
		inc = &Incident{ID: newID(a), Src: a.Src, First: a.TS, Sev: a.Sev, Conf: a.Conf}
		g.open[a.Src] = inc
		inc.Last, inc.Count = a.TS, 1
		a.Incident = inc.ID
		return a, true
	}

	inc.Last = a.TS
	inc.Count++
	a.Incident = inc.ID
	worse := false
	if rank[a.Sev] > rank[inc.Sev] {
		inc.Sev, worse = a.Sev, true
	}
	if rank[a.Conf] > rank[inc.Conf] {
		inc.Conf, worse = a.Conf, true
	}
	return a, worse
}

// format that i went for is TYTO-INC-YYYYMMDD-XXXXXX, hash off the first alert so a replay gives the same id which saves time
func newID(a alert.Alert) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", a.Src, a.Detector, a.TS.UnixNano())))
	return fmt.Sprintf("TYTO-INC-%s-%s", a.TS.UTC().Format("20060102"), strings.ToUpper(fmt.Sprintf("%x", sum[:3])))
}

func (g *Grouper) prune(now time.Time) {
	if now.Sub(g.lastPrune) < Quiet {
		return
	}
	g.lastPrune = now
	for ip, inc := range g.open {
		if now.Sub(inc.Last) >= Quiet {
			delete(g.open, ip)
		}
	}
}
