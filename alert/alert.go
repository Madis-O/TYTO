//alert.go  TYTO alert struct
// What a detector hands back when it fires. Sinks turn this into cards and lines.
package alert

import (
	"net/netip"
	"time"
)

// bump this when the fields change so old logs stay readable
const Version = 1

// severities, plain strings so they print as is
const (
	SevLow  = "low"
	SevMed  = "med"
	SevHigh = "high"
)

type Alert struct {
	V        int
	TS       time.Time
	Detector string
	Sev      string // low, med or high
	Src      netip.Addr
	Dst      netip.Addr
	TLDR     string // one line, what happened
	Mitre    string // tactic + technique id
	Next     string // what the analyst should do now
}
