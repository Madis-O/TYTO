//alert.go  TYTO alert struct
// What a detector hands back when it fires. Sinks turn this into cards and lines.

package alert

import (
	"net/netip"
	"time"
)

// bump this when the fields change so old logs stay readable
const Version = 2

// severities, plain strings so they print as is
const (
	SevLow  = "low"
	SevMed  = "med"
	SevHigh = "high"
)

// json keys match the kv keys so both outputs read the same
type Alert struct {
	V        int        `json:"v"`
	TS       time.Time  `json:"ts"`
	Detector string     `json:"detector"`
	Sev      string     `json:"sev"`      // low, med or high
	Conf     string     `json:"conf"`     // how sure the detector is, low med or high. no %, that lies
	Incident string     `json:"incident"` // empty till incident/ is built
	Src      netip.Addr `json:"src"`
	Dst      netip.Addr `json:"dst"`
	SrcName  string     `json:"src_name"` // from assets.json, so empty if we dont know it
	DstName  string     `json:"dst_name"`
	// when we first saw Src, zero = not checked yet
	FirstSeen time.Time `json:"first_seen,omitzero"`
	TLDR      string    `json:"tldr"`  // one line, what happened
	Mitre     string    `json:"mitre"` // tactic + technique id
	Next      string    `json:"next"`  // what the analyst should do now
}
