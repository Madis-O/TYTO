//ring.go  TYTO raw packet ring
// Keeps the last X seconds / X MB of raw packets so evidence can include the lead up to an alert.

package ring

import (
	"net/netip"
	"time"
)

type Packet struct {
	TS       time.Time
	Src, Dst netip.Addr
	Data     []byte
}

type Ring struct {
	maxAge   time.Duration
	maxBytes int
	pkts     []Packet
	bytes    int
}

func New(maxAge time.Duration, maxBytes int) *Ring {
	return &Ring{maxAge: maxAge, maxBytes: maxBytes}
}

// copies data, the source might reuse its buffer
func (r *Ring) Push(ts time.Time, src, dst netip.Addr, data []byte) {
	r.pkts = append(r.pkts, Packet{TS: ts, Src: src, Dst: dst, Data: append([]byte(nil), data...)})
	r.bytes += len(data)
	i := 0
	cutoff := ts.Add(-r.maxAge)
	for i < len(r.pkts) && (r.bytes > r.maxBytes || r.pkts[i].TS.Before(cutoff)) {
		r.bytes -= len(r.pkts[i].Data)
		i++
	}
	r.pkts = r.pkts[i:]
}

func (r *Ring) For(ip netip.Addr) []Packet {
	var out []Packet
	for _, p := range r.pkts {
		if p.Src == ip || p.Dst == ip {
			out = append(out, p)
		}
	}
	return out
}
