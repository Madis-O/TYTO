//pcap.go  TYTO evidence sink
// Layer 3. Each incident gets evid/<id and the rest>.pcap: the lead up from the ring, then every packet to or from the attacker live till it closes

package sink

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Madis-O/TYTO/alert"
	"github.com/Madis-O/TYTO/ring"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

type evFile struct {
	id        string
	f         *os.File
	w         *pcapgo.Writer
	written   int64
	lastAlert time.Time
	full      bool
}

type Evid struct {
	dir       string
	cap       int64
	snap      int
	quiet     time.Duration
	rec       map[netip.Addr]*evFile
	lastPrune time.Time
}

func NewEvid(dir string, cap int64, snap int, quiet time.Duration) *Evid {
	return &Evid{dir: dir, cap: cap, snap: snap, quiet: quiet, rec: map[netip.Addr]*evFile{}}
}

func (e *Evid) Alert(a alert.Alert, lookback []ring.Packet) error {
	ef := e.rec[a.Src]
	if ef != nil && ef.id == a.Incident {
		ef.lastAlert = a.TS
		return nil
	}
	if ef != nil {
		ef.f.Close()
	}

	// owner only, evidence can hold real creds which is a privacy issue obviously.
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		return fmt.Errorf("cant make %s: %v", e.dir, err)
	}
	path := filepath.Join(e.dir, a.Incident+".pcap")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("cant open %s: %v", path, err)
	}
	snaplen := uint32(262144)
	if e.snap > 0 {
		snaplen = uint32(e.snap)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(snaplen, layers.LinkTypeEthernet); err != nil {
		f.Close()
		return fmt.Errorf("cant write %s: %v", path, err)
	}

	ef = &evFile{id: a.Incident, f: f, w: w, written: 24, lastAlert: a.TS}
	e.rec[a.Src] = ef
	for _, p := range lookback {
		if err := e.write(ef, p.TS, p.Data); err != nil {
			return err
		}
	}
	return nil
}
func (e *Evid) Packet(ts time.Time, src, dst netip.Addr, data []byte) error {
	e.prune(ts)
	for _, ip := range []netip.Addr{src, dst} {
		ef := e.rec[ip]
		if ef == nil || (ip == dst && src == dst) {
			continue
		}
		if ts.Sub(ef.lastAlert) >= e.quiet {
			ef.f.Close()
			delete(e.rec, ip)
			continue
		}
		if err := e.write(ef, ts, data); err != nil {
			return err
		}
	}
	return nil
}

func (e *Evid) write(ef *evFile, ts time.Time, data []byte) error {
	if ef.full {
		return nil
	}
	d := data
	if e.snap > 0 && len(d) > e.snap {
		d = d[:e.snap]
	}
	if ef.written+16+int64(len(d)) > e.cap {
		ef.full = true
		log.Printf("tyto: evid cap hit for %s, the rest wont be saved", ef.id)
		return nil
	}
	ci := gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(d), Length: len(data)}
	if err := ef.w.WritePacket(ci, d); err != nil {
		return fmt.Errorf("cant write evid for %s: %v", ef.id, err)
	}
	ef.written += 16 + int64(len(d))
	return nil
}

func (e *Evid) Close() {
	for ip, ef := range e.rec {
		ef.f.Close()
		delete(e.rec, ip)
	}
}

func (e *Evid) prune(now time.Time) {
	if now.Sub(e.lastPrune) < e.quiet {
		return
	}
	e.lastPrune = now
	for ip, ef := range e.rec {
		if now.Sub(ef.lastAlert) >= e.quiet {
			ef.f.Close()
			delete(e.rec, ip)
		}
	}
}

// Fuckle
