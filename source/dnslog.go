//dnslog.go  TYTO dns log source
// Reads adguards querylog.json and turns each query into an Event. Pihole later.

package source

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Madis-O/TYTO/event"
)

var followEvery = time.Second

type agLine struct {
	T      time.Time `json:"T"`
	QH     string    `json:"QH"`
	IP     string    `json:"IP"`
	Answer []byte    `json:"Answer"`
}

var rcodes = map[byte]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

func parseAG(line []byte) (event.Event, error) {
	var l agLine
	if err := json.Unmarshal(line, &l); err != nil {
		return event.Event{}, fmt.Errorf("bad adguard line: %v", err)
	}
	ip, err := netip.ParseAddr(l.IP)
	if err != nil {
		return event.Event{}, fmt.Errorf("bad client ip %q: %v", l.IP, err)
	}
	ev := event.Event{
		V: event.Version, TS: l.T, Source: "dnslog", Proto: "dns",
		SrcIP: ip.Unmap(), Domain: strings.TrimSuffix(strings.ToLower(l.QH), "."),
	}
	// rcode sits in the low 4 bits of byte 3, no dns parser needed
	if len(l.Answer) >= 4 {
		c := l.Answer[3] & 0x0f
		ev.RCode = rcodes[c]
		if ev.RCode == "" {
			ev.RCode = fmt.Sprintf("RCODE%d", c)
		}
	}
	return ev, nil
}

func DNSLogReplay(path string, emit func(event.Event, []byte)) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cant open %s: %v", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		ev, err := parseAG(sc.Bytes())
		if err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
		emit(ev, nil)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read on %s died: %v", path, err)
	}
	return nil
}

// tail -f style. dont keep it open, on windows that blocks adguard from rotating its own log
func DNSLog(path string, emit func(event.Event, []byte)) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("cant stat %s: %v", path, err)
	}
	offset := fi.Size()
	var partial []byte

	for {
		now, err := os.Stat(path)
		if err != nil {
			time.Sleep(followEvery)
			continue
		}
		if !os.SameFile(fi, now) || now.Size() < offset {
			fi, offset, partial = now, 0, nil
		}
		if now.Size() == offset {
			time.Sleep(followEvery)
			continue
		}

		chunk, err := readFrom(path, offset, now.Size()-offset)
		if err != nil {
			return err
		}
		offset += int64(len(chunk))
		partial = append(partial, chunk...)
		for {
			i := bytes.IndexByte(partial, '\n')
			if i < 0 {
				break
			}
			line := bytes.TrimSpace(partial[:i])
			partial = partial[i+1:]
			if len(line) == 0 {
				continue
			}
			ev, err := parseAG(line)
			if err != nil {
				return fmt.Errorf("%s: %v", path, err)
			}
			emit(ev, nil)
		}
	}
}

func readFrom(path string, offset, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cant open %s: %v", path, err)
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("cant seek %s: %v", path, err)
	}
	b, err := io.ReadAll(io.LimitReader(f, min(n, 1<<20)))
	if err != nil {
		return nil, fmt.Errorf("read on %s died: %v", path, err)
	}
	return b, nil
}
