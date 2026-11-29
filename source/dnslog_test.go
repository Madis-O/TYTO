//dnslog_test.go  TYTO dns log tests
// Real looking adguard lines parse right (nxdomain out of the answer), follow only sees new lines and survives a rotation.

package source

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Madis-O/TYTO/event"
)

// ...gw = nxdomain, ...gA = noerror
const (
	nxLine = `{"T":"2026-11-29T12:00:00.123456789+01:00","QH":"xkqjzvbtpw.com.","QT":"A","QC":"IN","CP":"","Upstream":"https://dns.example","Answer":"AAGBgwABAAAAAAAA","IP":"10.0.0.20","Result":{},"Elapsed":1234567}`
	okLine = `{"T":"2026-11-29T12:00:01+01:00","QH":"Example.COM","QT":"A","QC":"IN","CP":"","Answer":"AAGBgAABAAAAAAAA","IP":"10.0.0.21","Result":{},"Elapsed":99}`
)

func TestParseAG(t *testing.T) {
	ev, err := parseAG([]byte(nxLine))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Domain != "xkqjzvbtpw.com" || ev.RCode != "NXDOMAIN" || ev.SrcIP.String() != "10.0.0.20" || ev.Source != "dnslog" {
		t.Fatalf("wrong event: %+v", ev)
	}
	ev, _ = parseAG([]byte(okLine))
	if ev.Domain != "example.com" || ev.RCode != "NOERROR" {
		t.Fatalf("wrong event: %+v", ev)
	}
}

func TestParseAGBad(t *testing.T) {
	if _, err := parseAG([]byte(`{"QH":"x.com","IP":"nope"}`)); err == nil {
		t.Fatal("bad ip should error")
	}
}

func TestDNSLogReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "querylog.json")
	os.WriteFile(path, []byte(nxLine+"\n\n"+okLine+"\n"), 0o600)
	var got []event.Event
	if err := DNSLogReplay(path, func(ev event.Event, raw []byte) { got = append(got, ev) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 events, got %d", len(got))
	}
}

func appendLine(t *testing.T, path, line string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(line + "\n")
	f.Close()
}

func waitEvent(t *testing.T, ch chan event.Event, what string) event.Event {
	select {
	case ev := <-ch:
		return ev
	case <-time.After(2 * time.Second):
		t.Fatalf("no event for %s", what)
	}
	return event.Event{}
}

func TestDNSLogFollow(t *testing.T) {
	followEvery = 10 * time.Millisecond
	dir := t.TempDir()
	path := filepath.Join(dir, "querylog.json")
	appendLine(t, path, okLine)

	ch := make(chan event.Event, 10)
	go DNSLog(path, func(ev event.Event, raw []byte) { ch <- ev })
	time.Sleep(100 * time.Millisecond)

	appendLine(t, path, nxLine)
	if ev := waitEvent(t, ch, "new line"); ev.RCode != "NXDOMAIN" {
		t.Fatalf("got the old line instead of the new one: %+v", ev)
	}

	// rotate like adguard does
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	appendLine(t, path, okLine)
	if ev := waitEvent(t, ch, "line after rotation"); ev.Domain != "example.com" {
		t.Fatalf("wrong event after rotation: %+v", ev)
	}
}
