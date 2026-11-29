//ring_test.go  TYTO ring tests
// Old packets fall out by age and by size, For only gives back one IPs packets.

package ring

import (
	"net/netip"
	"testing"
	"time"
)

var (
	a  = netip.MustParseAddr("10.0.0.66")
	b  = netip.MustParseAddr("10.0.0.5")
	c  = netip.MustParseAddr("192.0.2.10")
	t0 = time.Unix(1700000000, 0)
)

func TestRingAge(t *testing.T) {
	r := New(10*time.Second, 1<<20)
	r.Push(t0, a, b, make([]byte, 100))
	r.Push(t0.Add(11*time.Second), a, b, make([]byte, 100))
	if got := len(r.For(a)); got != 1 {
		t.Fatalf("11s old packet should be gone, got %d packets", got)
	}
}

func TestRingBytes(t *testing.T) {
	r := New(time.Hour, 250)
	for i := 0; i < 5; i++ {
		r.Push(t0.Add(time.Duration(i)*time.Second), a, b, make([]byte, 100))
	}
	if got := len(r.For(a)); got != 2 {
		t.Fatalf("250 byte ring with 100 byte packets: want 2 left, got %d", got)
	}
}

func TestRingForBothSides(t *testing.T) {
	r := New(time.Hour, 1<<20)
	r.Push(t0, a, b, []byte{1})
	r.Push(t0, b, a, []byte{2})
	r.Push(t0, c, b, []byte{3})
	if got := len(r.For(a)); got != 2 {
		t.Fatalf("want a's 2 packets (both directions), got %d", got)
	}
}

func TestRingCopies(t *testing.T) {
	r := New(time.Hour, 1<<20)
	buf := []byte{1, 2, 3}
	r.Push(t0, a, b, buf)
	buf[0] = 9
	if r.For(a)[0].Data[0] != 1 {
		t.Fatal("ring should copy, source reusing its buffer changed it")
	}
}
