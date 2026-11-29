//profile_test.go  TYTO profile tests
// Both profiles exist, pi is the smaller one.

package profile

import "testing"

func TestProfiles(t *testing.T) {
	s, err := Get("server")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Get("pi")
	if err != nil {
		t.Fatal(err)
	}
	if p.RingBytes >= s.RingBytes || p.EvidCap >= s.EvidCap || p.SeenCap >= s.SeenCap {
		t.Fatalf("pi should be smaller than server: %+v vs %+v", p, s)
	}
}

func TestProfileTypo(t *testing.T) {
	if _, err := Get("rasberry"); err == nil {
		t.Fatal("unknown profile should error")
	}
}
