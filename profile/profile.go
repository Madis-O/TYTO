//profile.go  TYTO profiles
// Server or pi, sets how much memory and disk tyto is allowed to eat. Server is the default, pi is opt in cus I cannot downgrade the code for a secondary goal.

package profile

import (
	"fmt"
	"time"
)

type Profile struct {
	Name      string
	RingAge   time.Duration
	RingBytes int
	EvidCap   int64
	SeenCap   int
}

var profiles = map[string]Profile{
	"server": {Name: "server", RingAge: 120 * time.Second, RingBytes: 256 << 20, EvidCap: 200 << 20, SeenCap: 1_000_000},
	"pi":     {Name: "pi", RingAge: 60 * time.Second, RingBytes: 32 << 20, EvidCap: 20 << 20, SeenCap: 100_000},
}

func Get(name string) (Profile, error) {
	p, ok := profiles[name]
	if !ok {
		return Profile{}, fmt.Errorf("unknown profile %q, want server or pi", name)
	}
	return p, nil
}
