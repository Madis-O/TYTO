//dnslog.go  TYTO dns log source
// Tails adguard / pihole query logs and turns queries into Events. Skeleton for now.

package source

import (
	"errors"

	"github.com/Madis-O/TYTO/event"
)

// TODO: tail the log, parse each query line, emit. Event has no domain field yet
func DNSLog(path string, emit func(event.Event, []byte)) error {
	return errors.New("dnslog not built yet")
}
