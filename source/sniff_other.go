//sniff_other.go  TYTO live sniff on not-linux
// Just says no, so tyto still builds on windows for -r.

//go:build !linux

package source

import (
	"errors"

	"github.com/Madis-O/TYTO/event"
)

func Sniff(iface string, emit func(event.Event, []byte)) error {
	return errors.New("live sniff is linux only, use -r file.pcap")
}
