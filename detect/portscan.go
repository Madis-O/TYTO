//portscan.go  TYTO portscan detector
// A shell for now, logic in soon.
package detect

import "github.com/Madis-O/TYTO/event"

// pointer receivers so it can hold state once the logic is in
type PortScan struct{}

func (p *PortScan) Name() string { return "portscan" }

func (p *PortScan) Feed(ev event.Event) (string, bool) {
	// TODO: portscan logic
	return "", false
}
