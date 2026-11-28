//incident.go  TYTO incidents
// Groups related alerts into one incident so one attack = one ticket. Skeleton for now.

package incident

import "github.com/Madis-O/TYTO/alert"

// TODO: fields, probably id, alerts, first/last seen
type Incident struct{}

// TODO: id = TYTO-INC-YYYYMMDD-XXXXXX, 6 upper hex off SHA256 of the first alert so replays get the same id. google said ID shape is preem.
// TODO: holds open incidents
type Grouper struct{}

// TODO: grouping logic, gives back the incident once theres one worth showing
func (g *Grouper) Add(a alert.Alert) (Incident, bool) {
	return Incident{}, false
}
