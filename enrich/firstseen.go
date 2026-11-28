//firstseen.go  TYTO first seen enricher
// Marks ips as "new this run" or "seen since <time>" on alerts. Skeleton for now.

package enrich

import "github.com/Madis-O/TYTO/alert"

// TODO: remember when each ip first showed up
type FirstSeen struct{}

// TODO: tag the alert, for now it passes through untouched
func (f *FirstSeen) Enrich(a alert.Alert) alert.Alert {
	return a
}
