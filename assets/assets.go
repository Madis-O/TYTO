//assets.go  TYTO asset book
// Loads assets.json (ip -> name + crit) and uses it to name ips and bump sev on alerts.

package assets

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"

	"github.com/Madis-O/TYTO/alert"
)

type Asset struct {
	Name string `json:"name"`
	Crit string `json:"crit"` // low, med or high
}

type Book map[netip.Addr]Asset

// no file = empty book, thats fine. broken file = error, dont run half blind
func Load(path string) (Book, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Book{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cant read %s: %v", path, err)
	}

	var m map[string]Asset
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("bad json in %s: %v", path, err)
	}
	book := Book{}
	for k, a := range m {
		ip, err := netip.ParseAddr(k)
		if err != nil {
			return nil, fmt.Errorf("bad ip %q in %s: %v", k, path, err)
		}
		if a.Crit != alert.SevLow && a.Crit != alert.SevMed && a.Crit != alert.SevHigh {
			return nil, fmt.Errorf("bad crit %q for %s in %s, want low/med/high", a.Crit, k, path)
		}
		book[ip] = a
	}
	return book, nil
}

// fills in names we know, hitting a crit high box bumps sev one level
func (b Book) Enrich(a alert.Alert) alert.Alert {
	a.SrcName = b[a.Src].Name
	a.DstName = b[a.Dst].Name
	if b[a.Dst].Crit == alert.SevHigh {
		a.Sev = bump(a.Sev)
	}
	return a
}

func bump(sev string) string {
	switch sev {
	case alert.SevLow:
		return alert.SevMed
	case alert.SevMed:
		return alert.SevHigh
	}
	return sev // high stays high, nothing above it
}
