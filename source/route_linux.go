//route_linux.go  TYTO default interface on linux
// Reads /proc/net/route.

package source

import (
	"fmt"
	"os"
)

func DefaultIface() (string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", fmt.Errorf("cant read routes: %v", err)
	}
	defer f.Close()
	return defaultIface(f)
}
