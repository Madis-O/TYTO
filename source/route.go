//route.go  TYTO default interface
// Finds the interface the default route goes out of, so nobody has to pass -i every time

package source

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"
)

// /proc/net/route format, lowest metric wins if theres more than one defaultm
func defaultIface(r io.Reader) (string, error) {
	best, bestMetric := "", -1
	sc := bufio.NewScanner(r)
	sc.Scan()
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 7 || f[1] != "00000000" {
			continue
		}
		m, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		if bestMetric < 0 || m < bestMetric {
			best, bestMetric = f[0], m
		}
	}
	if best == "" {
		return "", errors.New("no default route, pass -i yourself or check your network conf")
	}
	return best, nil
}
