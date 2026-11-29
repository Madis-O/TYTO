//route_other.go  TYTO default interface on not-linux
// No live sniff here anyway, so nothing to pick.

//go:build !linux

package source

func DefaultIface() (string, error) { return "", nil }
