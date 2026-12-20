//go:build !linux

package main

import "errors"

func openPCKSystemLink(port uint16) (pckLink, error) {
	return nil, errors.New("pck: TCP + PCK (method 33) needs Linux (AF_PACKET + raw sockets) and root")
}

func pckInstallSignalCleanup(func()) {}
