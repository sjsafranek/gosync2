//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import "syscall"

// reuseControl lets several sockets (the relay connection, a listener, and
// outgoing dials) share one local port. That is what makes TCP hole punching
// work: the NAT mapping created by the relay connection is reused for the
// connection to the peer.
func reuseControl(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); e != nil {
			serr = e
			return
		}
		if e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1); e != nil {
			serr = e
		}
	})
	if err != nil {
		return err
	}
	return serr
}
