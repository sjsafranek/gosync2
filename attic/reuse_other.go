//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly || windows)

package main

import "syscall"

// No port-reuse support on this platform: direct connections will likely fail
// and transfers fall back to the relay.
func reuseControl(network, address string, c syscall.RawConn) error { return nil }
