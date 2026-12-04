package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// relayLink is an established, paired connection through the relay plus what
// we learned about our own network position while setting it up.
type relayLink struct {
	conn       net.Conn
	publicAddr string // our address as seen by the relay (after NAT)
	localPort  int    // local port of the relay connection; reused for hole punching
	loopback   bool   // relay is on loopback (testing): allow loopback candidates
}

// dialRelay connects to the relay, announces our room and role, and blocks
// until the other peer has arrived. The socket uses port reuse so the same
// local port can later be used to punch through to the peer.
func dialRelay(relayArg string, secret []byte, role string) (*relayLink, error) {
	addr, useTLS := parseRelay(relayArg)
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 15 * time.Second, Control: reuseControl}

	var (
		conn net.Conn
		err  error
	)
	if useTLS {
		host, _, _ := net.SplitHostPort(addr)
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot reach relay %s: %w", addr, err)
	}

	if _, err := fmt.Fprintf(conn, "HELLO %s %s\n", roomID(secret), role); err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetReadDeadline(time.Now().Add(waitTimeout + 30*time.Second))
	resp, err := readLine(conn, 128)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("waiting for peer: %w", err)
	}
	conn.SetReadDeadline(time.Time{})
	f := strings.Fields(resp)
	if len(f) == 0 || f[0] != "OK" {
		conn.Close()
		return nil, fmt.Errorf("relay said: %s", resp)
	}
	link := &relayLink{conn: conn}
	if len(f) > 1 {
		link.publicAddr = f[1]
	}
	if ta, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		link.localPort = ta.Port
	}
	host, _, _ := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || host == "localhost" {
		link.loopback = true
	}
	return link, nil
}
