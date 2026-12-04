package main

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	handshakeTimeout = 10 * time.Second
	waitTimeout      = 10 * time.Minute // how long a peer may wait for its partner
	idleTimeout      = 10 * time.Minute // max silence on a paired connection
	maxConns         = 2000
	maxRooms         = 5000
)

type waiter struct {
	conn net.Conn
	role string
	done chan struct{}
}

type relayServer struct {
	mu    sync.Mutex
	rooms map[string]*waiter
	sem   chan struct{}
}

// runRelay listens on addr (TLS if certFile/keyFile are given) and serves forever.
func runRelay(addr, certFile, keyFile string) error {
	var (
		ln  net.Listener
		err error
	)
	if certFile != "" || keyFile != "" {
		cert, cerr := tls.LoadX509KeyPair(certFile, keyFile)
		if cerr != nil {
			return cerr
		}
		ln, err = tls.Listen("tcp", addr, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		})
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return err
	}
	log.Printf("relay listening on %s", ln.Addr())
	return serveRelay(ln)
}

func serveRelay(ln net.Listener) error {
	s := &relayServer{
		rooms: make(map[string]*waiter),
		sem:   make(chan struct{}, maxConns),
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		log.Println("client connected")
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				s.handle(c)
			}()
		default:
			c.Close() // too many connections
		}
	}
}

func (s *relayServer) handle(conn net.Conn) {
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	line, err := readLine(conn, 128)
	if err != nil {
		return
	}
	f := strings.Fields(line)
	if len(f) != 3 || f[0] != "HELLO" || (f[2] != roleHost && f[2] != roleGuest) {
		fmt.Fprint(conn, "ERR bad-hello\n")
		return
	}
	id, role := f[1], f[2]
	if b, err := hex.DecodeString(id); err != nil || len(b) != 32 {
		fmt.Fprint(conn, "ERR bad-room\n")
		return
	}
	conn.SetDeadline(time.Time{})

	for {
		s.mu.Lock()
		w := s.rooms[id]

		if w == nil { // first to arrive: wait for the partner
			if len(s.rooms) >= maxRooms {
				s.mu.Unlock()
				fmt.Fprint(conn, "ERR busy\n")
				return
			}
			me := &waiter{conn: conn, role: role, done: make(chan struct{})}
			s.rooms[id] = me
			s.mu.Unlock()

			timer := time.NewTimer(waitTimeout)
			defer timer.Stop()
			select {
			case <-me.done:
				return
			case <-timer.C:
			}
			s.mu.Lock()
			if s.rooms[id] == me {
				delete(s.rooms, id)
				s.mu.Unlock()
				fmt.Fprint(conn, "ERR timeout\n")
				return
			}
			s.mu.Unlock()
			<-me.done // partner just claimed us; let it finish piping
			return
		}

		if w.role == role { // two hosts (or two guests) can't pair
			s.mu.Unlock()
			fmt.Fprint(conn, "ERR role-taken\n")
			return
		}
		delete(s.rooms, id)
		s.mu.Unlock()

		// Second to arrive: tell both sides to go, then pipe.
		// The OK line carries each peer's public address as the relay sees it,
		// which the peers use as a candidate for direct (hole-punched) connections.
		if _, err := fmt.Fprintf(w.conn, "OK %s\n", w.conn.RemoteAddr()); err != nil {
			// Waiter vanished while waiting. Drop it and become the waiter.
			w.conn.Close()
			close(w.done)
			continue
		}
		if _, err := fmt.Fprintf(conn, "OK %s\n", conn.RemoteAddr()); err != nil {
			w.conn.Close()
			close(w.done)
			return
		}
		pipe(w.conn, conn)
		w.conn.Close()
		close(w.done)
		return
	}
}

// pipe copies in both directions until both are finished or idle too long.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyIdle(a, b) }()
	go func() { defer wg.Done(); copyIdle(b, a) }()
	wg.Wait()
}

func copyIdle(dst, src net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		src.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := src.Read(buf)
		if n > 0 {
			dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				src.Close()
				dst.Close()
				return
			}
		}
		if err != nil {
			if err == io.EOF {
				closeWrite(dst)
			} else {
				src.Close()
				dst.Close()
			}
			return
		}
	}
}

func closeWrite(c net.Conn) {
	type halfCloser interface{ CloseWrite() error }
	if hc, ok := c.(halfCloser); ok {
		hc.CloseWrite()
	} else {
		c.Close()
	}
}
