package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	maxChatBytes      = 4000
	maxNameLen        = 32
	keepaliveInterval = 30 * time.Second
)

// runChat runs an end-to-end encrypted two-person chat. It reuses the same
// rendezvous, encryption and direct-connection logic as the rest of the app.
//
// host == true:  a new secret is generated and announce(code) is called; the
//
//	peer joins with that code.
//
// host == false: code is the code printed by the host (relayOverride may
//
//	replace the relay address embedded in it).
func runChat(code, relayArg string, host bool, name string, opt options,
	announce func(code string), in io.Reader, out io.Writer) error {

	var (
		secret []byte
		role   string
		relay  string
		err    error
	)
	if host {
		role, relay = roleHost, relayArg
		if secret, err = newSecret(); err != nil {
			return err
		}
		if announce != nil {
			announce(encodeCode(secret) + "@" + relay)
		}
	} else {
		role = roleGuest
		codePart, relayPart, _ := strings.Cut(code, "@")
		relay = relayPart
		if relayArg != "" {
			relay = relayArg
		}
		if relay == "" {
			return errors.New("no relay address: use the full code from the host or pass -relay")
		}
		if secret, err = decodeCode(codePart); err != nil {
			return err
		}
	}

	link, err := dialRelay(relay, secret, role)
	if err != nil {
		return err
	}
	defer link.conn.Close()

	sess, err := newSession(link.conn, secret, role)
	if err != nil {
		return err
	}
	sess, err = establishPath(sess, link, secret, role, opt)
	if err != nil {
		return err
	}
	defer sess.conn.Close()

	if name = cleanText(name, maxNameLen); name == "" {
		if host {
			name = "host"
		} else {
			name = "guest"
		}
	}
	if err := sess.writeFrame(frameHello, []byte(name)); err != nil {
		return err
	}
	fmt.Fprintln(out, "Connected and end-to-end encrypted. Type a message and press Enter; /quit to leave.")

	// Reader: prints incoming messages. Its result says why the chat ended.
	readDone := make(chan error, 1)
	go func() { readDone <- chatReadLoop(sess, out) }()

	// Keepalive: stops the relay (10 min idle limit) and NATs from dropping a quiet chat.
	stopKA := make(chan struct{})
	defer close(stopKA)
	go func() {
		t := time.NewTicker(keepaliveInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if sess.writeFrame(frameKeepalive, nil) != nil {
					return
				}
			case <-stopKA:
				return
			}
		}
	}()

	// Input: one line per message.
	lines := make(chan string)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	for {
		select {
		case line, ok := <-lines:
			if !ok || shouldExit(line) {
				sess.writeFrame(frameBye, nil)
				// Give the bye a moment to arrive before the connection closes.
				select {
				case <-readDone:
				case <-time.After(time.Second):
				}
				return nil
			}
			msg := cleanText(line, 0)
			if strings.TrimSpace(msg) == "" {
				continue
			}
			if len(msg) > maxChatBytes {
				fmt.Fprintf(out, "* message too long (max %d bytes), not sent\n", maxChatBytes)
				continue
			}
			if err := sess.writeFrame(frameChat, []byte(msg)); err != nil {
				return fmt.Errorf("send failed: %w", err)
			}
		case err := <-readDone:
			return err
		}
	}
}

func shouldExit(message string) bool {
	message := strings.TrimSpace(message)
	if "/quit" == message {
		return true
	} else if "/bye" == message {
		return true
	}
	return false
}

// chatReadLoop prints incoming chat until the peer leaves (nil) or the
// connection fails (error).
func chatReadLoop(sess *session, out io.Writer) error {
	peer := "peer"
	for {
		t, p, err := sess.readFrame()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				fmt.Fprintln(out, "* connection closed")
				return nil
			}
			return err
		}
		switch t {
		case frameHello:
			if n := cleanText(string(p), maxNameLen); n != "" {
				peer = n
			}
			fmt.Fprintf(out, "* %s joined\n", peer)
		case frameChat:
			if len(p) > maxChatBytes {
				continue
			}
			fmt.Fprintf(out, "%s: %s\n", peer, cleanText(string(p), 0))
		case frameBye:
			fmt.Fprintf(out, "* %s left\n", peer)
			return nil
		case frameKeepalive:
			// nothing to do
		}
	}
}

// cleanText removes control characters and bidi overrides so a peer cannot
// inject terminal escape sequences or spoof lines. max > 0 truncates by runes.
func cleanText(s string, max int) string {
	var sb strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case r == '\t':
			r = ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			continue
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f:
			continue
		}
		if max > 0 && n >= max {
			break
		}
		sb.WriteRune(r)
		n++
	}
	return strings.TrimSpace(sb.String())
}

// chatStdio is the entry point used by the CLI.
func chatStdio(code, relay string, host bool, name string, opt options) error {
	return runChat(code, relay, host, name, opt, func(c string) {
		fmt.Fprintf(os.Stderr, "Ask the other person to run:\n\n  %s chat %s\n\nWaiting for them to join...\n", getServiceName(), c)
	}, os.Stdin, os.Stdout)
}
