package main

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuf is a goroutine-safe output sink.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, buf *lockedBuf, substr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), substr) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q; output so far:\n%s", substr, buf.String())
}

func runChatPair(t *testing.T, ho, go_ options) {
	relay := startRelay(t)
	hIn, hInW := io.Pipe()
	gIn, gInW := io.Pipe()
	hOut, gOut := &lockedBuf{}, &lockedBuf{}

	codeCh := make(chan string, 1)
	hostErr := make(chan error, 1)
	guestErr := make(chan error, 1)

	go func() {
		hostErr <- runChat("", relay, true, "alice", ho, func(c string) { codeCh <- c }, hIn, hOut)
	}()
	var code string
	select {
	case code = <-codeCh:
	case <-time.After(5 * time.Second):
		t.Fatal("host never produced a code")
	}
	go func() {
		guestErr <- runChat(code, "", false, "bob", go_, nil, gIn, gOut)
	}()

	waitFor(t, hOut, "Connected")
	waitFor(t, gOut, "Connected")

	fmt.Fprintln(hInW, "hi bob")
	waitFor(t, gOut, "alice: hi bob")
	fmt.Fprintln(gInW, "hey alice")
	waitFor(t, hOut, "bob: hey alice")

	fmt.Fprintln(gInW, "/quit")
	waitFor(t, hOut, "bob left")

	for name, ch := range map[string]chan error{"host": hostErr, "guest": guestErr} {
		select {
		case err := <-ch:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s did not exit", name)
		}
	}
}

func TestChatDirect(t *testing.T)    { runChatPair(t, options{}, options{}) }
func TestChatRelayOnly(t *testing.T) { o := options{Mode: modeRelayOnly}; runChatPair(t, o, o) }

func TestCleanText(t *testing.T) {
	if got := cleanText("hi\x1b[31m red\x07\n", 0); got != "hi[31m red" {
		t.Errorf("control characters not stripped: %q", got)
	}
	if got := cleanText("abcdef", 3); got != "abc" {
		t.Errorf("truncation: %q", got)
	}
	if got := cleanText("a\u202eb", 0); got != "ab" {
		t.Errorf("bidi override not stripped: %q", got)
	}
}
