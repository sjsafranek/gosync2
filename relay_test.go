package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func startRelay(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go serveRelay(ln)
	return ln.Addr().String()
}

func TestWrongCodeDoesNotPair(t *testing.T) {
	relay := startRelay(t)
	other, _ := newSecret()

	// A guest using a different secret lands in a different room and must not
	// be matched with anyone; it should simply keep waiting.
	done := make(chan error, 1)
	go func() {
		l, err := dialRelay(relay, other, roleGuest)
		if l != nil {
			l.conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("guest with wrong code was paired or failed early: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestSameRoleRejected(t *testing.T) {
	relay := startRelay(t)
	secret, _ := newSecret()

	go func() {
		l, _ := dialRelay(relay, secret, roleHost)
		if l != nil {
			l.conn.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)

	_, err := dialRelay(relay, secret, roleHost)
	if err == nil || !strings.Contains(err.Error(), "role-taken") {
		t.Fatalf("expected role-taken error, got %v", err)
	}
}

func TestCodeRoundTrip(t *testing.T) {
	secret, _ := newSecret()
	got, err := decodeCode(encodeCode(secret))
	if err != nil || string(got) != string(secret) {
		t.Fatalf("code round trip failed: %v", err)
	}
	if _, err := decodeCode("not-a-code"); err == nil {
		t.Fatal("expected an error for an invalid code")
	}
}
