package main

import (
	"bytes"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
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

// doTransfer sends a random file through the relay and verifies it arrives
// intact. It returns which path (direct/relay) each side reported using.
func doTransfer(t *testing.T, relay string, so, ro options) (sendPath, recvPath string) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "hello.bin")
	data := make([]byte, 5*1024*1024+123) // spans many frames, not chunk-aligned
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, data, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")

	so.OnPath = func(p string) { sendPath = p }
	ro.OnPath = func(p string) { recvPath = p }

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runSend(relay, src, so, func(c string) { codeCh <- c })
	}()

	var code string
	select {
	case code = <-codeCh:
	case <-time.After(5 * time.Second):
		t.Fatal("sender never produced a code")
	}

	if err := runReceive(code, "", outDir, true, ro); err != nil {
		t.Fatalf("receive: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("send: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(outDir, "hello.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("received file differs from the original")
	}
	return sendPath, recvPath
}

func TestDirectTransfer(t *testing.T) {
	sp, rp := doTransfer(t, startRelay(t), options{}, options{})
	if sp != "direct" || rp != "direct" {
		t.Fatalf("expected both sides to go direct, got sender=%q receiver=%q", sp, rp)
	}
}

func TestRelayOnlyTransfer(t *testing.T) {
	o := options{Mode: modeRelayOnly}
	sp, rp := doTransfer(t, startRelay(t), o, o)
	if sp != "relay" || rp != "relay" {
		t.Fatalf("expected relay, got sender=%q receiver=%q", sp, rp)
	}
}

// If only one side wants a direct connection, both must agree to use the relay.
func TestMixedModesFallBackToRelay(t *testing.T) {
	sp, rp := doTransfer(t, startRelay(t), options{}, options{Mode: modeRelayOnly})
	if sp != "relay" || rp != "relay" {
		t.Fatalf("expected relay, got sender=%q receiver=%q", sp, rp)
	}
}

func TestDirectOnlyFailsWithoutDirectPath(t *testing.T) {
	relay := startRelay(t)
	src := filepath.Join(t.TempDir(), "f.txt")
	os.WriteFile(src, []byte("hi"), 0o644)

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runSend(relay, src, options{Mode: modeDirectOnly}, func(c string) { codeCh <- c })
	}()
	code := <-codeCh
	go runReceive(code, "", t.TempDir(), true, options{Mode: modeRelayOnly})

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "direct") {
			t.Fatalf("expected a direct-connection error, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("sender did not fail")
	}
}

func TestWrongCodeDoesNotPair(t *testing.T) {
	relay := startRelay(t)
	other, _ := newSecret()

	// A receiver using a different secret lands in a different room and must
	// not be matched with anyone; it should simply keep waiting.
	done := make(chan error, 1)
	go func() {
		l, err := dialRelay(relay, other, roleReceiver)
		if l != nil {
			l.conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("receiver with wrong code was paired or failed early: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestSameRoleRejected(t *testing.T) {
	relay := startRelay(t)
	secret, _ := newSecret()

	go func() {
		l, _ := dialRelay(relay, secret, roleSender)
		if l != nil {
			l.conn.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)

	_, err := dialRelay(relay, secret, roleSender)
	if err == nil || !strings.Contains(err.Error(), "role-taken") {
		t.Fatalf("expected role-taken error, got %v", err)
	}
}

func TestSanitizeName(t *testing.T) {
	for in, want := range map[string]string{
		"a.txt":              "a.txt",
		"../../etc/passwd":   "passwd",
		`C:\Users\x\evil.sh`: "evil.sh",
	} {
		got, err := sanitizeName(in)
		if err != nil || got != want {
			t.Errorf("sanitizeName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", ".", "..", "/"} {
		if _, err := sanitizeName(bad); err == nil {
			t.Errorf("sanitizeName(%q) should fail", bad)
		}
	}
}
