package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

type fileHeader struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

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

// runSend sends one file. announce is called with the code the receiver needs.
func runSend(relayArg, filePath string, opt options, announce func(code string)) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("only regular files are supported (zip or tar a directory first)")
	}

	secret, err := newSecret()
	if err != nil {
		return err
	}
	announce(encodeCode(secret) + "@" + relayArg)

	link, err := dialRelay(relayArg, secret, roleSender)
	if err != nil {
		return err
	}
	defer link.conn.Close()
	fmt.Fprintln(os.Stderr, "Peer connected, establishing encryption...")

	sess, err := newSession(link.conn, secret, roleSender)
	if err != nil {
		return err
	}
	sess, err = establishPath(sess, link, secret, roleSender, opt)
	if err != nil {
		return err
	}
	defer sess.conn.Close()

	hdr, _ := json.Marshal(fileHeader{Name: filepath.Base(filePath), Size: st.Size()})
	if err := sess.writeFrame(frameHeader, hdr); err != nil {
		return err
	}

	h := sha256.New()
	prog := newProgress("Sending", st.Size())
	buf := make([]byte, chunkSize)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			if err := sess.writeFrame(frameData, buf[:n]); err != nil {
				prog.finish()
				return fmt.Errorf("transfer interrupted (receiver may have declined): %w", err)
			}
			prog.add(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if err := sess.writeFrame(frameEnd, h.Sum(nil)); err != nil {
		return err
	}
	prog.finish()

	t, p, err := sess.readFrame()
	if err != nil {
		return fmt.Errorf("waiting for confirmation: %w", err)
	}
	if t != frameAck || len(p) != 1 || p[0] != 1 {
		return errors.New("receiver reported a failure")
	}
	fmt.Fprintln(os.Stderr, "Done: receiver confirmed the file arrived intact.")
	return nil
}

// runReceive receives one file into outDir.
func runReceive(code, relayOverride, outDir string, assumeYes bool, opt options) error {
	codePart, relayPart, _ := strings.Cut(code, "@")
	if relayOverride != "" {
		relayPart = relayOverride
	}
	if relayPart == "" {
		return errors.New("no relay address: use the full code from the sender or pass -relay")
	}
	secret, err := decodeCode(codePart)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "Connecting...")
	link, err := dialRelay(relayPart, secret, roleReceiver)
	if err != nil {
		return err
	}
	defer link.conn.Close()

	sess, err := newSession(link.conn, secret, roleReceiver)
	if err != nil {
		return err
	}
	sess, err = establishPath(sess, link, secret, roleReceiver, opt)
	if err != nil {
		return err
	}
	defer sess.conn.Close()

	t, p, err := sess.readFrame()
	if err != nil {
		return err
	}
	var hdr fileHeader
	if t != frameHeader || json.Unmarshal(p, &hdr) != nil || hdr.Size < 0 {
		return errors.New("protocol error: bad header")
	}
	name, err := sanitizeName(hdr.Name)
	if err != nil {
		return err
	}

	if !assumeYes {
		fmt.Fprintf(os.Stderr, "Incoming file: %s (%s). Accept? [y/N] ", name, humanBytes(hdr.Size))
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			sess.writeFrame(frameAck, []byte{0})
			return errors.New("declined")
		}
	}

	tmp, err := os.CreateTemp(outDir, ".p2pshare-*.part")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		tmp.Close()
		os.Remove(tmpName) // no-op after a successful rename
	}()

	h := sha256.New()
	prog := newProgress("Receiving", hdr.Size)
	var got int64
	var wantSum []byte
recv:
	for {
		t, p, err := sess.readFrame()
		if err != nil {
			prog.finish()
			return err
		}
		switch t {
		case frameData:
			got += int64(len(p))
			if got > hdr.Size {
				return errors.New("sender sent more data than announced")
			}
			if _, err := tmp.Write(p); err != nil {
				return err
			}
			h.Write(p)
			prog.add(len(p))
		case frameEnd:
			wantSum = p
			break recv
		default:
			return errors.New("protocol error: unexpected frame")
		}
	}
	prog.finish()

	if got != hdr.Size {
		sess.writeFrame(frameAck, []byte{0})
		return fmt.Errorf("incomplete: got %d of %d bytes", got, hdr.Size)
	}
	if !bytes.Equal(h.Sum(nil), wantSum) {
		sess.writeFrame(frameAck, []byte{0})
		return errors.New("checksum mismatch")
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	os.Chmod(tmpName, 0o644)
	dest := uniquePath(outDir, name)
	if err := os.Rename(tmpName, dest); err != nil {
		sess.writeFrame(frameAck, []byte{0})
		return err
	}
	sess.writeFrame(frameAck, []byte{1})
	fmt.Fprintf(os.Stderr, "Saved %s\n", dest)
	return nil
}

// sanitizeName strips any directory components a malicious sender might include.
func sanitizeName(n string) (string, error) {
	n = path.Base(strings.ReplaceAll(n, "\\", "/"))
	n = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, n)
	if n == "" || n == "." || n == ".." || n == "/" || len(n) > 255 {
		return "", errors.New("unsafe or invalid file name")
	}
	return n, nil
}

// uniquePath returns dir/name, or dir/"name (1).ext" etc. if it already exists.
func uniquePath(dir, name string) string {
	p := filepath.Join(dir, name)
	if _, err := os.Lstat(p); os.IsNotExist(err) {
		return p
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		p = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", base, i, ext))
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			return p
		}
	}
}

// ---------------------------------------------------------------------------
// progress output
// ---------------------------------------------------------------------------

type progress struct {
	label       string
	total, done int64
	start, last time.Time
}

func newProgress(label string, total int64) *progress {
	return &progress{label: label, total: total, start: time.Now()}
}

func (p *progress) add(n int) {
	p.done += int64(n)
	if time.Since(p.last) < 100*time.Millisecond && p.done < p.total {
		return
	}
	p.last = time.Now()
	pct := 100.0
	if p.total > 0 {
		pct = float64(p.done) * 100 / float64(p.total)
	}
	rate := float64(p.done) / time.Since(p.start).Seconds()
	fmt.Fprintf(os.Stderr, "\r%s %5.1f%%  %s / %s  %s/s   ",
		p.label, pct, humanBytes(p.done), humanBytes(p.total), humanBytes(int64(rate)))
}

func (p *progress) finish() { fmt.Fprintln(os.Stderr) }

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
