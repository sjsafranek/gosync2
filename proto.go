package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

const (
	roleHost  = "host"
	roleGuest = "guest"

	secretLen   = 16      // 128-bit one-time secret, shared via the chat code
	saltLen     = 16      // per-session random salt from each side
	maxFrame    = 1 << 20 // upper bound on a ciphertext frame
	defaultPort = "9009"
)

// Frame types (first plaintext byte inside every encrypted frame).
const (
	frameCandidates byte = 5 // both ways: JSON candidate addresses for direct connection
	frameDirect     byte = 6 // host -> guest: chosen direct connection id, or "none"
	frameConfirm    byte = 7 // both ways on a direct connection: proves knowledge of the secret

	frameChat      byte = 8  // text message
	frameBye       byte = 9  // peer is leaving
	frameKeepalive byte = 10 // ignored; keeps NAT mappings and the relay pipe alive
	frameHello     byte = 11 // display name
)

// ---------------------------------------------------------------------------
// Chat code: <base32 secret>@<relay>
// ---------------------------------------------------------------------------

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newSecret() ([]byte, error) {
	s := make([]byte, secretLen)
	_, err := rand.Read(s)
	return s, err
}

// encodeCode renders the secret as groups of 4 characters: ABCD-EFGH-...
func encodeCode(secret []byte) string {
	s := b32.EncodeToString(secret)
	var parts []string
	for len(s) > 4 {
		parts = append(parts, s[:4])
		s = s[4:]
	}
	parts = append(parts, s)
	return strings.Join(parts, "-")
}

func decodeCode(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
	b, err := b32.DecodeString(s)
	if err != nil || len(b) != secretLen {
		return nil, errors.New("invalid chat code")
	}
	return b, nil
}

// roomID is what the relay sees. It is a hash of the secret, so the relay can
// pair two peers without being able to derive the encryption keys.
func roomID(secret []byte) string {
	h := sha256.Sum256(append([]byte("p2pshare v1 room"), secret...))
	return hex.EncodeToString(h[:])
}

// parseRelay accepts host, host:port, tcp://host:port or tls://host:port.
func parseRelay(s string) (addr string, useTLS bool) {
	switch {
	case strings.HasPrefix(s, "tls://"):
		s, useTLS = strings.TrimPrefix(s, "tls://"), true
	case strings.HasPrefix(s, "tcp://"):
		s = strings.TrimPrefix(s, "tcp://")
	}
	if _, _, err := net.SplitHostPort(s); err != nil {
		s = net.JoinHostPort(s, defaultPort)
	}
	return s, useTLS
}

// readLine reads a single '\n'-terminated line one byte at a time, so it never
// consumes bytes that belong to whatever follows the line.
func readLine(r io.Reader, max int) (string, error) {
	var sb strings.Builder
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return strings.TrimSpace(sb.String()), nil
		}
		if sb.Len() >= max {
			return "", errors.New("line too long")
		}
		sb.WriteByte(b[0])
	}
}

// ---------------------------------------------------------------------------
// Encrypted session (AES-256-GCM, one key per direction, counter nonces)
// ---------------------------------------------------------------------------

type session struct {
	conn     net.Conn
	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD
	sendCtr  uint64
	recvCtr  uint64
	id       string     // identical on both ends; identifies this connection
	wmu      sync.Mutex // serializes writes (chat writes from several goroutines)
}

// hkdf32 is HKDF-SHA256 (extract + one expand block) producing 32 bytes.
func hkdf32(secret, salt []byte, info string) []byte {
	ext := hmac.New(sha256.New, salt)
	ext.Write(secret)
	prk := ext.Sum(nil)
	exp := hmac.New(sha256.New, prk)
	exp.Write([]byte(info))
	exp.Write([]byte{1})
	return exp.Sum(nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// newSession exchanges random salts over conn, then derives two independent
// keys (host->guest and guest->host) from secret and both salts.
// Anyone without the secret (including the relay) cannot read or forge frames.
func newSession(conn net.Conn, secret []byte, role string) (*session, error) {
	mine := make([]byte, saltLen)
	if _, err := rand.Read(mine); err != nil {
		return nil, err
	}
	if _, err := conn.Write(mine); err != nil {
		return nil, fmt.Errorf("sending salt: %w", err)
	}
	peer := make([]byte, saltLen)
	if _, err := io.ReadFull(conn, peer); err != nil {
		return nil, fmt.Errorf("reading peer salt: %w", err)
	}

	var salt []byte
	if role == roleHost {
		salt = append(append([]byte{}, mine...), peer...)
	} else {
		salt = append(append([]byte{}, peer...), mine...)
	}
	s2r, err := newGCM(hkdf32(secret, salt, "p2pshare v1 host->guest"))
	if err != nil {
		return nil, err
	}
	r2s, err := newGCM(hkdf32(secret, salt, "p2pshare v1 guest->host"))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(salt)
	s := &session{conn: conn, id: hex.EncodeToString(sum[:8])}
	if role == roleHost {
		s.sendAEAD, s.recvAEAD = s2r, r2s
	} else {
		s.sendAEAD, s.recvAEAD = r2s, s2r
	}
	return s, nil
}

func nonce(ctr uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

func (s *session) writeFrame(typ byte, payload []byte) error {
	plain := make([]byte, 1+len(payload))
	plain[0] = typ
	copy(plain[1:], payload)

	s.wmu.Lock()
	defer s.wmu.Unlock()
	buf := make([]byte, 4, 4+len(plain)+s.sendAEAD.Overhead())
	buf = s.sendAEAD.Seal(buf, nonce(s.sendCtr), plain, nil)
	s.sendCtr++
	binary.BigEndian.PutUint32(buf[:4], uint32(len(buf)-4))
	_, err := s.conn.Write(buf)
	return err
}

func (s *session) readFrame() (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if int(n) < s.recvAEAD.Overhead()+1 || n > maxFrame {
		return 0, nil, errors.New("bad frame length")
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(s.conn, ct); err != nil {
		return 0, nil, err
	}
	plain, err := s.recvAEAD.Open(nil, nonce(s.recvCtr), ct, nil)
	if err != nil {
		return 0, nil, errors.New("decryption failed (wrong code or tampered data)")
	}
	s.recvCtr++
	return plain[0], plain[1:], nil
}
