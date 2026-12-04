package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"
)

// How long both peers keep trying to open a direct connection before falling
// back to the relay. A variable so tests can shorten it.
var punchTimeout = 12 * time.Second

type pathMode int

const (
	modeAuto       pathMode = iota // try direct, fall back to relay
	modeRelayOnly                  // never attempt a direct connection
	modeDirectOnly                 // fail instead of using the relay for data
)

type options struct {
	Mode   pathMode
	OnPath func(path string) // called with "direct" or "relay" (used by tests)
}

func (o options) report(path string) {
	if o.OnPath != nil {
		o.OnPath(path)
	}
}

// candidateMsg is what each peer tells the other, over the encrypted relay
// channel, about where it may be reachable.
type candidateMsg struct {
	Direct bool     `json:"direct"`
	Addrs  []string `json:"addrs"`
}

// gatherCandidates lists addresses the peer can try:
//   - our public address as the relay saw it (works through most NATs)
//   - our LAN addresses on the same port (works when both peers share a LAN)
func gatherCandidates(link *relayLink) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if ap, err := netip.ParseAddrPort(link.publicAddr); err == nil {
		add(ap.String())
	}
	ifaddrs, _ := net.InterfaceAddrs()
	for _, a := range ifaddrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		// Loopback is only useful (and only safe) when testing against a local relay.
		if ip.IsLoopback() && !link.loopback {
			continue
		}
		add(netip.AddrPortFrom(ip, uint16(link.localPort)).String())
	}
	return out
}

func parsePeerAddrs(in []string) []string {
	var out []string
	for _, s := range in {
		if len(out) >= 16 {
			break
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			continue
		}
		out = append(out, ap.String())
	}
	return out
}

func exchangeCandidates(s *session, mine candidateMsg) (candidateMsg, error) {
	var theirs candidateMsg
	b, _ := json.Marshal(mine)
	if err := s.writeFrame(frameCandidates, b); err != nil {
		return theirs, err
	}
	t, p, err := s.readFrame()
	if err != nil {
		return theirs, err
	}
	if t != frameCandidates || json.Unmarshal(p, &theirs) != nil {
		return theirs, errors.New("protocol error: bad candidate message (is the peer running an older version?)")
	}
	return theirs, nil
}

// establishPath takes the encrypted relay session and returns the session the
// chat should travel over: a direct peer-to-peer connection if one can be
// opened, otherwise the relay session itself.
func establishPath(relay *session, link *relayLink, secret []byte, role string, opt options) (*session, error) {
	mine := candidateMsg{Direct: opt.Mode != modeRelayOnly}
	if mine.Direct {
		mine.Addrs = gatherCandidates(link)
	}
	theirs, err := exchangeCandidates(relay, mine)
	if err != nil {
		return nil, err
	}

	attempt := mine.Direct && theirs.Direct
	if attempt {
		fmt.Fprintln(os.Stderr, "Trying direct peer-to-peer connection...")
	}
	direct, err := punchAndAgree(relay, link, secret, role, parsePeerAddrs(theirs.Addrs), attempt)
	if err != nil {
		return nil, err
	}

	if direct == nil {
		if opt.Mode == modeDirectOnly {
			return nil, errors.New("could not open a direct connection (-direct-only is set)")
		}
		if attempt {
			fmt.Fprintln(os.Stderr, "Direct connection not possible (strict NAT/firewall?); using the relay.")
		}
		opt.report("relay")
		return relay, nil
	}

	relay.conn.Close() // the relay is no longer needed
	fmt.Fprintf(os.Stderr, "Direct peer-to-peer connection established with %s\n", direct.conn.RemoteAddr())
	opt.report("direct")
	return direct, nil
}

// punchAndAgree runs TCP hole punching and makes both peers agree, via the
// relay channel, on which direct connection to use. It returns nil (and no
// error) when both sides should stay on the relay.
//
// The host decides: it picks the first authenticated direct connection and
// announces its id; the guest then selects the connection with that id.
func punchAndAgree(relay *session, link *relayLink, secret []byte, role string, peers []string, attempt bool) (*session, error) {
	if !attempt {
		if role == roleHost {
			return nil, relay.writeFrame(frameDirect, []byte("none"))
		}
		_, err := readDecision(relay, 15*time.Second)
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), punchTimeout)
	p := startPunch(ctx, cancel, link.localPort, peers, secret, role)
	defer func() {
		p.stop()
		p.discardRest()
	}()

	if role == roleHost {
		var s *session
		select {
		case s = <-p.found:
		case <-ctx.Done():
			select { // a connection may have landed just as time ran out
			case s = <-p.found:
			default:
			}
		}
		if s == nil {
			return nil, relay.writeFrame(frameDirect, []byte("none"))
		}
		if err := relay.writeFrame(frameDirect, []byte(s.id)); err != nil {
			s.conn.Close()
			return nil, err
		}
		return s, nil
	}

	// Guest: wait for the host's decision.
	want, err := readDecision(relay, punchTimeout+15*time.Second)
	if err != nil {
		return nil, err
	}
	if want == "none" {
		return nil, nil
	}
	timeout := time.After(5 * time.Second)
	for {
		select {
		case s := <-p.found:
			if s.id == want {
				return s, nil
			}
			s.conn.Close()
		case <-timeout:
			return nil, errors.New("host chose a direct connection that did not reach us")
		}
	}
}

func readDecision(relay *session, wait time.Duration) (string, error) {
	relay.conn.SetReadDeadline(time.Now().Add(wait))
	t, p, err := relay.readFrame()
	relay.conn.SetReadDeadline(time.Time{})
	if err != nil {
		return "", err
	}
	if t != frameDirect {
		return "", errors.New("protocol error: expected path decision")
	}
	return string(p), nil
}

// ---------------------------------------------------------------------------
// hole punching
// ---------------------------------------------------------------------------

type puncher struct {
	found  chan *session // authenticated direct connections
	cancel context.CancelFunc
	wg     sync.WaitGroup
	secret []byte
	role   string
}

// startPunch listens on localPort and, at the same time, repeatedly dials every
// peer candidate *from* localPort. Using the same local port as the relay
// connection makes the NAT reuse its mapping, and the crossing SYNs open the
// path in both directions (TCP simultaneous open / hole punching).
func startPunch(ctx context.Context, cancel context.CancelFunc, localPort int, peers []string, secret []byte, role string) *puncher {
	p := &puncher{found: make(chan *session, 16), cancel: cancel, secret: secret, role: role}

	lc := net.ListenConfig{Control: reuseControl}
	if ln, err := lc.Listen(ctx, "tcp", ":"+strconv.Itoa(localPort)); err == nil {
		go func() { <-ctx.Done(); ln.Close() }()
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				p.wg.Add(1)
				go func() {
					defer p.wg.Done()
					p.adopt(c)
				}()
			}
		}()
	}

	for _, addr := range peers {
		p.wg.Add(1)
		go func(addr string) {
			defer p.wg.Done()
			d := net.Dialer{
				LocalAddr: &net.TCPAddr{Port: localPort},
				Control:   reuseControl,
				Timeout:   4 * time.Second,
			}
			for ctx.Err() == nil {
				if c, err := d.DialContext(ctx, "tcp", addr); err == nil {
					if p.adopt(c) {
						return
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(250 * time.Millisecond):
				}
			}
		}(addr)
	}
	return p
}

// adopt authenticates a freshly opened connection and, on success, publishes it.
func (p *puncher) adopt(c net.Conn) bool {
	s, err := directHandshake(c, p.secret, p.role)
	if err != nil {
		c.Close()
		return false
	}
	select {
	case p.found <- s:
		return true
	default:
		c.Close()
		return false
	}
}

// directHandshake sets up an encrypted session on a direct connection and
// proves both ends know the secret, so strangers hitting the punched port are
// rejected.
func directHandshake(c net.Conn, secret []byte, role string) (*session, error) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	s, err := newSession(c, secret, role)
	if err != nil {
		return nil, err
	}
	hello := fmt.Sprintf("%s direct", getServiceName())
	if err := s.writeFrame(frameConfirm, []byte(hello)); err != nil {
		return nil, err
	}
	t, p, err := s.readFrame()
	if err != nil || t != frameConfirm || string(p) != hello {
		return nil, errors.New("direct handshake failed")
	}
	c.SetDeadline(time.Time{})
	return s, nil
}

// stop ends all dialing/accepting; found is closed once every goroutine is done.
func (p *puncher) stop() {
	p.cancel()
	go func() {
		p.wg.Wait()
		close(p.found)
	}()
}

// discardRest closes every direct connection that was not chosen. Call after stop.
func (p *puncher) discardRest() {
	go func() {
		for s := range p.found {
			s.conn.Close()
		}
	}()
}
