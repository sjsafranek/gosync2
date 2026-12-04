# p2pshare

End-to-end encrypted, **peer-to-peer chat** between two computers on different
networks (behind NATs/firewalls). Standard library only, no dependencies.

## How it works

1. **Rendezvous.** Both people connect *outbound* to a small relay (run it on any
   host with a public IP). The relay pairs them using a room ID derived from a
   one-time secret and tells each peer its public address as seen after NAT.
   The relay never sees message contents.
2. **Encrypted channel.** Over the relay link the peers set up an AES-256-GCM
   session (keys derived from the secret + fresh salts with HKDF-SHA256, one key
   per direction, counter nonces). Tampering, reordering and replay are detected.
3. **Hole punching.** Through that channel they swap candidate addresses (public
   address + LAN addresses). Each peer listens on, *and* dials the other's
   candidates from, the same local port the relay connection used, so the NATs
   reuse their mappings and the crossing SYNs open a direct TCP path
   (simultaneous open). Every direct connection must pass a secret-based
   handshake, so strangers hitting the punched port are rejected.
4. **Agreement.** The host picks the first authenticated direct connection and
   announces its id over the relay channel; the guest selects the matching one.
   The relay connection is then closed and the chat runs **directly**.
5. **Fallback.** If no direct path opens within 12 s (symmetric NAT, CGNAT,
   strict firewall), both sides keep chatting through the relay. Messages are
   end-to-end encrypted either way.

## Build and test

    go build -o p2pshare .
    go test ./...

## Usage

On a server with a public IP (open TCP 9009):

    ./p2pshare relay -listen :9009

Start a chat (prints a code):

    ./p2pshare chat -relay your.server.com:9009 -name alice

The other person joins with that code:

    ./p2pshare chat -name bob 'ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23@your.server.com:9009'

Type a line and press Enter to send. `/quit` (or Ctrl-D) leaves; the other side
is told you left. Both sides report whether the connection is direct or relayed.

Flags (before the code):

- `-name` display name
- `-relay-only` never attempt a direct connection (both sides then use the relay)
- `-direct-only` fail instead of chatting through the relay
- `-relay` relay address (required to start a chat; `P2PSHARE_RELAY` sets a
  default; when joining, an explicit `-relay` overrides the one in the code)
- relay: `-cert`/`-key` enable TLS; clients then use `tls://host:port`

## Details

- A keepalive every 30 s stops NATs and the relay (10-minute idle limit) from
  dropping a quiet chat.
- Incoming text has control characters and bidi overrides stripped, so a peer
  can't inject terminal escape sequences or spoof lines.
- Messages are limited to 4000 bytes. Nothing is stored on either side.

## Limitations

- TCP hole punching needs NATs with endpoint-independent port mapping (most home
  routers). Symmetric NATs and carrier-grade NAT usually can't be punched, so
  those chats fall back to the relay (or fail with `-direct-only`).
- Direct connections need port reuse (`SO_REUSEPORT`/`SO_REUSEADDR`): supported on
  Linux, macOS, BSDs and Windows (best effort). Elsewhere it falls back to the relay.
- The code is a bearer secret: anyone who gets it before your friend joins can
  take their place. It is single-use per pairing.
- Chats are strictly two people; there is no history or offline delivery.
