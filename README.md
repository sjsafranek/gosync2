# p2pshare

End-to-end encrypted, **peer-to-peer** file transfer between two computers on
different networks (behind NATs/firewalls). Standard library only, no dependencies.

## How it works

1. **Rendezvous.** Both peers make an *outbound* connection to a small relay
   (run it on any host with a public IP). The relay pairs them using a room ID
   derived from a one-time secret, and tells each peer its public address
   (as seen after NAT). The relay never sees file contents or names.
2. **Encrypted channel.** Over the relay link the peers set up an AES-256-GCM
   session (keys derived from the secret + fresh salts, HKDF-SHA256, one key
   per direction, counter nonces).
3. **Hole punching.** Through that channel they swap candidate addresses (public
   address + LAN addresses). Each peer then listens on, *and* dials the other's
   candidates from, the same local port the relay connection used, so the NATs
   reuse their mappings and the crossing SYNs open a direct TCP path
   (simultaneous open). Every direct connection must pass a secret-based
   handshake, so strangers hitting the punched port are rejected.
4. **Agreement.** The sender picks the first authenticated direct connection and
   announces its id over the relay channel; the receiver selects the matching
   one. The relay connection is then closed and the file flows **directly**.
5. **Fallback.** If no direct path opens within 12 s (symmetric NAT, CGNAT,
   strict firewall), both sides keep using the relay session. Data is
   end-to-end encrypted either way.

The file's SHA-256 is verified at the end and the receiver confirms back.
The receiver strips path components from the file name, asks before accepting
(unless `-yes`), writes to a temp file and renames on success, and never
overwrites an existing file.

## Build and test

    go build -o p2pshare .
    go test ./...

## Usage

On a server with a public IP (open TCP 9009):

    ./p2pshare relay -listen :9009

On computer A:

    ./p2pshare send -relay your.server.com:9009 photo.zip

It prints a code. On computer B:

    ./p2pshare receive -out ~/Downloads 'ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23@your.server.com:9009'

Both sides report which path was used ("Direct peer-to-peer connection
established" or "using the relay").

Flags (before the file/code):

- `-relay-only` never attempt a direct connection (both sides then use the relay)
- `-direct-only` fail instead of sending data through the relay
- `-relay` relay address; `P2PSHARE_RELAY` sets a default for `send`
- relay: `-cert`/`-key` enable TLS; clients then use `tls://host:port`

## Limitations

- TCP hole punching needs NATs with endpoint-independent port mapping (most home
  routers). Symmetric NATs and carrier-grade NAT usually can't be punched, so
  those transfers fall back to the relay (or fail with `-direct-only`).
- Direct connections need port reuse (`SO_REUSEPORT`/`SO_REUSEADDR`): supported on
  Linux, macOS, BSDs and Windows (best effort). Elsewhere it falls back to the relay.
- The code is a bearer secret: anyone who gets it before the receiver can
  receive the file.
- One file per transfer; zip/tar a directory first. No resume.
