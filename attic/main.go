package main

import (
	"flag"
	"fmt"
	"os"
)

const usage = `p2pshare - end-to-end encrypted file transfer between computers on any network

Usage:
  p2pshare relay   [-listen :9009] [-cert cert.pem -key key.pem]
  p2pshare send    [-relay HOST[:PORT]] [-relay-only | -direct-only] <file>
  p2pshare receive [-relay HOST[:PORT]] [-relay-only | -direct-only] [-out DIR] [-yes] <code>

By default both peers try to open a direct peer-to-peer connection (NAT hole
punching) and fall back to sending through the relay if that is not possible.
  -relay-only   never attempt a direct connection
  -direct-only  fail rather than send data through the relay

Flags must come before the file / code.
The relay address can also be set with the P2PSHARE_RELAY environment variable.
Prefix a relay with tls:// (e.g. tls://relay.example.com:443) to use TLS.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "relay":
		fs := flag.NewFlagSet("relay", flag.ExitOnError)
		listen := fs.String("listen", ":9009", "address to listen on")
		cert := fs.String("cert", "", "TLS certificate file (optional)")
		key := fs.String("key", "", "TLS key file (optional)")
		fs.Parse(os.Args[2:])
		err = runRelay(*listen, *cert, *key)

	case "send":
		fs := flag.NewFlagSet("send", flag.ExitOnError)
		relay := fs.String("relay", os.Getenv("P2PSHARE_RELAY"), "relay address")
		relayOnly := fs.Bool("relay-only", false, "never attempt a direct connection")
		directOnly := fs.Bool("direct-only", false, "fail rather than use the relay for data")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 || *relay == "" || (*relayOnly && *directOnly) {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		err = runSend(*relay, fs.Arg(0), modeFromFlags(*relayOnly, *directOnly), func(code string) {
			fmt.Fprintf(os.Stderr, "On the other computer run:\n\n  p2pshare receive %s\n\nWaiting for the receiver...\n", code)
		})

	case "receive":
		fs := flag.NewFlagSet("receive", flag.ExitOnError)
		relay := fs.String("relay", "", "relay address (overrides the one in the code)")
		out := fs.String("out", ".", "directory to save the file in")
		yes := fs.Bool("yes", false, "accept without asking")
		relayOnly := fs.Bool("relay-only", false, "never attempt a direct connection")
		directOnly := fs.Bool("direct-only", false, "fail rather than use the relay for data")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 || (*relayOnly && *directOnly) {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		err = runReceive(fs.Arg(0), *relay, *out, *yes, modeFromFlags(*relayOnly, *directOnly))

	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func modeFromFlags(relayOnly, directOnly bool) options {
	switch {
	case relayOnly:
		return options{Mode: modeRelayOnly}
	case directOnly:
		return options{Mode: modeDirectOnly}
	}
	return options{Mode: modeAuto}
}
