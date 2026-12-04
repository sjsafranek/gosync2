package main

import (
	"flag"
	"fmt"
	"os"
)

func getUsage() string {
	usage := fmt.Sprintf(`%[1]s - end-to-end encrypted peer-to-peer chat between computers on any network

Usage:
    %[1]s relay [-listen :9009] [-cert cert.pem -key key.pem]
    %[1]s chat  [-relay HOST[:PORT]] [-name NAME] [-relay-only | -direct-only]   start a chat (prints a code)
    %[1]s chat  [-name NAME] [-relay-only | -direct-only] <code>                  join a chat

Flags must come before the code.
The relay address can also be set with the P2PSHARE_RELAY environment variable.
Prefix a relay with tls:// (e.g. tls://relay.example.com:443) to use TLS.

By default both peers try to open a direct peer-to-peer connection (NAT hole
punching) and fall back to talking through the relay if that is not possible.
    -relay-only   never attempt a direct connection
    -direct-only  fail rather than send messages through the relay
`, getServiceName())
	
	return usage
}

func main() {

	usage := getUsage()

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

	case "chat":
		fs := flag.NewFlagSet("chat", flag.ExitOnError)
		relay := fs.String("relay", os.Getenv("P2PSHARE_RELAY"), "relay address (to start a chat; optional override when joining)")
		name := fs.String("name", "", "display name")
		relayOnly := fs.Bool("relay-only", false, "never attempt a direct connection")
		directOnly := fs.Bool("direct-only", false, "fail rather than use the relay")
		fs.Parse(os.Args[2:])
		if fs.NArg() > 1 || (*relayOnly && *directOnly) {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		opt := modeFromFlags(*relayOnly, *directOnly)
		if fs.NArg() == 0 { // host a new chat
			if *relay == "" {
				fmt.Fprint(os.Stderr, usage)
				os.Exit(2)
			}
			err = chatStdio("", *relay, true, *name, opt)
		} else { // join with a code; the code carries the relay address
			joinRelay := ""
			fs.Visit(func(f *flag.Flag) { // Visit only reports flags that were set explicitly
				if f.Name == "relay" {
					joinRelay = *relay // an explicit -relay overrides the one in the code
				}
			})
			err = chatStdio(fs.Arg(0), joinRelay, false, *name, opt)
		}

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
