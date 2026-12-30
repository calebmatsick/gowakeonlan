package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"

	"github.com/calebmatsick/gowakeonlan"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gowakeonlan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		broadcast   string
		port        int
		iface       string
		password    string
		count       int
		showVersion bool
	)

	fs.StringVar(&broadcast, "broadcast", gowakeonlan.DefaultBroadcastAddr, "broadcast IP address or hostname")
	fs.StringVar(&broadcast, "b", gowakeonlan.DefaultBroadcastAddr, "broadcast IP address or hostname (shorthand)")
	fs.IntVar(&port, "port", gowakeonlan.DefaultPort, "destination UDP port (typically 7 or 9)")
	fs.IntVar(&port, "p", gowakeonlan.DefaultPort, "destination UDP port (shorthand)")
	fs.StringVar(&iface, "interface", "", "network interface name to bind to")
	fs.StringVar(&iface, "i", "", "network interface name to bind to (shorthand)")
	fs.StringVar(&password, "password", "", "optional SecureON password (4 or 6 bytes)")
	fs.StringVar(&password, "P", "", "optional SecureON password (shorthand)")
	fs.IntVar(&count, "count", 1, "number of magic packets to send per MAC address")
	fs.IntVar(&count, "c", 1, "number of magic packets to send per MAC address (shorthand)")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	fs.BoolVar(&showVersion, "v", false, "print version and exit (shorthand)")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: gowakeonlan [options] <mac-address> [<mac-address>...]\n\n")
		fmt.Fprintf(stderr, "Send Wake-on-LAN magic packets over UDP.\n\n")
		fmt.Fprintf(stderr, "Options:\n")
		fmt.Fprintf(stderr, "  -b, -broadcast string   broadcast IP address or hostname (default %q)\n", gowakeonlan.DefaultBroadcastAddr)
		fmt.Fprintf(stderr, "  -p, -port int           destination UDP port, typically 7 or 9 (default %d)\n", gowakeonlan.DefaultPort)
		fmt.Fprintf(stderr, "  -i, -interface string   network interface name to bind to\n")
		fmt.Fprintf(stderr, "  -P, -password string    optional SecureON password (4 or 6 bytes)\n")
		fmt.Fprintf(stderr, "  -c, -count int          number of magic packets to send per MAC (default 1)\n")
		fmt.Fprintf(stderr, "  -v, -version            print version and exit\n")
		fmt.Fprintf(stderr, "\nExamples:\n")
		fmt.Fprintf(stderr, "  gowakeonlan aa:bb:cc:dd:ee:ff\n")
		fmt.Fprintf(stderr, "  gowakeonlan -b 192.168.1.255 -p 7 aa:bb:cc:dd:ee:ff\n")
		fmt.Fprintf(stderr, "  gowakeonlan -i en0 -P aa:bb:cc:dd:ee:ff aa-bb-cc-dd-ee-ff\n")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if showVersion {
		fmt.Fprintf(stdout, "gowakeonlan %s\n", version)
		return 0
	}

	macArgs := fs.Args()
	if len(macArgs) == 0 {
		fmt.Fprintln(stderr, "error: at least one MAC address is required")
		fmt.Fprintln(stderr)
		fs.Usage()
		return 2
	}

	if count < 1 {
		fmt.Fprintf(stderr, "error: invalid count %d (must be >= 1)\n", count)
		return 1
	}
	if port < 1 || port > 65535 {
		fmt.Fprintf(stderr, "error: invalid port %d (must be 1..65535)\n", port)
		return 1
	}

	pwBytes, err := gowakeonlan.ParsePassword(password)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	packets := make([]*gowakeonlan.MagicPacket, 0, len(macArgs))
	for _, rawMAC := range macArgs {
		mac, err := gowakeonlan.ParseMAC(rawMAC)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		pkt, err := gowakeonlan.New(mac, pwBytes)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		packets = append(packets, pkt)
	}

	opts := []gowakeonlan.Option{
		gowakeonlan.WithBroadcastAddr(broadcast),
		gowakeonlan.WithPort(port),
	}
	if iface != "" {
		opts = append(opts, gowakeonlan.WithInterface(iface))
	}

	dest := net.JoinHostPort(broadcast, strconv.Itoa(port))
	for _, pkt := range packets {
		for i := 0; i < count; i++ {
			if err := pkt.Send(opts...); err != nil {
				fmt.Fprintf(stderr, "error: failed to send packet to %s: %v\n", pkt.MAC, err)
				return 1
			}
		}
		if count == 1 {
			fmt.Fprintf(stdout, "Sent magic packet to %s (%s)\n", pkt.MAC, dest)
		} else {
			fmt.Fprintf(stdout, "Sent %d magic packets to %s (%s)\n", count, pkt.MAC, dest)
		}
	}

	return 0
}
