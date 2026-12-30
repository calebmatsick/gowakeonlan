# gowakeonlan

A zero-dependency Wake-on-LAN (WoL) library and CLI written in Go.

## Features

- Standard UDP magic packets (6× `0xFF` header + 16× target MAC address)
- Configurable destination broadcast address, UDP port (default `9`), and local network interface
- Optional SecureON password support (4- or 6-byte passwords in hex, colon/hyphen, Cisco dot-grouped, or dotted-quad IPv4 format)
- Flexible MAC address parsing (colon, hyphen, Cisco dot-grouped, or raw 12-char hex)
- Pure Go standard library (no external dependencies)

## Installation

Install the CLI:

```sh
go install github.com/calebmatsick/gowakeonlan/cmd/gowakeonlan@latest
```

Add the library to your Go module:

```sh
go get github.com/calebmatsick/gowakeonlan
```

## CLI Usage

```sh
gowakeonlan [options] <mac-address> [<mac-address>...]
```

| Flag | Default | Description |
| --- | --- | --- |
| `-b`, `-broadcast` | `255.255.255.255` | Broadcast IP address or hostname |
| `-p`, `-port` | `9` | Destination UDP port (typically `7` or `9`) |
| `-i`, `-interface` | _(none)_ | Local network interface name to bind to |
| `-P`, `-password` | _(none)_ | Optional SecureON password (4 or 6 bytes) |
| `-c`, `-count` | `1` | Number of magic packets to send per MAC address |
| `-v`, `-version` | `false` | Print version and exit |

### Examples

```sh
# Send a standard magic packet to 255.255.255.255:9
gowakeonlan aa:bb:cc:dd:ee:ff

# Send to a specific subnet broadcast address on port 7
gowakeonlan -b 192.168.1.255 -p 7 aa:bb:cc:dd:ee:ff

# Bind to a specific interface and include a 6-byte SecureON password
gowakeonlan -i en0 -P 11:22:33:44:55:66 aa-bb-cc-dd-ee-ff

# Send 3 packets to multiple devices
gowakeonlan -c 3 aa:bb:cc:dd:ee:ff 0123.4567.89ab
```

## Library Usage

### Quick Send with `Wake`

```go
package main

import (
	"log"

	"github.com/calebmatsick/gowakeonlan"
)

func main() {
	err := gowakeonlan.Wake(
		"aa:bb:cc:dd:ee:ff",
		gowakeonlan.WithBroadcastAddr("192.168.1.255"),
		gowakeonlan.WithPort(9),
		gowakeonlan.WithInterface("en0"),
		gowakeonlan.WithPassword("11:22:33:44:55:66"),
	)
	if err != nil {
		log.Fatal(err)
	}
}
```

### Construct, Marshal, and Send a `MagicPacket`

```go
pkt, err := gowakeonlan.NewFromString("aa:bb:cc:dd:ee:ff", "192.168.1.1")
if err != nil {
	log.Fatal(err)
}

raw, err := pkt.MarshalBinary()
if err != nil {
	log.Fatal(err)
}
_ = raw // 106 bytes (102-byte magic packet + 4-byte SecureON password)

if err := pkt.Send(gowakeonlan.WithBroadcastAddr("192.168.1.255")); err != nil {
	log.Fatal(err)
}
```

## Testing

```sh
go vet ./...
go test -v -race ./...
go build ./cmd/gowakeonlan
```

## License

MIT — see [LICENSE](LICENSE).
