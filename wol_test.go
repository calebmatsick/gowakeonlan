package gowakeonlan

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

func TestParseMAC(t *testing.T) {
	want := net.HardwareAddr{0x01, 0x23, 0x45, 0x67, 0x89, 0xab}

	valid := []string{
		"01:23:45:67:89:ab",
		"01:23:45:67:89:AB",
		"01-23-45-67-89-ab",
		"0123.4567.89ab",
		"0123456789ab",
		"  01:23:45:67:89:AB  ",
	}
	for _, input := range valid {
		got, err := ParseMAC(input)
		if err != nil {
			t.Errorf("ParseMAC(%q) unexpected error: %v", input, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("ParseMAC(%q) = %v, want %v", input, got, want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"01:23:45:67:89",
		"01:23:45:67:89:zz",
		"0123456789a",
		"0123456789abc",
		"01:23:45:67:89:ab:cd:ef", // EUI-64 (8 bytes)
		"01:23:45:67:89:ab:cd:ef:00:11:22:33:44:55:66:77:88:99:aa:bb", // InfiniBand (20 bytes)
	}
	for _, input := range invalid {
		_, err := ParseMAC(input)
		if !errors.Is(err, ErrInvalidMAC) {
			t.Errorf("ParseMAC(%q) error = %v, want ErrInvalidMAC", input, err)
		}
	}
}

func TestParsePassword(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []byte
	}{
		{"empty", "", nil},
		{"whitespace", "   ", nil},
		{"ipv4", "192.168.1.10", []byte{192, 168, 1, 10}},
		{"colon 4-byte", "aa:bb:cc:dd", []byte{0xaa, 0xbb, 0xcc, 0xdd}},
		{"colon 6-byte", "aa:bb:cc:dd:ee:ff", []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}},
		{"hyphen 4-byte", "AA-BB-CC-DD", []byte{0xaa, 0xbb, 0xcc, 0xdd}},
		{"hyphen 6-byte", "aa-bb-cc-dd-ee-ff", []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}},
		{"cisco dot 4-byte", "aabb.ccdd", []byte{0xaa, 0xbb, 0xcc, 0xdd}},
		{"cisco dot 6-byte", "aabb.ccdd.eeff", []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}},
		{"raw hex 4-byte", "aabbccdd", []byte{0xaa, 0xbb, 0xcc, 0xdd}},
		{"raw hex 6-byte", "AABBCCDDEEFF", []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePassword(tc.input)
			if err != nil {
				t.Fatalf("ParsePassword(%q) unexpected error: %v", tc.input, err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("ParsePassword(%q) = %x, want %x", tc.input, got, tc.want)
			}
		})
	}

	invalid := []string{
		"aa:bb:cc",             // 3 bytes
		"aa:bb:cc:dd:ee",       // 5 bytes
		"aa:bb:cc:dd:ee:ff:00", // 7 bytes
		"aa:bb-cc:dd",          // mixed separators
		"aabb.cc:dd",           // mixed dot and colon
		"aa:bb:cc:zz",          // non-hex
		"a:bb:cc:dd",           // short segment
		"aabb.ccd",             // short Cisco segment
		"999.168.1.1",          // invalid IPv4 octet
		"1.2.3.a",              // malformed IPv4
		"aabbcc",               // 3-byte raw hex
		"aabbccddee",           // 5-byte raw hex
		"aabbccddeeff00",       // 7-byte raw hex
		"aabbcczz",             // invalid raw hex
	}
	for _, input := range invalid {
		_, err := ParsePassword(input)
		if !errors.Is(err, ErrInvalidPassword) {
			t.Errorf("ParsePassword(%q) error = %v, want ErrInvalidPassword", input, err)
		}
	}
}

func TestMagicPacketMarshalAndParse(t *testing.T) {
	mac := net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}
	cases := []struct {
		name string
		pw   []byte
	}{
		{"no password", nil},
		{"4-byte password", []byte{0x11, 0x22, 0x33, 0x44}},
		{"6-byte password", []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt, err := New(mac, tc.pw)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}

			raw, err := pkt.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary() error: %v", err)
			}
			wantLen := BasePacketLen + len(tc.pw)
			if len(raw) != wantLen {
				t.Fatalf("len(raw) = %d, want %d", len(raw), wantLen)
			}
			for i := 0; i < PacketHeaderLen; i++ {
				if raw[i] != 0xFF {
					t.Fatalf("header byte %d = 0x%02x, want 0xFF", i, raw[i])
				}
			}
			for i := 0; i < MACRepetitionCount; i++ {
				start := PacketHeaderLen + i*MACLen
				if !bytes.Equal(raw[start:start+MACLen], mac) {
					t.Fatalf("MAC repetition %d = %x, want %x", i, raw[start:start+MACLen], mac)
				}
			}
			if !bytes.Equal(raw[BasePacketLen:], tc.pw) {
				t.Fatalf("password bytes = %x, want %x", raw[BasePacketLen:], tc.pw)
			}

			if !bytes.Equal(pkt.Bytes(), raw) {
				t.Fatalf("Bytes() mismatch")
			}

			var buf bytes.Buffer
			n, err := pkt.WriteTo(&buf)
			if err != nil {
				t.Fatalf("WriteTo() error: %v", err)
			}
			if n != int64(len(raw)) || !bytes.Equal(buf.Bytes(), raw) {
				t.Fatalf("WriteTo() wrote %d bytes %x, want %d bytes %x", n, buf.Bytes(), len(raw), raw)
			}

			parsed, err := ParsePacket(raw)
			if err != nil {
				t.Fatalf("ParsePacket() error: %v", err)
			}
			if !bytes.Equal(parsed.MAC, mac) {
				t.Fatalf("parsed.MAC = %x, want %x", parsed.MAC, mac)
			}
			if !bytes.Equal(parsed.Password, tc.pw) {
				t.Fatalf("parsed.Password = %x, want %x", parsed.Password, tc.pw)
			}
		})
	}
}

func TestDefensiveCopy(t *testing.T) {
	mac := net.HardwareAddr{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}
	pw := []byte{0xaa, 0xbb, 0xcc, 0xdd}

	pkt, err := New(mac, pw)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	mac[0] = 0xFF
	pw[0] = 0x00

	if pkt.MAC[0] != 0x01 {
		t.Fatalf("MAC was mutated via caller slice: got 0x%02x", pkt.MAC[0])
	}
	if pkt.Password[0] != 0xaa {
		t.Fatalf("Password was mutated via caller slice: got 0x%02x", pkt.Password[0])
	}
}

func TestParsePacketInvalid(t *testing.T) {
	validPkt, err := NewFromString("01:23:45:67:89:ab", "")
	if err != nil {
		t.Fatalf("NewFromString() error: %v", err)
	}
	validBytes := validPkt.Bytes()

	// Wrong length.
	if _, err := ParsePacket(validBytes[:50]); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("short packet error = %v, want ErrInvalidPacket", err)
	}
	if _, err := ParsePacket(append(bytes.Clone(validBytes), 0x01, 0x02, 0x03)); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("105-byte packet error = %v, want ErrInvalidPacket", err)
	}

	// Bad sync header.
	badHeader := bytes.Clone(validBytes)
	badHeader[3] = 0x00
	if _, err := ParsePacket(badHeader); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("bad header error = %v, want ErrInvalidPacket", err)
	}

	// Mismatched MAC repetition.
	badRep := bytes.Clone(validBytes)
	badRep[PacketHeaderLen+5*MACLen] ^= 0xFF
	if _, err := ParsePacket(badRep); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("bad repetition error = %v, want ErrInvalidPacket", err)
	}
}

func TestZeroValueAndNilMarshal(t *testing.T) {
	var zero MagicPacket
	if _, err := zero.MarshalBinary(); !errors.Is(err, ErrInvalidMAC) {
		t.Errorf("zero MagicPacket.MarshalBinary() error = %v, want ErrInvalidMAC", err)
	}
	if zero.Bytes() != nil {
		t.Errorf("zero MagicPacket.Bytes() = %v, want nil", zero.Bytes())
	}

	var nilPkt *MagicPacket
	if _, err := nilPkt.MarshalBinary(); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("nil MagicPacket.MarshalBinary() error = %v, want ErrInvalidPacket", err)
	}
	if err := nilPkt.Send(); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("nil MagicPacket.Send() error = %v, want ErrInvalidPacket", err)
	}
}

func TestSendAndWakeLoopback(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP() error: %v", err)
	}
	defer conn.Close()

	port := conn.LocalAddr().(*net.UDPAddr).Port
	macStr := "aa:bb:cc:dd:ee:ff"
	wantMAC, _ := ParseMAC(macStr)

	tests := []struct {
		name string
		send func() error
		want []byte
	}{
		{
			name: "Wake without password",
			send: func() error {
				return Wake(macStr, WithBroadcastAddr("127.0.0.1"), WithPort(port))
			},
			want: nil,
		},
		{
			name: "Wake with 4-byte password",
			send: func() error {
				return Wake(macStr, WithBroadcastAddr("127.0.0.1"), WithPort(port), WithPassword("192.168.1.42"))
			},
			want: []byte{192, 168, 1, 42},
		},
		{
			name: "Send with 6-byte password bytes",
			send: func() error {
				pkt, err := New(wantMAC, nil)
				if err != nil {
					return err
				}
				return pkt.Send(
					WithBroadcastAddr("127.0.0.1"),
					WithPort(port),
					WithPasswordBytes([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}),
				)
			},
			want: []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66},
		},
	}

	buf := make([]byte, 256)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.send(); err != nil {
				t.Fatalf("send error: %v", err)
			}
			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("SetReadDeadline error: %v", err)
			}
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("ReadFromUDP error: %v", err)
			}
			parsed, err := ParsePacket(buf[:n])
			if err != nil {
				t.Fatalf("ParsePacket() error: %v", err)
			}
			if !bytes.Equal(parsed.MAC, wantMAC) {
				t.Fatalf("received MAC = %v, want %v", parsed.MAC, wantMAC)
			}
			if !bytes.Equal(parsed.Password, tc.want) {
				t.Fatalf("received password = %x, want %x", parsed.Password, tc.want)
			}
		})
	}
}

func TestSendValidationErrors(t *testing.T) {
	mac := "01:23:45:67:89:ab"

	if err := Wake(mac, WithBroadcastAddr("127.0.0.1"), WithPort(0)); !errors.Is(err, ErrInvalidPort) {
		t.Errorf("port 0 error = %v, want ErrInvalidPort", err)
	}
	if err := Wake(mac, WithBroadcastAddr("127.0.0.1"), WithPort(65536)); !errors.Is(err, ErrInvalidPort) {
		t.Errorf("port 65536 error = %v, want ErrInvalidPort", err)
	}
	if err := Wake(mac, WithBroadcastAddr("   "), WithPort(9)); !errors.Is(err, ErrInvalidBroadcastAddr) {
		t.Errorf("empty broadcast error = %v, want ErrInvalidBroadcastAddr", err)
	}
	if err := Wake(mac, WithBroadcastAddr("127.0.0.1"), WithPort(9), WithInterface("nonexistent_wol_iface0")); err == nil {
		t.Errorf("expected error for nonexistent interface, got nil")
	}
}

func TestInterfaceBroadcastAddr(t *testing.T) {
	if _, err := InterfaceBroadcastAddr("nonexistent_wol_iface0"); err == nil {
		t.Fatalf("expected error for nonexistent interface, got nil")
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("net.Interfaces() unavailable: %v", err)
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		hasIPv4 := false
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				hasIPv4 = true
				break
			}
		}
		if !hasIPv4 {
			continue
		}
		bcast, err := InterfaceBroadcastAddr(iface.Name)
		if err != nil {
			t.Errorf("InterfaceBroadcastAddr(%q) unexpected error: %v", iface.Name, err)
			continue
		}
		if bcast.To4() == nil {
			t.Errorf("InterfaceBroadcastAddr(%q) = %v, want IPv4 address", iface.Name, bcast)
		}
		return
	}
	t.Skip("no interface with IPv4 address found")
}
