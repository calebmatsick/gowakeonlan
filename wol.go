// Package gowakeonlan builds, parses, and transmits Wake-on-LAN magic packets
// over UDP, with optional 4- or 6-byte SecureON password support.
package gowakeonlan

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	// DefaultBroadcastAddr is the default IPv4 limited broadcast address.
	DefaultBroadcastAddr = "255.255.255.255"
	// DefaultPort is the standard Wake-on-LAN UDP port (discard protocol).
	DefaultPort = 9
	// PacketHeaderLen is the length of the 0xFF synchronization header.
	PacketHeaderLen = 6
	// MACLen is the length of an Ethernet MAC address in bytes.
	MACLen = 6
	// MACRepetitionCount is the number of times the target MAC is repeated.
	MACRepetitionCount = 16
	// BasePacketLen is the length of a magic packet without a SecureON password (102 bytes).
	BasePacketLen = PacketHeaderLen + MACLen*MACRepetitionCount
)

var (
	// ErrInvalidMAC indicates a malformed or non-6-byte MAC address.
	ErrInvalidMAC = errors.New("gowakeonlan: invalid MAC address")
	// ErrInvalidPassword indicates a malformed SecureON password or invalid byte length.
	ErrInvalidPassword = errors.New("gowakeonlan: invalid SecureON password")
	// ErrInvalidPort indicates a UDP port outside the range 1..65535.
	ErrInvalidPort = errors.New("gowakeonlan: invalid port")
	// ErrInvalidBroadcastAddr indicates an empty or invalid broadcast address.
	ErrInvalidBroadcastAddr = errors.New("gowakeonlan: invalid broadcast address")
	// ErrInvalidPacket indicates a malformed Wake-on-LAN magic packet.
	ErrInvalidPacket = errors.New("gowakeonlan: invalid magic packet")
	// ErrNoInterfaceAddr indicates the selected interface has no usable address for the destination family.
	ErrNoInterfaceAddr = errors.New("gowakeonlan: no usable address on interface")
)

// MagicPacket represents a Wake-on-LAN magic packet with an optional 4- or
// 6-byte SecureON password.
type MagicPacket struct {
	MAC      net.HardwareAddr
	Password []byte
}

// Option configures Wake-on-LAN transmission behavior.
type Option func(*options)

type options struct {
	broadcastAddr string
	port          int
	ifaceName     string
	passwordSet   bool
	passwordIsStr bool
	passwordStr   string
	passwordBytes []byte
}

func defaultOptions() options {
	return options{
		broadcastAddr: DefaultBroadcastAddr,
		port:          DefaultPort,
	}
}

// WithBroadcastAddr sets the destination broadcast IP address or hostname.
func WithBroadcastAddr(addr string) Option {
	return func(o *options) {
		o.broadcastAddr = addr
	}
}

// WithPort sets the destination UDP port (1..65535, typically 7 or 9).
func WithPort(port int) Option {
	return func(o *options) {
		o.port = port
	}
}

// WithInterface binds outgoing UDP packets to a local IP on the named network interface.
func WithInterface(name string) Option {
	return func(o *options) {
		o.ifaceName = name
	}
}

// WithPassword sets an optional 4- or 6-byte SecureON password from string format.
// An empty string clears any password on the packet being sent.
func WithPassword(password string) Option {
	return func(o *options) {
		o.passwordSet = true
		o.passwordIsStr = true
		o.passwordStr = password
		o.passwordBytes = nil
	}
}

// WithPasswordBytes sets an optional 4- or 6-byte SecureON password from raw bytes.
// An empty slice clears any password on the packet being sent.
func WithPasswordBytes(password []byte) Option {
	copied := append([]byte(nil), password...)
	return func(o *options) {
		o.passwordSet = true
		o.passwordIsStr = false
		o.passwordStr = ""
		o.passwordBytes = copied
	}
}

// ParseMAC parses a 6-byte Ethernet MAC address in standard formats
// (colon, hyphen, Cisco dot-grouped) or as a raw 12-character hex string.
func ParseMAC(s string) (net.HardwareAddr, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("%w: empty value", ErrInvalidMAC)
	}

	if len(s) == MACLen*2 && !strings.ContainsAny(s, ":-.") {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidMAC, err)
		}
		return net.HardwareAddr(b), nil
	}

	hw, err := net.ParseMAC(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMAC, err)
	}
	if len(hw) != MACLen {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidMAC, MACLen, len(hw))
	}
	return hw, nil
}

// ParsePassword parses an optional 4- or 6-byte SecureON password.
//
// Supported formats:
//   - Empty string (returns nil, nil)
//   - Dotted-quad IPv4 (4 bytes, e.g. "192.168.1.1")
//   - Colon- or hyphen-separated hex (4 or 6 bytes, e.g. "aa:bb:cc:dd" or "aa-bb-cc-dd-ee-ff")
//   - Cisco dot-grouped hex (4 or 6 bytes, e.g. "aabb.ccdd" or "aabb.ccdd.eeff")
//   - Raw hex string (8 or 12 hex characters, e.g. "aabbccdd" or "aabbccddeeff")
func ParsePassword(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}

	hasDot := strings.Contains(s, ".")
	hasColon := strings.Contains(s, ":")
	hasHyphen := strings.Contains(s, "-")

	if hasDot {
		if hasColon || hasHyphen {
			return nil, fmt.Errorf("%w: mixed separators in %q", ErrInvalidPassword, s)
		}
		if strings.Count(s, ".") == 3 {
			ip := net.ParseIP(s).To4()
			if ip == nil {
				return nil, fmt.Errorf("%w: invalid IPv4 password %q", ErrInvalidPassword, s)
			}
			out := make([]byte, 4)
			copy(out, ip)
			return out, nil
		}
		return parseGroupedHex(s, ".", 4, 2, 3)
	}

	if hasColon && hasHyphen {
		return nil, fmt.Errorf("%w: mixed separators in %q", ErrInvalidPassword, s)
	}
	if hasColon {
		return parseGroupedHex(s, ":", 2, 4, 6)
	}
	if hasHyphen {
		return parseGroupedHex(s, "-", 2, 4, 6)
	}

	if len(s) != 8 && len(s) != 12 {
		return nil, fmt.Errorf("%w: expected 4 or 6 bytes (8 or 12 hex chars), got %d chars", ErrInvalidPassword, len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPassword, err)
	}
	return b, nil
}

func parseGroupedHex(s, sep string, groupLen, minGroups, maxGroups int) ([]byte, error) {
	parts := strings.Split(s, sep)
	if len(parts) != minGroups && len(parts) != maxGroups {
		return nil, fmt.Errorf("%w: unexpected group count in %q", ErrInvalidPassword, s)
	}
	out := make([]byte, 0, len(parts)*groupLen/2)
	for _, part := range parts {
		if len(part) != groupLen {
			return nil, fmt.Errorf("%w: invalid segment %q in %q", ErrInvalidPassword, part, s)
		}
		b, err := hex.DecodeString(part)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPassword, err)
		}
		out = append(out, b...)
	}
	return out, nil
}

func isValidPasswordLen(n int) bool {
	return n == 0 || n == 4 || n == 6
}

// New constructs a MagicPacket from a 6-byte MAC address and an optional
// 4- or 6-byte SecureON password. Input slices are defensively copied.
func New(mac net.HardwareAddr, password []byte) (*MagicPacket, error) {
	if len(mac) != MACLen {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidMAC, MACLen, len(mac))
	}
	if !isValidPasswordLen(len(password)) {
		return nil, fmt.Errorf("%w: expected 0, 4, or 6 bytes, got %d", ErrInvalidPassword, len(password))
	}

	macCopy := make(net.HardwareAddr, MACLen)
	copy(macCopy, mac)

	var pwCopy []byte
	if len(password) > 0 {
		pwCopy = make([]byte, len(password))
		copy(pwCopy, password)
	}

	return &MagicPacket{
		MAC:      macCopy,
		Password: pwCopy,
	}, nil
}

// NewFromString parses the MAC address and optional SecureON password strings
// and returns a validated MagicPacket.
func NewFromString(mac string, password string) (*MagicPacket, error) {
	hw, err := ParseMAC(mac)
	if err != nil {
		return nil, err
	}
	pw, err := ParsePassword(password)
	if err != nil {
		return nil, err
	}
	return New(hw, pw)
}

// ParsePacket decodes and validates a raw Wake-on-LAN magic packet
// (102 bytes, or 106/108 bytes with a SecureON password).
func ParsePacket(data []byte) (*MagicPacket, error) {
	n := len(data)
	if n != BasePacketLen && n != BasePacketLen+4 && n != BasePacketLen+6 {
		return nil, fmt.Errorf("%w: unexpected length %d", ErrInvalidPacket, n)
	}

	for i := 0; i < PacketHeaderLen; i++ {
		if data[i] != 0xFF {
			return nil, fmt.Errorf("%w: invalid sync header at byte %d", ErrInvalidPacket, i)
		}
	}

	mac := data[PacketHeaderLen : PacketHeaderLen+MACLen]
	for i := 1; i < MACRepetitionCount; i++ {
		start := PacketHeaderLen + i*MACLen
		if !bytes.Equal(data[start:start+MACLen], mac) {
			return nil, fmt.Errorf("%w: MAC repetition mismatch at index %d", ErrInvalidPacket, i)
		}
	}

	var pw []byte
	if n > BasePacketLen {
		pw = data[BasePacketLen:]
	}
	return New(mac, pw)
}

// MarshalBinary encodes the MagicPacket into its wire format:
// 6 bytes of 0xFF, 16 repetitions of the 6-byte MAC, and the optional
// 4- or 6-byte SecureON password.
func (p *MagicPacket) MarshalBinary() ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil packet", ErrInvalidPacket)
	}
	if len(p.MAC) != MACLen {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidMAC, MACLen, len(p.MAC))
	}
	if !isValidPasswordLen(len(p.Password)) {
		return nil, fmt.Errorf("%w: expected 0, 4, or 6 bytes, got %d", ErrInvalidPassword, len(p.Password))
	}

	buf := make([]byte, BasePacketLen+len(p.Password))
	for i := 0; i < PacketHeaderLen; i++ {
		buf[i] = 0xFF
	}
	for i := 0; i < MACRepetitionCount; i++ {
		start := PacketHeaderLen + i*MACLen
		copy(buf[start:start+MACLen], p.MAC)
	}
	if len(p.Password) > 0 {
		copy(buf[BasePacketLen:], p.Password)
	}
	return buf, nil
}

// Bytes returns the encoded magic packet bytes, or nil if the packet is invalid.
func (p *MagicPacket) Bytes() []byte {
	b, err := p.MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}

// WriteTo encodes the magic packet and writes it to w.
func (p *MagicPacket) WriteTo(w io.Writer) (int64, error) {
	b, err := p.MarshalBinary()
	if err != nil {
		return 0, err
	}
	n, err := w.Write(b)
	return int64(n), err
}

// InterfaceBroadcastAddr computes the directed IPv4 broadcast address for the
// named network interface, preferring non-loopback IPv4 addresses.
func InterfaceBroadcastAddr(ifaceName string) (net.IP, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}

	var loopbackFallback net.IP
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}
		mask := ipNet.Mask
		ones, bits := mask.Size()
		if bits == 128 && ones >= 96 {
			mask = mask[12:]
		} else if bits != 32 {
			continue
		}

		bcast := make(net.IP, net.IPv4len)
		for i := 0; i < net.IPv4len; i++ {
			bcast[i] = ip4[i] | ^mask[i]
		}
		if !ip4.IsLoopback() {
			return bcast, nil
		}
		if loopbackFallback == nil {
			loopbackFallback = bcast
		}
	}

	if loopbackFallback != nil {
		return loopbackFallback, nil
	}
	return nil, fmt.Errorf("%w: no IPv4 address on %q", ErrNoInterfaceAddr, ifaceName)
}

func interfaceLocalIP(ifaceName string, wantIPv4 bool, allowLoopback bool) (net.IP, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}

	var loopbackFallback net.IP
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}

		if wantIPv4 {
			ip4 := ip.To4()
			if ip4 == nil {
				continue
			}
			ip = ip4
		} else {
			if ip.To4() != nil || ip.To16() == nil {
				continue
			}
		}

		if !ip.IsLoopback() {
			return ip, nil
		}
		if allowLoopback && loopbackFallback == nil {
			loopbackFallback = ip
		}
	}

	if loopbackFallback != nil {
		return loopbackFallback, nil
	}

	family := "IPv6"
	if wantIPv4 {
		family = "IPv4"
	}
	return nil, fmt.Errorf("%w: no %s address on %q", ErrNoInterfaceAddr, family, ifaceName)
}

// Send marshals and transmits the MagicPacket over UDP using the provided options.
func (p *MagicPacket) Send(opts ...Option) error {
	if p == nil {
		return fmt.Errorf("%w: nil packet", ErrInvalidPacket)
	}

	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	pw := p.Password
	if cfg.passwordSet {
		var err error
		if cfg.passwordIsStr {
			pw, err = ParsePassword(cfg.passwordStr)
		} else {
			pw = cfg.passwordBytes
		}
		if err != nil {
			return err
		}
	}

	pkt, err := New(p.MAC, pw)
	if err != nil {
		return err
	}
	payload, err := pkt.MarshalBinary()
	if err != nil {
		return err
	}

	if cfg.port < 1 || cfg.port > 65535 {
		return fmt.Errorf("%w: %d (must be 1..65535)", ErrInvalidPort, cfg.port)
	}
	bcast := strings.TrimSpace(cfg.broadcastAddr)
	if bcast == "" {
		return fmt.Errorf("%w: empty address", ErrInvalidBroadcastAddr)
	}

	remoteAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(bcast, strconv.Itoa(cfg.port)))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBroadcastAddr, err)
	}

	network := "udp6"
	wantIPv4 := false
	if remoteAddr.IP != nil && remoteAddr.IP.To4() != nil {
		network = "udp4"
		wantIPv4 = true
	}

	var localAddr *net.UDPAddr
	if cfg.ifaceName != "" {
		localIP, err := interfaceLocalIP(cfg.ifaceName, wantIPv4, remoteAddr.IP != nil && remoteAddr.IP.IsLoopback())
		if err != nil {
			return err
		}
		localAddr = &net.UDPAddr{IP: localIP, Port: 0}
	}

	conn, err := net.DialUDP(network, localAddr, remoteAddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	n, err := conn.Write(payload)
	if err != nil {
		return err
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	return nil
}

// Wake parses mac and sends a Wake-on-LAN magic packet over UDP using opts.
func Wake(mac string, opts ...Option) error {
	hw, err := ParseMAC(mac)
	if err != nil {
		return err
	}
	pkt, err := New(hw, nil)
	if err != nil {
		return err
	}
	return pkt.Send(opts...)
}
