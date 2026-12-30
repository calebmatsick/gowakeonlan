package main

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/calebmatsick/gowakeonlan"
)

func TestRunVersion(t *testing.T) {
	for _, flag := range []string{"-version", "-v"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{flag}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run([%q]) code = %d, want 0 (stderr: %s)", flag, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "gowakeonlan ") {
			t.Fatalf("run([%q]) stdout = %q, want version string", flag, stdout.String())
		}
	}
}

func TestRunMissingMAC(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("run(nil) code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Fatalf("run(nil) stderr = %q, want usage text", stderr.String())
	}
}

func TestRunValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"invalid count", []string{"-c", "0", "aa:bb:cc:dd:ee:ff"}},
		{"invalid port", []string{"-p", "70000", "aa:bb:cc:dd:ee:ff"}},
		{"invalid MAC", []string{"not-a-mac"}},
		{"invalid password", []string{"-P", "aa:bb:cc", "aa:bb:cc:dd:ee:ff"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code == 0 {
				t.Fatalf("run(%v) code = 0, want non-zero", tc.args)
			}
			if stderr.Len() == 0 {
				t.Fatalf("run(%v) expected error message on stderr", tc.args)
			}
		})
	}
}

func TestRunLoopbackDelivery(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP() error: %v", err)
	}
	defer conn.Close()

	portStr := strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)
	var stdout, stderr bytes.Buffer

	args := []string{
		"-b", "127.0.0.1",
		"-p", portStr,
		"-P", "aa:bb:cc:dd",
		"-c", "2",
		"01:23:45:67:89:ab",
		"aa-bb-cc-dd-ee-ff",
	}
	code := run(args, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run(%v) code = %d, want 0 (stderr: %s)", args, code, stderr.String())
	}

	wantMACs := []string{
		"01:23:45:67:89:ab",
		"01:23:45:67:89:ab",
		"aa:bb:cc:dd:ee:ff",
		"aa:bb:cc:dd:ee:ff",
	}
	wantPW := []byte{0xaa, 0xbb, 0xcc, 0xdd}

	buf := make([]byte, 256)
	for i, wantMAC := range wantMACs {
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline error: %v", err)
		}
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("packet %d ReadFromUDP error: %v", i, err)
		}
		pkt, err := gowakeonlan.ParsePacket(buf[:n])
		if err != nil {
			t.Fatalf("packet %d ParsePacket error: %v", i, err)
		}
		if pkt.MAC.String() != wantMAC {
			t.Fatalf("packet %d MAC = %s, want %s", i, pkt.MAC, wantMAC)
		}
		if !bytes.Equal(pkt.Password, wantPW) {
			t.Fatalf("packet %d password = %x, want %x", i, pkt.Password, wantPW)
		}
	}

	if !strings.Contains(stdout.String(), "Sent 2 magic packets to 01:23:45:67:89:ab") {
		t.Errorf("unexpected stdout: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Sent 2 magic packets to aa:bb:cc:dd:ee:ff") {
		t.Errorf("unexpected stdout: %q", stdout.String())
	}
}
