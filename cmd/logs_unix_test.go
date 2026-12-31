//go:build darwin || linux

package cmd

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLogDisplay(t *testing.T) {
	var b bytes.Buffer
	d := logDisplay{out: &b, pretty: true, view: statusView{columns: 44}}
	for _, s := range []string{
		"2026/12/31 14:52:38 +08 Zero Trust DNS: Cloudflare Gateway (DoH over WARP, 4 policy addresses)",
		"2026/12/31 14:52:38 +08 Connected to MASQUE server",
		"2026/12/31 14:52:39 +08 Connected to MASQUE server",
		"2026/12/31 14:52:40 +08 Connected to MASQUE server",
		"SOCKS health: healthy (2/2 reachable, consecutive failures 0/3)",
		"Zero Trust: session expired",
	} {
		d.line(s)
	}
	d.flush()
	for _, want := range []string{"14:52:38", "DNS", "WARP", "repeated 2 more", "HEALTH", "✗ AUTH"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("missing %q: %s", want, b.String())
		}
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if utf8.RuneCountInString(line) > 44 {
			t.Fatalf("too wide: %q", line)
		}
	}
	b.Reset()
	d.view.color = true
	d.line("DNS refresh failed")
	if !strings.Contains(b.String(), "\x1b[31m") {
		t.Fatal("missing error color")
	}
}

func TestWarpLogSeverity(t *testing.T) {
	for _, tc := range []struct{ message, marker string }{
		{"Tunnel idle. Waiting for outbound activity before reconnecting...", "\x1b[34m● WARP"},
		{"Detected outbound activity (60 bytes). Reconnecting...", "\x1b[34m● WARP"},
		{"Tunnel connection lost: EOF. Reconnecting...", "\x1b[33m▲ WARP"},
		{"Failed to connect tunnel: timeout", "\x1b[31m✗ WARP"},
		{"Connected to MASQUE server", "\x1b[32m● WARP"},
	} {
		var out bytes.Buffer
		d := logDisplay{out: &out, pretty: true, warp: true, view: statusView{columns: 120, color: true}}
		d.line("2026/12/31 18:21:31 +08 " + tc.message)
		if !strings.Contains(out.String(), tc.marker) {
			t.Errorf("expected %q in %q", tc.marker, out.String())
		}
	}
}

func TestLogFilters(t *testing.T) {
	for _, tc := range []struct {
		dns, warp, fail bool
		want            string
	}{
		{true, false, true, "DNS failed\n"},
		{false, true, false, "Tunnel idle\nMASQUE failed\n"},
		{true, true, false, "DNS failed\nTunnel idle\nMASQUE failed\n"},
		{false, false, true, "DNS failed\nMASQUE failed\n"},
	} {
		var b bytes.Buffer
		d := logDisplay{out: &b, dns: tc.dns, warp: tc.warp, errorsOnly: tc.fail}
		for _, s := range []string{"DNS failed", "Tunnel idle", "MASQUE failed", "SOCKS health: healthy (2/2 reachable, consecutive failures 0/3)"} {
			d.line(s)
		}
		if b.String() != tc.want {
			t.Errorf("got %q want %q", b.String(), tc.want)
		}
	}
}

func TestMaskLog(t *testing.T) {
	for _, x := range []string{"Authorization: Bearer secretValue", "https://name:secretValue@host/path", "https://host/?token=secretValue&ok=1", "eyJxxxx.secretValue.abc", "secretValue.cloudflare-gateway.com", `{"private_key":"secretValue"}`, "Cookie: secretValue"} {
		if strings.Contains(maskLog(x), "secretValue") {
			t.Errorf("not masked: %s", x)
		}
	}
}

// Exercise real dup2 without changing the test runner's stdout/stderr.
func TestLogRotation(t *testing.T) {
	if os.Getenv("USQUE_ROTATE_TEST") == "1" {
		w := backgroundLog{path: os.Getenv("USQUE_ROTATE_PATH"), limit: 8}
		for i := 0; i < 6; i++ {
			if _, err := fmt.Fprintf(&w, "log-%d\n", i); err != nil {
				os.Exit(1)
			}
		}
		_, _ = fmt.Fprintln(os.Stdout, "stdout")
		os.Exit(0)
	}
	path := filepath.Join(t.TempDir(), "socks.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	c := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLogRotation$")
	c.Stdout, c.Stderr = f, f
	c.Env = append(os.Environ(), "USQUE_ROTATE_TEST=1", "USQUE_ROTATE_PATH="+path)
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	for suffix, want := range map[string]string{"": "log-5\nstdout\n", ".1": "log-4\n", ".2": "log-3\n", ".3": "log-2\n"} {
		data, err := os.ReadFile(path + suffix)
		if err != nil || string(data) != want {
			t.Fatalf("%s got %q, %v", suffix, data, err)
		}
	}
	if _, err := os.Stat(path + ".4"); !os.IsNotExist(err) {
		t.Fatal("unexpected fourth backup")
	}
}

func TestLocalBrokenPipe(t *testing.T) {
	const local = "SOCKS TCP handle from 127.0.0.1:62292 failed: write tcp 127.0.0.1:11088->127.0.0.1:62292: write: broken pipe"
	const ipv6 = "SOCKS TCP handle from [::1]:62293 failed: write tcp [::1]:11088->[::1]:62293: write: broken pipe"
	var out bytes.Buffer
	d := logDisplay{out: &out, pretty: true, view: statusView{columns: 100}}
	d.line(local)
	d.line(ipv6)
	d.flush()
	if !strings.Contains(out.String(), "● SOCKS5") || !strings.Contains(out.String(), "repeated 1 more") || strings.Contains(out.String(), "✗") {
		t.Fatalf("unexpected display: %q", out.String())
	}
	out.Reset()
	d = logDisplay{out: &out, errorsOnly: true}
	d.line(local)
	d.line(ipv6)
	for _, line := range []string{
		strings.Replace(local, "->127.0.0.1", "->192.0.2.1", 1),
		strings.ReplaceAll(local, "127.0.0.1", "192.0.2.1"),
		"SOCKS TCP handle from 127.0.0.1:62292 failed: querying Gateway DNS: context deadline exceeded",
		"Gateway DNS: write: broken pipe",
	} {
		d.line(line)
		if out.String() != line+"\n" {
			t.Fatalf("error filter: %q", out.String())
		}
		out.Reset()
	}
	d.errorsOnly = false
	d.line(local)
	if out.String() != local+"\n" {
		t.Fatal("raw output lost the original message")
	}
}
