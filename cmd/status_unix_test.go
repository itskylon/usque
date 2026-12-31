//go:build darwin || linux

package cmd

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStatusViewWidths(t *testing.T) {
	t.Setenv("HOME", "/Users/test")
	const endpoint = "https://0123456789abcdef0123456789abcdef.cloudflare-gateway.com/dns-query"
	info := instance{
		PID: 12345, Mode: "socks", Bind: "127.0.0.1", Port: 11088, Config: "/Users/test/.config/usque/config.json",
		DNS: "active | " + endpoint + " | fetched 2026-12-31T16:37:49+08:00 | policy IPs [162.159.36.1 162.159.46.1 2606:4700:4700::1111 2606:4700:4700::1001]",
	}
	for _, cols := range []int{24, 44, 47, 80, 120} {
		got := statusView{columns: cols}.render(info)
		for _, line := range strings.Split(got, "\n") {
			if utf8.RuneCountInString(line) > cols || strings.HasSuffix(line, " ") {
				t.Errorf("unexpected line at width %d: %q", cols, line)
			}
		}
		if strings.Contains(got, "\033") || !strings.Contains(strings.ReplaceAll(got, "\n  │ ", ""), endpoint) {
			t.Errorf("bad uncolored output at %d: %s", cols, got)
		}
		if cols >= 44 {
			for _, want := range []string{"● Running", "SOCKS5", "PID 12345", "127.0.0.1:11088", "~/.config/usque/config.json", "● Active", "2026-12-31 16:37:49 +08:00", "IPv4", "IPv6", "2606:4700:4700::1001"} {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q at %d: %s", want, cols, got)
				}
			}
		}
	}
}

func TestStatusViewPolicyStates(t *testing.T) {
	view := statusView{columns: 110, color: true}
	for _, tc := range []struct {
		dns, state, detail string
	}{
		{"active | https://example.com/dns-query", "\033[1;32m● Active", "https://example.com/dns-query"},
		{"stale (refresh failed 2026-12-31T15:00:00Z, using last verified policy) | https://example.com/dns-query", "\033[1;33m● Stale", "using last verified policy"},
		{"disabled (explicit DNS override)", "● Disabled", "explicit DNS override"},
		{"future status | more", "Gateway DNS", "future status | more"},
	} {
		got := view.render(instance{DNS: tc.dns})
		if !strings.Contains(got, tc.state) || !strings.Contains(got, tc.detail) {
			t.Errorf("unexpected policy: %q", got)
		}
	}
}

func TestStatusOptionalFields(t *testing.T) {
	got := statusView{columns: 80}.render(instance{
		Mode: "l4-socks", Port: 1080, Bind: "::1", Config: "/tmp/中文\033[2J\nfile",
		Health: "healthy (2/2 reachable)", Session: "authentication unverified; auto_reauth=true",
	})
	for _, want := range []string{"L4 SOCKS5", "[::1]:1080", "中文", "healthy (2/2 reachable)", "authentication unverified; auto_reauth=true"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q: %q", want, got)
		}
	}
	if strings.Contains(got, "Gateway DNS") || strings.Contains(got, "\033") || strings.Contains(got, "\nfile") {
		t.Fatalf("unexpected output: %q", got)
	}
	if line, rest := statusLine("路径名称", 6); line != "路径名" || rest != "称" {
		t.Errorf("wide text split at wrong location: %q / %q", line, rest)
	}
}
