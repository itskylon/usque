//go:build darwin || linux

package cmd

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
	"golang.org/x/text/width"
)

type statusView struct {
	columns int
	color   bool
}

func terminalStatus(out io.Writer, plain bool) (statusView, bool) {
	f, ok := out.(*os.File)
	if !ok || plain || os.Getenv("TERM") == "dumb" {
		return statusView{}, false
	}
	size, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return statusView{}, false
	}
	cols := int(size.Col)
	if cols == 0 {
		cols = 80
	}
	return statusView{cols, os.Getenv("NO_COLOR") == ""}, true
}

func (v statusView) style(code, text string) string {
	if !v.color {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

// Wrap before styling, keeping addresses together when they fit on a new line.
func statusLine(s string, limit int) (string, string) {
	cells, space := 0, -1
	for i, r := range s {
		if r == ' ' {
			space = i
		}
		switch width.LookupRune(r).Kind() {
		case width.EastAsianWide, width.EastAsianFullwidth:
			cells += 2
		default:
			cells++
		}
		if cells > limit {
			if space > 0 {
				return strings.TrimRight(s[:space], " "), strings.TrimLeft(s[space+1:], " ")
			}
			return s[:i], s[i:]
		}
	}
	return s, ""
}

func (v statusView) render(info instance) string {
	var b strings.Builder
	heading := func(name, state, code string) {
		title := fmt.Sprintf("%-14s", name)
		if v.columns < 26 {
			title = name + "\n    "
		}
		b.WriteString("  " + v.style("1;36", title) + v.style(code, "● "+state))
	}
	clean := func(value string) string {
		return strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return '�'
			}
			return r
		}, value)
	}
	row := func(label, value string) {
		if value == "" {
			return
		}
		value = clean(value)
		prefix := fmt.Sprintf("  │ %-12s", label)
		indent := 16
		if label == "" || v.columns < 36 {
			if label != "" {
				b.WriteString(v.style("2", "  │ "+label) + "\n")
			}
			prefix, indent = "  │ ", 4
		}
		for value != "" {
			line, rest := statusLine(value, max(2, v.columns-indent))
			b.WriteString(v.style("2", prefix) + line + "\n")
			prefix = "  │ " + strings.Repeat(" ", indent-4)
			value = rest
		}
	}
	mode := strings.ToUpper(clean(info.Mode))
	if strings.HasSuffix(mode, "SOCKS") {
		mode += "5"
	}
	meta := fmt.Sprintf("%s  ·  PID %d", strings.ReplaceAll(mode, "-", " "), info.PID)
	heading("Usque", "Running", "1;32")
	if v.columns >= 28+len([]rune(meta)) {
		b.WriteString("   " + meta + "\n")
	} else {
		b.WriteByte('\n')
		row("Service", meta)
	}
	if info.Port != 0 {
		row("Listen", net.JoinHostPort(info.Bind, fmt.Sprint(info.Port)))
	}
	path := info.Config
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(path, home+"/") {
		path = "~" + path[len(home):]
	}
	row("Config", path)
	row("Health", info.Health)
	row("Zero Trust", info.Session)
	if info.DNS == "" {
		return b.String()
	}

	// Running instances (including older versions) send the plain DNS summary.
	b.WriteByte('\n')
	parts := strings.Split(info.DNS, " | ")
	switch {
	case parts[0] == "active":
		heading("Gateway DNS", "Active", "1;32")
	case strings.HasPrefix(parts[0], "stale "):
		heading("Gateway DNS", "Stale", "1;33")
	case strings.HasPrefix(parts[0], "disabled "):
		heading("Gateway DNS", "Disabled", "33")
	default:
		row("Gateway DNS", info.DNS)
		return b.String()
	}
	b.WriteByte('\n')
	if _, reason, ok := strings.Cut(parts[0], " "); ok {
		row("Reason", strings.Trim(reason, "()"))
	}
	for _, part := range parts[1:] {
		switch {
		case strings.HasPrefix(part, "https://"):
			if len(part)+16 > v.columns {
				row("", part)
			} else {
				row("Endpoint", part)
			}
		case strings.HasPrefix(part, "fetched "):
			stamp := strings.TrimPrefix(part, "fetched ")
			if t, err := time.Parse(time.RFC3339, stamp); err == nil {
				stamp = t.Format("2006-01-02 15:04:05 -07:00")
			}
			row("Fetched", stamp)
		case strings.HasPrefix(part, "policy IPs ["):
			var ipv4, ipv6 []string
			for _, ip := range strings.Fields(strings.TrimSuffix(strings.TrimPrefix(part, "policy IPs ["), "]")) {
				if strings.Contains(ip, ":") {
					ipv6 = append(ipv6, ip)
				} else {
					ipv4 = append(ipv4, ip)
				}
			}
			row("IPv4", strings.Join(ipv4, "   "))
			row("IPv6", strings.Join(ipv6, "   "))
		default:
			row("Details", part)
		}
	}
	return b.String()
}
