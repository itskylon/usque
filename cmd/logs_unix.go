//go:build darwin || linux

package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
)

var (
	logStamp   = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/[0-9]{2} ([0-9:]{8}) \S+ (.*)$`)
	logSecrets = regexp.MustCompile(`(?i)(\b(?:authorization|(?:access[_-]?|refresh[_-]?)?token|jwt|password|passwd|private[_-]?key|licen[cs]e[_-]?key|auth[_-]?key|cookie|secret|api[_-]?key)["']?\s*[:=]\s*|\bbearer\s+)[^&\r\n]+`)
	logURLUser = regexp.MustCompile(`(://)[^/@\s]+@`)
	logJWT     = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	logTenant  = regexp.MustCompile(`(?i)[a-z0-9-]+\.cloudflare-gateway\.com\b`)
)

func maskLog(s string) string {
	s = logSecrets.ReplaceAllString(s, "${1}[redacted]")
	s = logURLUser.ReplaceAllString(s, "${1}[redacted]@")
	s = logJWT.ReplaceAllString(s, "[redacted]")
	return logTenant.ReplaceAllString(s, "***.cloudflare-gateway.com")
}

// Only downgrade a failed reply to the same loopback SOCKS client.
// A broken pipe writing to an upstream or a Gateway is still an error.
func localSOCKSDisconnect(message string) bool {
	s, ok := strings.CutPrefix(message, "SOCKS TCP handle from ")
	if !ok {
		return false
	}
	peer, write, ok := strings.Cut(s, " failed: write tcp ")
	if !ok || !strings.HasSuffix(write, "->"+peer+": write: broken pipe") {
		return false
	}
	addr, err := netip.ParseAddrPort(peer)
	return err == nil && addr.Addr().Unmap().IsLoopback()
}

func logKind(message string) (string, bool) {
	s := strings.ToLower(message)
	has := func(words ...string) bool {
		for _, word := range words {
			if strings.Contains(s, word) {
				return true
			}
		}
		return false
	}
	failed := has("broken pipe", "deadline exceeded", "failed", "failure:", "error", "timed out", "timeout", "denied", "expired", "unreachable", "refused", "panic:", "fatal", "cannot ", "reset by peer")
	switch {
	case localSOCKSDisconnect(message):
		return "SOCKS5", false
	case has("dns", "resolved", "resolver", "doh over"):
		return "DNS", failed
	case has("health:"):
		return "HEALTH", failed
	case has("zero trust", "auth", "access challenge"):
		return "AUTH", failed
	case has("warp", "tunnel", "masque", "reconnect", "quic"):
		return "WARP", failed
	case has("socks"):
		return "SOCKS5", failed
	default:
		return "USQUE", failed
	}
}

type logDisplay struct {
	out                           io.Writer
	view                          statusView
	pretty, errorsOnly, dns, warp bool
	last                          string
	repeats                       int
}

func (d *logDisplay) flush() {
	if d.repeats > 0 {
		_, _ = fmt.Fprintln(d.out, d.view.style("2", fmt.Sprintf("  ↳ repeated %d more", d.repeats)))
		d.repeats = 0
	}
}

func (d *logDisplay) line(raw string) {
	raw = maskLog(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\t' {
			return '�'
		}
		return r
	}, raw))
	stamp, message := "--:--:--", raw
	if match := logStamp.FindStringSubmatch(raw); match != nil {
		stamp, message = match[1], match[2]
	}
	kind, failed := logKind(message)
	matched := d.warp && kind == "WARP" || d.dns && kind == "DNS"
	if (d.errorsOnly && !failed) || ((d.warp || d.dns) && !matched) {
		return
	}
	if !d.pretty {
		_, _ = fmt.Fprintln(d.out, raw)
		return
	}
	if kind == "SOCKS5" && !failed && strings.HasSuffix(message, "write: broken pipe") {
		message = "SOCKS client closed before reply (broken pipe)"
	}
	if message == d.last && message != "" {
		d.repeats++
		if d.repeats == 10 {
			d.flush()
		}
		return
	}
	d.flush()
	d.last = message
	code, icon := "36", "●"
	lower := strings.ToLower(message)
	switch {
	case failed:
		code, icon = "31", "✗"
	case strings.HasPrefix(lower, "tunnel idle. waiting for outbound activity"), strings.HasPrefix(lower, "detected outbound activity ("):
		// Normal on-demand startup also uses the word "reconnecting".
		code = "34"
	case strings.Contains(lower, "reconnect"), strings.Contains(lower, "partial"), strings.Contains(lower, "warning"):
		code, icon = "33", "▲"
	case strings.HasPrefix(lower, "connected"), strings.Contains(lower, "healthy ("), strings.Contains(lower, "listening"), strings.Contains(lower, "cloudflare gateway"):
		code = "32"
	}
	prefix := d.view.style("2", stamp) + "  " + d.view.style(code, icon+" "+kind) + strings.Repeat(" ", 8-len(kind))
	indent := 20
	for _, redundant := range []string{"Zero Trust DNS: ", "SOCKS health: ", "Zero Trust: "} {
		message = strings.TrimPrefix(message, redundant)
	}
	if d.view.columns < 54 {
		_, _ = fmt.Fprintln(d.out, strings.TrimSpace(prefix))
		indent, prefix = 2, "  "
	}
	for {
		part, rest := statusLine(message, max(2, d.view.columns-indent))
		_, _ = fmt.Fprintln(d.out, prefix+part)
		if rest == "" {
			break
		}
		message, prefix = rest, strings.Repeat(" ", indent)
	}
}

func showLogs(cmd *cobra.Command, _ []string) error {
	port, path, err := backgroundPaths(cmd)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no background log for port %d yet; run usque start first", port)
	} else if err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return errors.New("expected a regular log file")
	}
	lines, _ := cmd.Flags().GetUint("lines")
	follow, _ := cmd.Flags().GetBool("follow")
	plain, _ := cmd.Flags().GetBool("plain")
	d := logDisplay{out: cmd.OutOrStdout()}
	d.view, d.pretty = terminalStatus(d.out, plain)
	d.errorsOnly, _ = cmd.Flags().GetBool("error")
	d.dns, _ = cmd.Flags().GetBool("dns")
	d.warp, _ = cmd.Flags().GetBool("warp")
	args := []string{"-n", fmt.Sprint(lines)}
	if follow {
		args = append(args, "-F") // reopen by name after rotation
	}
	tail := exec.CommandContext(cmd.Context(), "tail", append(args, path)...)
	tail.Stderr = cmd.ErrOrStderr()
	pipe, err := tail.StdoutPipe()
	if err != nil {
		return err
	}
	if err := tail.Start(); err != nil {
		return err
	}
	if d.pretty {
		state := "Snapshot"
		if follow {
			state = "Live"
		}
		heading := d.view.style("1;36", "Usque Logs") + "  " + d.view.style("1", state)
		if d.view.columns >= 36 {
			heading += d.view.style("2", fmt.Sprintf("  SOCKS5 · %d", port))
		}
		_, _ = fmt.Fprintln(d.out, heading+"\n")
	}
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(nil, 1024*1024)
	for scanner.Scan() {
		d.line(scanner.Text())
	}
	d.flush()
	if err := scanner.Err(); err != nil {
		_ = tail.Process.Kill()
		_ = tail.Wait()
		return err
	}
	return tail.Wait()
}
