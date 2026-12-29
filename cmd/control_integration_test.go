//go:build darwin || linux

package cmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Diniboy1123/usque/internal"
)

// Run Cobra in a separate process so restart re-execs the actual command,
// including its original arguments, without terminating the test runner.
func TestControlCLIHelper(t *testing.T) {
	if os.Getenv("USQUE_TEST_CONTROL_CLI") != "1" {
		t.Skip("only invoked by TestControlLifecycle")
	}
	rootCmd.SetArgs(flag.Args())
	if err := Execute(); err != nil {
		t.Fatal(err)
	}
}

func TestControlLifecycle(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "usq-") // keep Unix socket paths short on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("USQUE_TEST_CONTROL_CLI", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	t.Cleanup(cancel)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cli := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, exe, append([]string{"-test.run=^TestControlCLIHelper$", "--"}, args...)...)
		cmd.Dir = home
		return cmd
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := cli(args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}

	key, _, err := internal.GenerateEcKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peer := testPeer(t)
	cfg, err := enrollmentConfig(&peer, key, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.EndpointV4 = "127.0.0.1"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := controlDir()
	if err != nil {
		t.Fatal(err)
	}
	start := func(profile string) (*exec.Cmd, string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, profile), data, 0600); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
		_ = ln.Close()
		child := cli("-c", profile, "l4-socks", "-b", "127.0.0.1", "-p", port, "-u", "test", "-w", "test")
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if child.ProcessState == nil {
				_ = child.Process.Kill()
				_ = child.Wait()
			}
		})
		path := filepath.Join(dir, fmt.Sprintf("%d.sock", child.Process.Pid))
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			if conn, info, err := openInstance(path); err == nil {
				_ = conn.Close()
				if info.PID == child.Process.Pid && strconv.Itoa(info.Port) == port {
					return child, port
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("proxy %s did not register", profile)
		return nil, ""
	}

	first, port := start("one.json")
	second, other := start("two.json")
	if out, err := cli("status").CombinedOutput(); err != nil || !strings.Contains(string(out), ":"+port) || !strings.Contains(string(out), ":"+other) {
		t.Fatalf("status with two proxies: %v: %s", err, out)
	}
	if out, err := cli("stop").CombinedOutput(); err == nil || !strings.Contains(string(out), "multiple") {
		t.Fatalf("ambiguous stop: %v: %s", err, out)
	}
	// A broken profile should not take a working proxy offline.
	bad := cfg
	bad.EndpointV4 = ""
	invalid, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(home, "one.json")
	if err := os.WriteFile(profilePath, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := cli("restart", "--pid", strconv.Itoa(first.Process.Pid)).CombinedOutput(); err == nil || !strings.Contains(string(out), "invalid endpoint") {
		t.Fatalf("restart with missing endpoint: %v: %s", err, out)
	}
	if err := os.WriteFile(profilePath, data, 0600); err != nil {
		t.Fatal(err)
	}
	before := negotiateSOCKS(t, port)
	run("restart", "-p", port)
	_ = before.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := before.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("old SOCKS connection was not closed on restart: %v", err)
	}
	negotiateSOCKS(t, port)
	run("-c", "one.json", "stop")
	if err := first.Wait(); err != nil {
		t.Fatal(err)
	}
	negotiateSOCKS(t, other)
	run("stop")
	if err := second.Wait(); err != nil {
		t.Fatal(err)
	}
}

// Negotiate authentication only. No CONNECT or traffic to a WARP endpoint.
func negotiateSOCKS(t *testing.T, port string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{5, 2} {
		t.Fatalf("expected username/password method; got %v, %v", reply, err)
	}
	return conn
}

// Build the real CLI because start must launch a detached copy of itself.
// The fixture never sends a CONNECT request or needs a Cloudflare account.
func TestBackgroundCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	home, err := os.MkdirTemp("/tmp", "usq-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(home) }()
	exe := filepath.Join(home, "usque")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", exe, "..").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	run := func(success bool, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Dir = home
		out, err := cmd.CombinedOutput()
		if (err == nil) != success || ctx.Err() != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return string(out)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	run(false, "start", "-p", "0")
	run(false, "logs", "--follow=false", "-p", port)
	key, _, err := internal.GenerateEcKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peer := testPeer(t)
	cfg, err := enrollmentConfig(&peer, key, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.EndpointV4 = "127.0.0.1"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// A config in the working directory must not silently win.
	if err := os.WriteFile(filepath.Join(home, "config.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	run(false, "start", "-p", port)
	dir := filepath.Join(home, ".config", "usque")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "config.json"), filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "bad.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	run(false, "start", "-p", port, "-c", "bad.json")
	if out := run(true, "logs", "--follow=false", "-p", port, "-n", "1"); strings.Count(out, "\n") != 1 {
		t.Fatalf("expected the last line from failed startup: %q", out)
	}
	defer func() { _ = exec.Command(exe, "stop", "-p", port).Run() }()
	run(true, "start", "-p", port)
	status := run(true, "status")
	if !strings.Contains(status, "127.0.0.1:"+port) {
		t.Fatal(status)
	}
	run(false, "start", "-p", port)
	if run(true, "status", "-p", port) != status {
		t.Fatal("duplicate start replaced the running process")
	}
	if logs := run(true, "logs", "-p", port, "--follow=false"); !strings.Contains(logs, "SOCKS proxy listening") {
		t.Fatalf("no listener in logs: %s", logs)
	}
	run(true, "restart")
	if run(true, "status") != status {
		t.Fatal("restart did not preserve listener and PID")
	}
	run(true, "stop")
	if out := run(true, "status"); !strings.Contains(out, "No running") {
		t.Fatal(out)
	}
}
