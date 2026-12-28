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
