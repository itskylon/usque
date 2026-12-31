//go:build darwin || linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Diniboy1123/usque/api"

	"github.com/spf13/cobra"
)

func TestControlCommands(t *testing.T) {
	// Neither command should require a valid config file or start a service.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	for _, name := range []string{"stop", "restart"} {
		t.Run(name, func(t *testing.T) {
			command, _, err := rootCmd.Find([]string{name})
			if err != nil || command.Name() != name {
				t.Fatalf("missing command %q: %v", name, err)
			}
			root := &cobra.Command{Use: "usque", PersistentPreRun: func(*cobra.Command, []string) {
				t.Fatal("tried to load the config for a control command")
			}}
			root.PersistentFlags().StringP("config", "c", "config.json", "")
			var out bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&out)
			root.AddCommand(newControlCommand(name))
			for _, args := range [][]string{
				{name, "-c", filepath.Join(t.TempDir(), "gone.json")},
				{name, "--port", "0"}, {name, "--pid", "-1"}, {name, "extra"},
			} {
				root.SetArgs(args)
				if err := root.Execute(); err == nil {
					t.Fatalf("unexpected success: %v", args)
				} else if len(args) == 3 && args[1] == "-c" && !strings.Contains(err.Error(), "no running") {
					t.Fatalf("unexpected message: %v", err)
				}
			}
		})
	}
}

func TestControlDirectoryRejectsSharedOrRedirectedPath(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	dir, err := controlDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := controlDir(); err == nil {
		t.Fatal("accepted a shared control directory")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := controlDir(); err == nil {
		t.Fatal("accepted a symlink")
	}
}

func TestGatewayStatusFromRunningInstance(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "usq-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(home) }()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	server := &cobra.Command{Use: "socks"}
	server.SetContext(t.Context())
	p := &gatewayPolicy{
		ipv4: true,
		raw:  func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") },
		fetch: func(context.Context) (api.GatewaySettings, error) {
			return api.GatewaySettings{Host: "example.cloudflare-gateway.com", IPs: []netip.Addr{netip.MustParseAddr("104.16.0.1")}}, nil
		},
	}
	if err := p.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	fetched := p.current.Load().fetched.Format(time.RFC3339)
	i := instance{PID: os.Getpid(), Mode: "socks", Port: 11088, Bind: "127.0.0.1"}
	stop, err := i.listen(server, nil, p)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	check := func(state string) {
		t.Helper()
		var out bytes.Buffer
		cmd := newControlCommand("status")
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"-p", "11088"})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Gateway DNS: " + state, "https://example.cloudflare-gateway.com/dns-query", "fetched " + fetched, "104.16.0.1"} {
			if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "private-token") {
				t.Fatalf("unexpected status: %s", out.String())
			}
		}
	}
	check("active")
	p.fetch = func(context.Context) (api.GatewaySettings, error) {
		return api.GatewaySettings{}, errors.New("private-token")
	}
	if err := p.refresh(t.Context()); err == nil {
		t.Fatal("expected refresh failure")
	}
	check("stale")
}
