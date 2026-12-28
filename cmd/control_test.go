//go:build darwin || linux

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
