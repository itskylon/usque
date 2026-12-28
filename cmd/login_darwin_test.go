package cmd

import (
	"errors"
	"os/exec"
	"testing"
)

func TestMacLoginHelper(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles the macOS authentication helper")
	}
	exe, err := buildLoginHelper(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// No organization, no GUI or network. The real helper must launch and
	// decline this invocation before creating an authentication session.
	cmd := exec.CommandContext(t.Context(), exe)
	data, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(data) != 0 {
		t.Fatalf("unexpected helper startup result: %v", err)
	}
}
