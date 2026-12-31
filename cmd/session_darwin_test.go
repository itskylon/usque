package cmd

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestSessionControl(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "usq-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(home) }()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	server := &cobra.Command{Use: "socks"}
	server.SetContext(t.Context())
	h := &healthMonitor{session: newSessionMonitor("acme", 1, false)}
	opened := make(chan string, 1)
	h.session.open = func(_ context.Context, target string) error { opened <- target; return nil }
	i := instance{PID: os.Getpid(), Mode: "socks", Port: 11088, Bind: "127.0.0.1"}
	closeControl, err := i.listen(server, h, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeControl()
	run := func(op string, port int) (string, error) {
		var out bytes.Buffer
		c := newControlCommand(op)
		c.SetOut(&out)
		err := controlInstance(c, instance{Port: port})
		return out.String(), err
	}
	if _, err := run("reauth", 11089); err == nil {
		t.Fatal("selected wrong instance")
	}
	if _, err := run("reauth", 11088); err != nil {
		t.Fatal(err)
	}
	if len(opened) != 1 || <-opened != testRefresh || len(h.session.wake) != 1 {
		t.Fatal("refresh not queued correctly")
	}
	if _, err := run("reauth", 11088); err == nil {
		t.Fatal("duplicate prompt")
	}
	if out, err := run("status", 11088); err != nil || !strings.Contains(out, "Zero Trust: browser opened") {
		t.Fatalf("status %q: %v", out, err)
	}
}
