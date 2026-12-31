package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

func init() {
	for _, op := range []string{"update", "rollback"} {
		c := &cobra.Command{
			Use: op, Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true,
			PersistentPreRun: func(*cobra.Command, []string) {}, RunE: runUpdate,
		}
		if op == "update" {
			c.Short = "Install the latest stable macOS release and restart managed proxies"
			c.Flags().Bool("check", false, "Only check for a newer release")
		} else {
			c.Short = "Restore the previous local macOS build and restart managed proxies"
		}
		rootCmd.AddCommand(c)
	}
}

func runUpdate(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	cmd.Printf("  Usque  ·  %s\n  Current     %s\n", cmd.Name(), version)
	var tag string
	if cmd.Name() == "update" {
		var err error
		tag, err = latestVersion(ctx)
		if err != nil {
			return err
		}
		if tag == "" {
			cmd.Println("  No stable release found for itskylon/usque. Nothing changed.")
			return nil
		}
		cmd.Printf("  Latest      %s\n", tag)
		if !newer(tag, version) {
			cmd.Println("  Already up to date.")
			return nil
		}
		if check, _ := cmd.Flags().GetBool("check"); check {
			cmd.Println("  Update available. Run usque update to install.")
			return nil
		}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	bin := filepath.Join(home, ".local", "bin", "usque")
	exe, err := os.Executable()
	if err != nil || exe != bin {
		return fmt.Errorf("run the installed CLI at %s", bin)
	}
	dir := filepath.Dir(bin)
	lock, err := os.OpenFile(bin+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("another update may be running: %w", err)
	}
	tmp, err := os.MkdirTemp(dir, ".usque-update-")
	if err != nil {
		return err
	}
	defer func() {
		// Keep an emergency copy if the filesystem rejected restoration.
		if _, err := os.Lstat(filepath.Join(tmp, "original")); errors.Is(err, os.ErrNotExist) {
			_ = os.RemoveAll(tmp)
		}
	}()
	candidate := filepath.Join(tmp, "usque")
	backup := filepath.Join(dir, ".usque-previous")
	if tag != "" {
		cmd.Println("  Downloading and verifying macOS package…")
		if err = downloadUpdate(ctx, tag, candidate); err != nil {
			return err
		}
	} else {
		if fi, e := os.Lstat(backup); e != nil || !fi.Mode().IsRegular() {
			return errors.New("no previous version available")
		}
		if err = os.Link(backup, candidate); err != nil {
			return err
		}
	}
	found, err := inspectBinary(ctx, candidate)
	if err != nil {
		return err
	}
	if tag != "" && tag != found {
		return errors.New("release tag and executable version differ")
	}
	if tag == "" {
		cmd.Printf("  Restore     %s\n", found)
	}
	proxies, err := managedProxies(bin, cmd.OutOrStdout())
	if err != nil {
		return err
	}
	cmd.Printf("  Managed proxies to restart: %d\n", len(proxies))
	if err = replaceCLI(bin, candidate, backup, proxies, cmd.OutOrStdout()); err != nil {
		return err
	}
	cmd.Printf("  ✓ Installed %s\n", found)
	return nil
}

// Use only exact background profiles, never guess the argv of foreground
// instances, other installations, or old processes without ownership metadata.
func managedProxies(bin string, out io.Writer) ([]instance, error) {
	dir, err := controlDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var result []instance
	for _, entry := range entries {
		if entry.Type()&os.ModeSocket == 0 || !strings.HasSuffix(entry.Name(), ".sock") {
			continue
		}
		c, i, e := openInstance(filepath.Join(dir, entry.Name()))
		if errors.Is(e, unix.ECONNREFUSED) || errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, e
		}
		_ = c.Close()
		if i.BackgroundExe != bin || i.Mode != "socks" || i.Bind != "127.0.0.1" || i.Port <= 0 || i.PID <= 0 || i.Config == "" {
			if out != nil {
				_, _ = fmt.Fprintf(out, "  PID %d unmanaged, left running. Restart separately if needed.\n", i.PID)
			}
			continue
		}
		result = append(result, i)
	}
	return result, nil
}

func serviceCommand(bin string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, bin, args...).Run()
}

func stopManaged(i instance) error {
	// The current updater (still mapped in memory) speaks the existing
	// control protocol even when the replacement fails to launch.
	c := newControlCommand("stop")
	c.SetOut(io.Discard)
	if err := controlInstance(c, i); err != nil {
		return err
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		l, err := net.Listen("tcp", net.JoinHostPort(i.Bind, strconv.Itoa(i.Port)))
		if err == nil {
			_ = l.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("proxy did not release its listener")
}

func startManaged(bin string, old instance) (instance, error) {
	if err := serviceCommand(bin, "start", "-p", strconv.Itoa(old.Port), "-c", old.Config); err != nil {
		return instance{}, fmt.Errorf("start on port %d failed: %w", old.Port, err)
	}
	var last instance
	for deadline := time.Now().Add(18 * time.Second); time.Now().Before(deadline); {
		list, err := managedProxies(bin, nil)
		if err != nil {
			return instance{}, err
		}
		for _, i := range list {
			if i.Port != old.Port || i.Config != old.Config {
				continue
			}
			last = i
			if strings.HasPrefix(old.DNS, "active |") || strings.HasPrefix(old.DNS, "stale ") {
				if !strings.HasPrefix(i.DNS, "active |") {
					return i, errors.New("enterprise DNS policy unavailable")
				}
			}
			if old.Health != "" && i.Health == "waiting for first check" {
				time.Sleep(250 * time.Millisecond)
				break
			}
			if old.Health != "" && !strings.HasPrefix(i.Health, "healthy (") && !strings.HasPrefix(i.Health, "partial (") {
				return i, errors.New("health probes failed")
			}
			return i, checkSOCKS(i)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return last, errors.New("proxy readiness timed out")
}

func checkSOCKS(i instance) error {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(i.Bind, strconv.Itoa(i.Port)), 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var reply [2]byte
	if _, err = io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{5, 0} {
		return errors.New("SOCKS5 greeting failed")
	}
	return nil
}

// Stage hard links on the same volume. Until every proxy passes, both the
// original executable and the previous rollback target remain available.
func replaceCLI(bin, candidate, backup string, proxies []instance, out io.Writer) error {
	// Don't leave a mixed installation when Ctrl+C arrives during a restart.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, unix.SIGTERM, unix.SIGHUP)
	defer signal.Stop(signals)
	old := filepath.Join(filepath.Dir(candidate), "original")
	if err := os.Link(bin, old); err != nil {
		return err
	}
	if err := os.Rename(candidate, bin); err != nil {
		_ = os.Remove(old)
		return err
	}
	var stopped, started []instance
	restore := func(cause error) error {
		if err := os.Rename(old, bin); err != nil {
			return fmt.Errorf("%w; restoring executable failed (backup %s): %w", cause, old, err)
		}
		var recovery error
		for _, i := range started {
			recovery = errors.Join(recovery, stopManaged(i))
		}
		for _, i := range stopped {
			_, err := startManaged(bin, i)
			recovery = errors.Join(recovery, err)
		}
		if recovery != nil {
			return fmt.Errorf("%w; restored previous binary but proxy recovery failed: %w", cause, recovery)
		}
		return fmt.Errorf("%w; restored previous version and proxy state", cause)
	}
	for _, i := range proxies {
		if err := stopManaged(i); err != nil {
			return restore(err)
		}
		stopped = append(stopped, i)
		next, err := startManaged(bin, i)
		if next.PID != 0 {
			started = append(started, next)
		}
		if err != nil {
			return restore(err)
		}
		_, _ = fmt.Fprintf(out, "  ✓ SOCKS5 :%d ready\n", i.Port)
	}
	if err := os.Rename(old, backup); err != nil {
		return restore(err)
	}
	return nil
}
