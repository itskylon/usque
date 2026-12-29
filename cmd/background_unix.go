//go:build darwin || linux

package cmd

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

const backgroundPort = 11088

func init() {
	start := &cobra.Command{
		Use: "start", Short: "Start a loopback SOCKS5 proxy in the background",
		Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true,
		PersistentPreRun: func(*cobra.Command, []string) {},
		RunE:             startBackground,
	}
	start.Flags().StringP("config", "c", "~/.config/usque/config.json", "Background SOCKS5 profile")
	logs := &cobra.Command{
		Use: "logs", Short: "Show and follow background SOCKS5 logs (Ctrl+C to exit)",
		Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true,
		PersistentPreRun: func(*cobra.Command, []string) {},
		RunE:             showLogs,
	}
	for _, c := range []*cobra.Command{start, logs} {
		c.Flags().IntP("port", "p", backgroundPort, "Local SOCKS5 port")
	}
	logs.Flags().BoolP("follow", "f", true, "Follow new entries; use --follow=false for a snapshot")
	logs.Flags().UintP("lines", "n", 50, "Number of recent lines to display")
	rootCmd.AddCommand(start, logs)
}

func backgroundPaths(cmd *cobra.Command) (int, string, error) {
	port, _ := cmd.Flags().GetInt("port")
	if port < 1 || port > 65535 {
		return 0, "", errors.New("--port must be between 1 and 65535")
	}
	dir, err := controlDir()
	if err != nil {
		return 0, "", err
	}
	return port, filepath.Join(dir, fmt.Sprintf("socks-%d.log", port)), nil
}

func startBackground(cmd *cobra.Command, _ []string) error {
	port, logPath, err := backgroundPaths(cmd)
	if err != nil {
		return err
	}
	profile, _ := cmd.Flags().GetString("config")
	if !cmd.Flags().Changed("config") {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		// Keep the original profile selectable with stop/restart -c.
		profile, err = filepath.EvalSymlinks(filepath.Join(home, ".config", "usque", "config.json"))
		if err != nil {
			return fmt.Errorf("cannot resolve ~/.config/usque/config.json (use start -c <file>): %w", err)
		}
	}
	profile, err = filepath.Abs(profile)
	if err != nil {
		return err
	}
	fi, err := os.Stat(profile)
	if err != nil {
		return fmt.Errorf("cannot open background profile (use start -c <file>): %w", err)
	}
	if !fi.Mode().IsRegular() {
		return errors.New("background profile must be a regular file")
	}

	// Avoid fetching Gateway settings when the port is already occupied.
	// Only the child's own control socket can confirm a successful bind.
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	probe, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot start SOCKS5; check usque status: %w", err)
	}
	_ = probe.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()

	child := exec.Command(exe, "-c", profile, "socks", "-b", "127.0.0.1", "-p", strconv.Itoa(port))
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	child.Stdout, child.Stderr = logFile, logFile
	child.Dir = filepath.Dir(logPath)
	if err := child.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		_ = child.Wait()
		close(done)
	}()
	pid := child.Process.Pid
	socket := filepath.Join(child.Dir, fmt.Sprintf("%d.sock", pid))
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(20 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-done:
			return fmt.Errorf("SOCKS5 exited during startup; see usque logs -p %d --follow=false", port)
		case <-timeout.C:
			_ = child.Process.Kill()
			<-done
			return fmt.Errorf("startup timed out; see usque logs -p %d --follow=false", port)
		case <-ticker.C:
			conn, info, err := openInstance(socket)
			if err != nil {
				continue
			}
			_ = conn.Close()
			if info.PID == pid && info.Mode == "socks" && info.Port == port && info.Config == profile {
				cmd.Printf("Started SOCKS5 on %s (PID %d)\nLog: %s\n", addr, pid, logPath)
				return nil
			}
		}
	}
}

func showLogs(cmd *cobra.Command, _ []string) error {
	port, path, err := backgroundPaths(cmd)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no background log for port %d yet; run usque start first", port)
	} else if err != nil {
		return err
	}
	lines, _ := cmd.Flags().GetUint("lines")
	follow, _ := cmd.Flags().GetBool("follow")
	args := []string{"-n", fmt.Sprint(lines)}
	if follow {
		args = append(args, "-f")
	}
	tail := exec.CommandContext(cmd.Context(), "tail", append(args, path)...)
	tail.Stdout, tail.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
	return tail.Run()
}
