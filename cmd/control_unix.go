//go:build darwin || linux

package cmd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Diniboy1123/usque/config"
	"github.com/spf13/cobra"
)

// Only the running process knows its argv. Never save flags (including
// passwords), accept a replacement command, or signal a PID from a file.
type instance struct {
	PID           int
	BackgroundExe string `json:",omitempty"`
	Mode          string
	Config        string
	Port          int
	Bind          string
	Health        string `json:",omitempty"`
	Session       string `json:",omitempty"`
	DNS           string `json:",omitempty"`
}

func controlDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "usque-control")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0700 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return "", fmt.Errorf("unsafe control directory %s (must be owned by you with mode 0700)", dir)
	}
	return dir, nil
}

// Called after binding the service. A read-only home must not prevent normal
// use of the proxy (for example in an unprivileged container).
func startControl(cmd *cobra.Command, addr net.Addr) func() {
	return startMonitoredControl(cmd, addr, nil, nil)
}

func startMonitoredControl(cmd *cobra.Command, addr net.Addr, health *healthMonitor, policy *gatewayPolicy) func() {
	path, _ := cmd.Flags().GetString("config")
	profile, err := filepath.Abs(path)
	if err == nil {
		info := instance{PID: os.Getpid(), Mode: cmd.Name(), Config: profile}
		if tcp, ok := addr.(*net.TCPAddr); ok {
			info.Port = tcp.Port
			info.Bind = tcp.IP.String()
			if policy == nil && config.AppConfig.Organization != "" {
				info.DNS = "disabled (explicit DNS override)"
			}
		}
		var closeControl func()
		closeControl, err = info.listen(cmd, health, policy)
		if err == nil {
			return closeControl
		}
	}
	log.Printf("Local stop/restart unavailable: %v", err)
	return func() {}
}

func (i instance) listen(cmd *cobra.Command, health *healthMonitor, policy *gatewayPolicy) (func(), error) {
	dir, err := controlDir()
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if i.Mode == "socks" && managedBackground {
		i.BackgroundExe = exe
	}
	// Only reclaim this process's own path after exec or PID reuse.
	path := filepath.Join(dir, fmt.Sprintf("%d.sock", i.PID))
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	var action sync.Mutex
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				snapshot := i
				if policy != nil {
					snapshot.DNS = policy.status()
				}
				if health != nil {
					snapshot.Health, _ = health.summary.Load().(string)
					if health.session != nil {
						snapshot.Session = health.session.status()
					}
				}
				if err := json.NewEncoder(conn).Encode(snapshot); err != nil {
					return
				}
				op, err := bufio.NewReader(io.LimitReader(conn, 16)).ReadString('\n')
				if err != nil || !action.TryLock() {
					return
				}
				defer action.Unlock()
				switch op {
				case "reauth\n":
					if health == nil || health.session == nil {
						_, _ = fmt.Fprintln(conn, "requires an active Zero Trust SOCKS health monitor")
						return
					}
					if err := health.session.manual(cmd.Context()); err != nil {
						_, _ = fmt.Fprintln(conn, err)
						return
					}
					_, _ = fmt.Fprintln(conn, "ok")
				case "stop\n":
					_ = ln.Close()
					_, _ = fmt.Fprintln(conn, "ok")
					os.Exit(0)
				case "restart\n":
					if err := checkRestart(cmd, i.Config); err != nil {
						_, _ = fmt.Fprintf(conn, "cannot restart: %v\n", err)
						return
					}
					if _, err := fmt.Fprintln(conn, "ok"); err != nil {
						return
					}
					// On success the kernel closes the old sockets, including
					// conn. On failure the current service remains available.
					if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil {
						_, _ = fmt.Fprintf(conn, "exec failed: %v\n", err)
					}
				}
			}()
		}
	}()
	return func() { _ = ln.Close() }, nil
}

func checkRestart(cmd *cobra.Command, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var next config.Config
	if err := json.NewDecoder(f).Decode(&next); err != nil {
		return errors.New("invalid config file")
	}
	if _, err := next.GetEcPrivateKey(); err != nil {
		return errors.New("invalid device key")
	}
	if _, err := next.GetEcEndpointPublicKey(); err != nil {
		return errors.New("invalid endpoint key")
	}
	flags := cmd.Flags()
	http2, _ := flags.GetBool("http2")
	ipv6, _ := flags.GetBool("ipv6")
	port, _ := flags.GetInt("connect-port")
	if _, err := next.SelectEndpoint(http2, ipv6, port); err != nil {
		return errors.New("invalid endpoint for the selected transport")
	}
	if flags.Lookup("no-tunnel-ipv4") != nil {
		noV4, _ := flags.GetBool("no-tunnel-ipv4")
		noV6, _ := flags.GetBool("no-tunnel-ipv6")
		if ip, _ := netip.ParseAddr(next.IPv4); !noV4 && !ip.Is4() {
			return errors.New("invalid tunnel IPv4 address")
		}
		if ip, _ := netip.ParseAddr(next.IPv6); !noV6 && !ip.Is6() {
			return errors.New("invalid tunnel IPv6 address")
		}
	}
	return nil
}

func newControlCommand(op string) *cobra.Command {
	var filter instance
	command := &cobra.Command{
		Use: op, Short: strings.ToUpper(op[:1]) + op[1:] + " a running Usque instance",
		Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true,
		PersistentPreRun: func(*cobra.Command, []string) {},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("pid") && filter.PID <= 0 {
				return errors.New("--pid must be positive")
			}
			if cmd.Flags().Changed("port") && (filter.Port < 1 || filter.Port > 65535) {
				return errors.New("--port must be between 1 and 65535")
			}
			if cmd.Flags().Changed("config") {
				path, _ := cmd.Flags().GetString("config")
				var err error
				filter.Config, err = filepath.Abs(path)
				if err != nil {
					return err
				}
			}
			return controlInstance(cmd, filter)
		},
	}
	if op == "reauth" {
		command.Short = "Open Cloudflare identity refresh for a monitored Zero Trust proxy (macOS)"
	}
	if op == "status" {
		command.Short = "Show running Usque instances, listeners and Gateway DNS policy status"
		command.Flags().Bool("plain", false, "Use the original plain output (automatic when redirected)")
	}
	command.Flags().IntVarP(&filter.Port, "port", "p", 0, "Select by local proxy port")
	command.Flags().IntVar(&filter.PID, "pid", 0, "Select by Usque process ID")
	return command
}

func init() {
	rootCmd.AddCommand(newControlCommand("stop"), newControlCommand("restart"), newControlCommand("status"))
}

func openInstance(path string) (net.Conn, instance, error) {
	var info instance
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return nil, info, err
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if err := json.NewDecoder(io.LimitReader(conn, 8192)).Decode(&info); err != nil {
		_ = conn.Close()
		return nil, info, err
	}
	return conn, info, nil
}

func controlInstance(cmd *cobra.Command, filter instance) error {
	dir, err := controlDir()
	if err != nil {
		return err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var listed bool
	var target net.Conn
	var selected instance
	var socket string
	for _, entry := range files {
		if entry.Type()&os.ModeSocket == 0 || !strings.HasSuffix(entry.Name(), ".sock") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		conn, info, err := openInstance(path)
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) {
			continue // stale socket after an abrupt process exit
		}
		if err != nil {
			return fmt.Errorf("checking %s: %w", entry.Name(), err)
		}
		if filter.PID != 0 && filter.PID != info.PID ||
			filter.Port != 0 && filter.Port != info.Port ||
			filter.Config != "" && filter.Config != info.Config {
			_ = conn.Close()
			continue
		}
		if cmd.Name() == "status" {
			_ = conn.Close()
			out := cmd.OutOrStdout()
			plain, _ := cmd.Flags().GetBool("plain")
			if view, ok := terminalStatus(out, plain); ok {
				if listed {
					_, _ = fmt.Fprintln(out)
				}
				_, _ = fmt.Fprint(out, view.render(info))
				listed = true
				continue
			}
			_, _ = fmt.Fprintf(out, "Running %s (PID %d", info.Mode, info.PID)
			if info.Port != 0 {
				_, _ = fmt.Fprintf(out, ", listening %s", net.JoinHostPort(info.Bind, fmt.Sprint(info.Port)))
			}
			_, _ = fmt.Fprintf(out, ")  %s\n", info.Config)
			if info.DNS != "" {
				_, _ = fmt.Fprintf(out, "  Gateway DNS: %s\n", info.DNS)
			}
			if info.Health != "" {
				_, _ = fmt.Fprintf(out, "  Health: %s\n", info.Health)
			}
			if info.Session != "" {
				_, _ = fmt.Fprintf(out, "  Zero Trust: %s\n", info.Session)
			}
			listed = true
			continue
		}
		if target != nil {
			_ = conn.Close()
			return fmt.Errorf("multiple Usque instances match (PIDs %d and %d); specify -p, -c or --pid", selected.PID, info.PID)
		}
		target, selected, socket = conn, info, path
		defer func() { _ = target.Close() }()
	}
	if cmd.Name() == "status" {
		if !listed {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "No running Usque instance matches.")
			return err
		}
		return nil
	}
	if target == nil {
		return errors.New("no running Usque instance matches; start the service with this version first")
	}
	if cmd.Name() == "reauth" && selected.Session == "" {
		return errors.New("reauth requires a monitored Zero Trust SOCKS proxy running this version")
	}
	// Act on the same connection we selected, even if the PID is reused.
	_ = target.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintln(target, cmd.Name()); err != nil {
		return err
	}
	response, err := io.ReadAll(io.LimitReader(target, 4096))
	if err != nil {
		return err
	}
	if string(response) != "ok\n" {
		return fmt.Errorf("%s failed: %s", cmd.Name(), strings.TrimSpace(strings.TrimPrefix(string(response), "ok\n")))
	}
	if cmd.Name() == "reauth" {
		cmd.Println("Opened Cloudflare identity refresh. Complete sign-in in the browser. Check site responses with usque status.")
		return nil
	}
	if cmd.Name() == "stop" {
		cmd.Printf("Stopped %s (PID %d)\n", selected.Mode, selected.PID)
		return nil
	}
	// A successful exec is not proof the proxy rebound its port. Wait for
	// the replacement's control socket, published after startup.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		conn, info, err := openInstance(socket)
		if err == nil {
			_ = conn.Close()
			if info.PID == selected.PID && info.Mode == selected.Mode && info.Config == selected.Config {
				if info.Port != 0 {
					cmd.Printf("Restarted %s (PID %d, port %d)\n", info.Mode, info.PID, info.Port)
				} else {
					cmd.Printf("Restarted %s (PID %d)\n", info.Mode, info.PID)
				}
				return nil
			}
			break
		}
		if errors.Is(syscall.Kill(selected.PID, 0), syscall.ESRCH) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("restart not confirmed; check the original terminal or service log")
}
