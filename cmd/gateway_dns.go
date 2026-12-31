package cmd

import (
	"context"
	"fmt"
	"log"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
	"github.com/spf13/cobra"
)

type proxyDial func(context.Context, string, string) (net.Conn, error)

func useGatewayDNS(cmd *cobra.Command, organization string) bool {
	f := cmd.Flags()
	if organization == "" || f.Changed("dns") {
		return false
	}
	// L4 defaults to local lookups for personal profiles. Only an explicit
	// choice of local resolution should override a Zero Trust policy.
	local, _ := f.GetBool("local-dns")
	system, _ := f.GetBool("system-dns")
	return !local || (!f.Changed("local-dns") && !system)
}

const gatewayRefreshInterval = 15 * time.Minute

// Publish the resolver and its status together. Only startup and then the
// single refresh loop write snapshots. Dials never wait for the policy API.
type gatewaySnapshot struct {
	settings api.GatewaySettings
	dialer   *internal.GatewayDialer
	fetched  time.Time
	failed   time.Time
}

type gatewayPolicy struct {
	fetch      func(context.Context) (api.GatewaySettings, error)
	raw        proxyDial
	timeout    time.Duration
	ipv4, ipv6 bool
	current    atomic.Pointer[gatewaySnapshot]
	connected  atomic.Bool
	reconnect  chan struct{}
}

// A nil policy selects the original proxy path only for personal profiles
// or an explicit DNS override. Never use this path on a policy error.
func newGatewayPolicy(cmd *cobra.Command, timeout time.Duration, ipv4, ipv6 bool, raw proxyDial) (*gatewayPolicy, error) {
	cfg := config.AppConfig
	if !useGatewayDNS(cmd, cfg.Organization) {
		return nil, nil
	}
	// A cold query may need to start MASQUE and complete TLS first.
	if !cmd.Flags().Changed("dns-timeout") {
		timeout = 6 * time.Second
	}
	id, token, team := cfg.ID, cfg.AccessToken, cfg.Organization
	p := &gatewayPolicy{
		fetch: func(ctx context.Context) (api.GatewaySettings, error) {
			return api.GatewayDNS(ctx, id, token, team)
		},
		raw: raw, timeout: timeout, ipv4: ipv4, ipv6: ipv6,
		reconnect: make(chan struct{}, 1),
	}
	if err := p.refresh(cmd.Context()); err != nil {
		return nil, err
	}
	log.Printf("Zero Trust DNS: Cloudflare Gateway (DoH over WARP, %d policy addresses)", len(p.current.Load().settings.IPs))
	return p, nil
}

func (p *gatewayPolicy) dial() proxyDial {
	if p == nil {
		return nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return p.current.Load().dialer.DialContext(ctx, network, addr)
	}
}

func (p *gatewayPolicy) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	old := p.current.Load()
	settings, err := p.fetch(ctx)
	var dialer *internal.GatewayDialer
	if err == nil {
		if old != nil && settings.Host == old.settings.Host && slices.Equal(settings.IPs, old.settings.IPs) {
			dialer = old.dialer
		} else {
			dialer, err = internal.NewGatewayDialer(settings.Host, settings.IPs, p.ipv4, p.ipv6, p.timeout, p.raw)
		}
	}
	if err != nil {
		if old != nil {
			stale := *old
			stale.failed = time.Now()
			p.current.Store(&stale)
		}
		return err
	}
	p.current.Store(&gatewaySnapshot{settings: settings, dialer: dialer, fetched: time.Now()})
	if old != nil && old.dialer != dialer {
		old.dialer.CloseIdleConnections()
	}
	return nil
}

// Startup already fetched the policy. Coalesce bursts of subsequent tunnel
// replacements without blocking packet forwarding on a network request.
func (p *gatewayPolicy) tunnelReady() {
	if p == nil || !p.connected.Swap(true) {
		return
	}
	select {
	case p.reconnect <- struct{}{}:
	default:
	}
}

func (p *gatewayPolicy) run(ctx context.Context, interval time.Duration) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.reconnect:
			// An idle DoH connection may still belong to the lost tunnel.
			p.current.Load().dialer.CloseIdleConnections()
		case <-timer.C:
		}
		if err := p.refresh(ctx); err == nil {
			log.Printf("Zero Trust DNS: Cloudflare Gateway policy refreshed (%d addresses)", len(p.current.Load().settings.IPs))
		} else if ctx.Err() == nil {
			log.Printf("Zero Trust DNS refresh failed, keeping last verified Gateway: %v", err)
		}
		timer.Reset(interval)
	}
}

func (p *gatewayPolicy) status() string {
	s := p.current.Load()
	state := "active"
	if !s.failed.IsZero() {
		state = "stale (refresh failed " + s.failed.Format(time.RFC3339) + ", using last verified policy)"
	}
	status := fmt.Sprintf("%s | %s | fetched %s", state, s.dialer.URL(), s.fetched.Format(time.RFC3339))
	if len(s.settings.IPs) > 0 {
		status += fmt.Sprintf(" | policy IPs %v", s.settings.IPs)
	}
	return status
}

// Refresh even on platforms without a local control socket, and stop with
// the listener even if the parent command's context outlives the proxy.
func startProxyControl(cmd *cobra.Command, addr net.Addr, health *healthMonitor, policy *gatewayPolicy) func() {
	stop := startMonitoredControl(cmd, addr, health, policy)
	if policy == nil {
		return stop
	}
	ctx, cancel := context.WithCancel(cmd.Context())
	go policy.run(ctx, gatewayRefreshInterval)
	return func() {
		cancel()
		stop()
	}
}
