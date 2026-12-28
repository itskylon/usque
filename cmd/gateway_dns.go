package cmd

import (
	"context"
	"log"
	"net"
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

// A nil dialer selects the original proxy path. A policy error must never
// make a Zero Trust profile silently start using the personal DNS defaults.
func gatewayDial(cmd *cobra.Command, timeout time.Duration, ipv4, ipv6 bool, raw proxyDial) (proxyDial, error) {
	cfg := config.AppConfig
	if !useGatewayDNS(cmd, cfg.Organization) {
		return nil, nil
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
	defer cancel()
	settings, err := api.GatewayDNS(ctx, cfg.ID, cfg.AccessToken, cfg.Organization)
	if err != nil {
		return nil, err
	}
	// A cold query may need to start MASQUE, connect to the assigned
	// resolver and complete TLS before the first DNS reply can arrive.
	if !cmd.Flags().Changed("dns-timeout") {
		timeout = 6 * time.Second
	}
	g, err := internal.NewGatewayDialer(settings.Host, settings.IPs, ipv4, ipv6, timeout, raw)
	if err != nil {
		return nil, err
	}
	log.Printf("Zero Trust DNS: Cloudflare Gateway (DoH over WARP, %d policy addresses)", len(settings.IPs))
	return g.DialContext, nil
}
