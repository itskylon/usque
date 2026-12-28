package cmd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/Diniboy1123/usque/config"
	"github.com/spf13/cobra"
)

func TestGatewayDNSSelection(t *testing.T) {
	for _, proxy := range []*cobra.Command{socksCmd, httpProxyCmd, l4SocksCmd, l4HTTPProxyCmd} {
		t.Run(proxy.Name(), func(t *testing.T) {
			if !useGatewayDNS(proxy, "acme") || useGatewayDNS(proxy, "") {
				t.Fatal("expected automatic Gateway only for verified organization profiles")
			}
			localDefault, err := proxy.Flags().GetBool("local-dns")
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				args []string
				want bool
			}{
				{[]string{"--dns", "192.0.2.12"}, false},
				{[]string{"--local-dns"}, false},
				{[]string{"--local-dns", "--system-dns"}, false},
				{[]string{"--system-dns"}, !localDefault},
				{[]string{"--local-dns=false"}, true},
				{[]string{"--dns-timeout=4s"}, true},
			} {
				cmd := &cobra.Command{}
				cmd.Flags().Bool("local-dns", localDefault, "")
				cmd.Flags().Bool("system-dns", false, "")
				cmd.Flags().StringArray("dns", nil, "")
				cmd.Flags().Duration("dns-timeout", 2*time.Second, "")
				if err := cmd.ParseFlags(tc.args); err != nil {
					t.Fatal(err)
				}
				if useGatewayDNS(cmd, "acme") != tc.want {
					t.Errorf("args %v: expected gateway=%t", tc.args, tc.want)
				}
			}
		})
	}
}

func TestGatewayProfileRefreshAndFailure(t *testing.T) {
	old := config.AppConfig
	t.Cleanup(func() { config.AppConfig = old })
	config.AppConfig = config.Config{ID: "device", AccessToken: "test-token"}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	var requests, dials int
	stubAPI(t, func(r *http.Request) *http.Response {
		requests++
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Fatal("missing read-only device policy request")
		}
		if requests == 1 {
			return response(200, `{"id":"device","account":{"organization":"acme","account_type":"team"},"policy":{"gateway_unique_id":"resolver","dns":{"doh_ips":["1.1.1.1"]}}}`)
		}
		return response(403, "")
	})
	want := errors.New("test tunnel")
	raw := func(_ context.Context, network, address string) (net.Conn, error) {
		dials++
		if network != "tcp" || address != "192.0.2.4:443" {
			t.Error("unexpected dial")
		}
		return nil, want
	}
	if dial, err := gatewayDial(cmd, time.Second, true, true, raw); err != nil || dial != nil || requests != 0 {
		t.Fatal("unexpected Gateway for personal profile")
	}
	config.AppConfig.Organization = "acme"
	dial, err := gatewayDial(cmd, time.Second, true, true, raw)
	if err != nil || dial == nil || requests != 1 {
		t.Fatalf("could not load policy: %v", err)
	}
	if _, err := dial(t.Context(), "tcp", "192.0.2.4:443"); !errors.Is(err, want) || dials != 1 {
		t.Fatal("literal IP must go directly to the tunnel dialer")
	}
	if dial, err := gatewayDial(cmd, time.Second, true, true, raw); err == nil || dial != nil || requests != 2 || dials != 1 {
		t.Fatal("policy retrieval failure must stop startup, never reuse stale settings")
	}
}
