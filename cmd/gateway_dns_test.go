package cmd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Diniboy1123/usque/api"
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
	if policy, err := newGatewayPolicy(cmd, time.Second, true, true, raw); err != nil || policy != nil || requests != 0 {
		t.Fatal("unexpected Gateway for personal profile")
	}
	config.AppConfig.Organization = "acme"
	policy, err := newGatewayPolicy(cmd, time.Second, true, true, raw)
	if err != nil || policy == nil || requests != 1 {
		t.Fatalf("could not load policy: %v", err)
	}
	if _, err := policy.dial()(t.Context(), "tcp", "192.0.2.4:443"); !errors.Is(err, want) || dials != 1 {
		t.Fatal("literal IP must go directly to the tunnel dialer")
	}
	if policy, err := newGatewayPolicy(cmd, time.Second, true, true, raw); err == nil || policy != nil || requests != 2 || dials != 1 {
		t.Fatal("policy retrieval failure must stop startup, never reuse stale settings")
	}
}

// Keep the same function that SOCKS/HTTP received at startup throughout the
// test. A status-only refresh must not pass if real dials keep the old IP.
func TestGatewayPolicyLiveRotation(t *testing.T) {
	old := config.AppConfig
	t.Cleanup(func() { config.AppConfig = old })
	config.AppConfig = config.Config{ID: "device", AccessToken: "private-token", Organization: "acme"}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	const original = `{"id":"device","account":{"organization":"acme"},"policy":{"gateway_unique_id":"one","dns":{"doh_ips":["104.16.0.1"]}}}`
	body := original
	stubAPI(t, func(r *http.Request) *http.Response {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer private-token" {
			t.Error("unexpected policy request")
		}
		if body == "" {
			return response(403, "private-token")
		}
		return response(200, body)
	})
	attempts := make(chan string, 10)
	p, err := newGatewayPolicy(cmd, time.Second, true, false,
		func(_ context.Context, _, address string) (net.Conn, error) {
			attempts <- address
			return nil, errors.New("unreachable")
		})
	if err != nil {
		t.Fatal(err)
	}
	dial := p.dial()
	check := func(expected string) {
		t.Helper()
		if _, err := dial(t.Context(), "tcp", "private.test:443"); err == nil {
			t.Fatal("unexpected DNS success")
		}
		if len(attempts) != 1 || <-attempts != expected+":443" {
			t.Fatalf("expected only verified endpoint %s", expected)
		}
	}
	check("104.16.0.1")
	originalState := p.current.Load()
	for _, invalid := range []string{"", strings.Replace(original, "acme", "other", 1),
		strings.Replace(original, "104.16.0.1", "2606:4700:4700::1111", 1)} {
		body = invalid
		if err := p.refresh(t.Context()); err == nil {
			t.Fatal("accepted invalid policy")
		}
		s := p.current.Load()
		if s.dialer != originalState.dialer || s.fetched != originalState.fetched || s.failed.IsZero() ||
			!strings.Contains(p.status(), "stale") || strings.Contains(p.status(), "private-token") {
			t.Fatalf("lost valid policy: %s", p.status())
		}
		check("104.16.0.1")
	}
	body = original
	if err := p.refresh(t.Context()); err != nil || p.current.Load().dialer != originalState.dialer ||
		!strings.Contains(p.status(), "active") || strings.Contains(p.status(), "failed") {
		t.Fatalf("unchanged policy recovery: %s, %v", p.status(), err)
	}
	body = strings.Replace(original, "104.16.0.1", "104.16.0.2", 1)
	if err := p.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("104.16.0.2")
	body = strings.Replace(body, "one", "two", 1)
	if err := p.refresh(t.Context()); err != nil || !strings.Contains(p.status(), "https://two.cloudflare-gateway.com/dns-query") {
		t.Fatalf("tenant rotation failed: %s, %v", p.status(), err)
	}
	check("104.16.0.2")
}

func TestGatewayRefreshSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls atomic.Int32
		p := &gatewayPolicy{
			ipv4: true, reconnect: make(chan struct{}, 1),
			raw: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") },
			fetch: func(ctx context.Context) (api.GatewaySettings, error) {
				n := calls.Add(1)
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 10*time.Second {
					t.Error("missing policy deadline")
				}
				if n == 2 {
					return api.GatewaySettings{}, errors.New("temporary failure")
				}
				return api.GatewaySettings{Host: "one.cloudflare-gateway.com", IPs: []netip.Addr{netip.MustParseAddr("104.16.0.1")}}, nil
			},
		}
		if err := p.refresh(ctx); err != nil {
			t.Fatal(err)
		}
		p.tunnelReady()
		go p.run(ctx, gatewayRefreshInterval)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("initial tunnel duplicated startup fetch")
		}
		time.Sleep(gatewayRefreshInterval)
		synctest.Wait()
		if calls.Load() != 2 || !strings.Contains(p.status(), "stale") {
			t.Fatal("scheduled refresh failed to retain policy")
		}
		p.tunnelReady()
		synctest.Wait()
		if calls.Load() != 3 || !strings.Contains(p.status(), "active") || !p.current.Load().fetched.Equal(time.Now()) {
			t.Fatal("reconnect did not refresh immediately")
		}
		time.Sleep(gatewayRefreshInterval)
		synctest.Wait()
		if calls.Load() != 4 {
			t.Fatal("periodic refresh did not resume")
		}
		cancel()
		synctest.Wait()
		time.Sleep(gatewayRefreshInterval)
		if calls.Load() != 4 {
			t.Fatal("refresh survived proxy shutdown")
		}
	})
}
