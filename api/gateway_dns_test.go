package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Diniboy1123/usque/internal"
)

type policyTransport func(*http.Request) (*http.Response, error)

func (f policyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGatewayDNS(t *testing.T) {
	const valid = `{"id":"device/one","account":{"organization":"ACME","account_type":"team"},"policy":{"organization":"acme","gateway_unique_id":"Team-007"}}`
	const token = "opaque-device-token"
	original := registrationHTTP
	t.Cleanup(func() { registrationHTTP = original })
	for _, tt := range []struct {
		name, body, want string
	}{
		{"verified", valid, "team-007.cloudflare-gateway.com"},
		{"wrapped", `{"success":true,"result":` + valid + `}`, "team-007.cloudflare-gateway.com"},
		{"optional fields", `{"id":"device/one","account":{"organization":"acme"},"policy":{"gateway_unique_id":"X"}}`, "x.cloudflare-gateway.com"},
		{"other device", strings.Replace(valid, "device/one", "device/two", 1), ""},
		{"other account", strings.Replace(valid, "ACME", "other", 1), ""},
		{"missing account team", strings.Replace(valid, "ACME", "", 1), ""},
		{"other policy", strings.Replace(valid, "acme", "other", 1), ""},
		{"personal", strings.Replace(valid, `"team"`, `"free"`, 1), ""},
		{"no policy", `{"id":"device/one","account":{"organization":"acme"}}`, ""},
		{"empty", strings.Replace(valid, "Team-007", "", 1), ""},
		{"unsuccessful", `{"success":false,"result":` + valid + `}`, ""},
		{"invalid body", token, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := *original
			count := 0
			client.Transport = policyTransport(func(r *http.Request) (*http.Response, error) {
				count++
				if r.Method != http.MethodGet || r.URL.String() != internal.ApiUrl+"/"+internal.ApiVersion+"/reg/device%2Fone" || r.Body != nil {
					t.Fatal("expected a read-only device policy request")
				}
				if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("CF-Access-Jwt-Assertion") != "" || !strings.HasPrefix(r.Header.Get("CF-Client-Version"), "m-") {
					t.Fatal("expected macOS headers and only the device credential")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tt.body))}, nil
			})
			registrationHTTP = &client
			settings, err := GatewayDNS(t.Context(), "device/one", token, "acme")
			if count != 1 || settings.Host != tt.want || settings.IPs != nil || (err == nil) != (tt.want != "") {
				t.Fatalf("requests=%d, host=%q, err=%v", count, settings.Host, err)
			}
			if err != nil && strings.Contains(err.Error(), token) {
				t.Error("response body leaked")
			}
		})
	}
}

func TestGatewayDNSInvalidMetadata(t *testing.T) {
	original := registrationHTTP
	t.Cleanup(func() { registrationHTTP = original })
	requested := false
	client := *original
	client.Transport = policyTransport(func(*http.Request) (*http.Response, error) {
		requested = true
		return nil, fmt.Errorf("private transport details")
	})
	registrationHTTP = &client
	for _, profile := range [][3]string{
		{"", "token", "acme"}, {"bad id", "token", "acme"}, {"id", "", "acme"},
		{"id", "bad\ntoken", "acme"}, {"id", "token", ""}, {"id", "token", "a.b"},
	} {
		if settings, err := GatewayDNS(t.Context(), profile[0], profile[1], profile[2]); err == nil || settings.Host != "" || settings.IPs != nil || requested {
			t.Fatal("invalid profile must be rejected before contacting registration API")
		}
	}
	if settings, err := GatewayDNS(context.Background(), "id", "token", "acme"); settings.Host != "" || settings.IPs != nil || err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("expected sanitized transport error")
	}
}

func TestGatewayDNSHostRejectsMalformedLabels(t *testing.T) {
	original := registrationHTTP
	t.Cleanup(func() { registrationHTTP = original })
	for _, label := range []string{"-start", "end-", "two.labels", "https://other", "user@other", "a:443", "a/b", "ümlaut", strings.Repeat("x", 64)} {
		client := *original
		client.Transport = policyTransport(func(*http.Request) (*http.Response, error) {
			body := fmt.Sprintf(`{"id":"id","account":{"organization":"acme"},"policy":{"gateway_unique_id":%q}}`, label)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		registrationHTTP = &client
		if settings, err := GatewayDNS(t.Context(), "id", "token", "acme"); settings.Host != "" || settings.IPs != nil || err == nil || strings.Contains(err.Error(), label) {
			t.Fatalf("accepted or echoed invalid label %q", label)
		}
	}
}

func TestGatewayDNSBootstrap(t *testing.T) {
	original := registrationHTTP
	t.Cleanup(func() { registrationHTTP = original })
	client := *original
	var addresses string
	client.Transport = policyTransport(func(*http.Request) (*http.Response, error) {
		body := fmt.Sprintf(`{"id":"id","account":{"organization":"acme"},"policy":{"gateway_unique_id":"A","dns":{"doh_ips":%s}}}`, addresses)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	registrationHTTP = &client
	check := func(raw string, want []netip.Addr) {
		t.Helper()
		addresses = raw
		got, err := GatewayDNS(t.Context(), "id", "token", "acme")
		if err != nil || got.Host != "a.cloudflare-gateway.com" || !slices.Equal(got.IPs, want) || (want == nil && got.IPs != nil) {
			t.Fatalf("unexpected settings %+v, err=%v", got, err)
		}
	}
	check(`[]`, nil)
	v4 := netip.MustParseAddr("1.1.1.1")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	check(`["2606:4700:4700::1111","::ffff:1.1.1.1","1.1.1.1","2606:4700:4700::1111"]`, []netip.Addr{v6, v4})
	check("["+strings.Repeat(`"1.1.1.1",`, 15)+`"1.1.1.1"]`, []netip.Addr{v4})
	reject := func(raw string) {
		t.Helper()
		addresses = raw
		got, err := GatewayDNS(t.Context(), "id", "token", "acme")
		if err == nil || got.Host != "" || got.IPs != nil || strings.Contains(err.Error(), "1.1.1.1") {
			t.Fatalf("accepted or echoed invalid bootstrap list %s", raw)
		}
	}
	reject("[" + strings.Repeat(`"1.1.1.1",`, 16) + `"1.1.1.1"]`)
	reject(`"1.1.1.1"`)
	reject(`["1.1.1.1",null]`)
	for _, bad := range []string{
		"", "example.org", "1.1.1.1:443", "::", "0.1.2.3", "127.0.0.1", "::1", "10.0.0.1", "192.168.0.1", "fc00::1",
		"::ffff:127.0.0.1", "169.254.1.2", "fe80::1", "100.64.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
		"192.0.2.1", "198.18.0.1", "198.51.100.42", "203.0.113.2", "2001:db8::1", "3fff::1", "2002::1", "64:ff9b::1",
		"2606:4700:4700::1111%en0", "::ffff:1.1.1.1%en0",
	} {
		reject(fmt.Sprintf(`["1.1.1.1",%q]`, bad))
	}
}
