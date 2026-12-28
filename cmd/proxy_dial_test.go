package cmd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPProxyUsesSelectedDialer(t *testing.T) {
	for _, tc := range []struct {
		name, method, url, target string
		handler                   func(http.ResponseWriter, *http.Request, proxyDial)
	}{
		{"http", http.MethodGet, "http://proxy-target.invalid/path", "proxy-target.invalid:80", handleHTTPProxy},
		{"connect", http.MethodConnect, "proxy-target.invalid:8443", "proxy-target.invalid:8443", handleHTTPSConnect},
		{"l4-http", http.MethodGet, "http://proxy-target.invalid/path", "proxy-target.invalid:80", handleL4HTTPForward},
		{"l4-connect", http.MethodConnect, "proxy-target.invalid:8443", "proxy-target.invalid:8443", handleL4HTTPConnect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				calls = append(calls, network+" "+address)
				return nil, errors.New("Gateway DNS unavailable")
			}
			w := httptest.NewRecorder()
			tc.handler(w, httptest.NewRequest(tc.method, tc.url, nil), dial)
			if len(calls) != 1 || calls[0] != "tcp "+tc.target || w.Code != http.StatusServiceUnavailable {
				t.Fatalf("dial calls %v, response status %d", calls, w.Code)
			}
		})
	}
}

func TestHTTPResolverDialLiteral(t *testing.T) {
	const target = "[2001:db8::42]:8443"
	wantErr := errors.New("test dial")
	dial := httpResolverDial(&net.Resolver{}, func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != target {
			t.Errorf("got %s %s, want tcp %s", network, address, target)
		}
		return nil, wantErr
	})
	if _, err := dial(t.Context(), "tcp", target); !errors.Is(err, wantErr) {
		t.Errorf("unexpected dial error %v", err)
	}
}
