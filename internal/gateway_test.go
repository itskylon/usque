package internal

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestGatewayDialContext(t *testing.T) {
	for _, tc := range []struct {
		name, target, want string
		queries            int32
	}{
		{"CNAME", "git.test:8443", "10.1.2.3:8443", 1},
		{"NODATA then AAAA", "ipv6.test:80", "[2001:db8::123]:80", 2},
		{"IPv4 literal", "192.0.2.9:80", "192.0.2.9:80", 0},
		{"IPv6 literal", "[2001:db8::9]:80", "[2001:db8::9]:80", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries, failed atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := queries.Add(1)
				if r.Host != "example.com" || r.TLS.ServerName != "example.com" ||
					r.Method != http.MethodPost || r.RequestURI != "/dns-query" ||
					r.Header.Get("Content-Type") != "application/dns-message" ||
					r.Header.Get("Accept") != "application/dns-message" {
					t.Error("incorrect DoH request or TLS name")
				}
				var msg dnsmessage.Message
				body, err := io.ReadAll(r.Body)
				if err != nil || msg.Unpack(body) != nil || len(msg.Questions) != 1 ||
					msg.Response || !msg.RecursionDesired {
					t.Error("invalid DNS query")
					return
				}
				q := msg.Questions[0]
				host, _, _ := net.SplitHostPort(tc.target)
				if q.Class != dnsmessage.ClassINET || q.Name.String() != host+"." ||
					(n == 1 && q.Type != dnsmessage.TypeA) || (n == 2 && q.Type != dnsmessage.TypeAAAA) {
					t.Errorf("unexpected question %v", q)
				}
				msg.Response = true
				if host == "git.test" {
					alias := dnsmessage.MustNewName("origin.test.")
					msg.Answers = []dnsmessage.Resource{
						gatewayAnswer(dnsmessage.MustNewName("unrelated.test."), &dnsmessage.AResource{A: [4]byte{192, 0, 2, 99}}),
						gatewayAnswer(alias, &dnsmessage.AResource{A: [4]byte{10, 1, 2, 3}}),
						gatewayAnswer(q.Name, &dnsmessage.CNAMEResource{CNAME: alias}),
					}
				} else if q.Type == dnsmessage.TypeAAAA {
					msg.Answers = []dnsmessage.Resource{gatewayAnswer(q.Name, &dnsmessage.AAAAResource{
						AAAA: netip.MustParseAddr("2001:db8::123").As16(),
					})}
				}
				reply, err := msg.Pack()
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				if _, err := w.Write(reply); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()

			ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
			g, err := NewGatewayDialer("example.com", ips, true, true, 3*time.Second,
				func(ctx context.Context, network, address string) (net.Conn, error) {
					switch address {
					case "192.0.2.1:443":
						failed.Add(1)
						return nil, errors.New("unreachable")
					case "192.0.2.2:443":
						return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
					case tc.want:
						c, peer := net.Pipe()
						_ = peer.Close()
						return c, nil
					default:
						t.Errorf("unexpected tunnel dial %s", address)
						return nil, errors.New("unexpected destination")
					}
				})
			if err != nil {
				t.Fatal(err)
			}
			defer g.client.CloseIdleConnections()
			g.client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			conn, err := g.DialContext(t.Context(), "tcp", tc.target)
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			if queries.Load() != tc.queries || (failed.Load() > 0) != (tc.queries > 0) {
				t.Fatalf("got %d queries and %d first-endpoint failures", queries.Load(), failed.Load())
			}
		})
	}
}

func gatewayAnswer(name dnsmessage.Name, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: body}
}

type gatewayRoundTrip func(*http.Request) (*http.Response, error)

func (f gatewayRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGatewayFailsClosed(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"refused", "Refused"}, {"malformed", "invalid"}, {"mismatch", "invalid"},
		{"truncated", "invalid"}, {"wrong type", "content type"}, {"redirect", "HTTP 302"},
		{"timeout", "deadline exceeded"}, {"transport", "HTTPS connection failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := NewGatewayDialer("tenant.test", nil, true, true, 50*time.Millisecond,
				func(context.Context, string, string) (net.Conn, error) {
					t.Error("unexpected fallback to tunnel dialer")
					return nil, errors.New("unexpected dial")
				})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			g.client.Transport = gatewayRoundTrip(func(r *http.Request) (*http.Response, error) {
				defer func() { _ = r.Body.Close() }()
				calls++
				if calls > 1 {
					return nil, errors.New("unexpected retry")
				}
				body, err := io.ReadAll(r.Body)
				var msg dnsmessage.Message
				if err != nil || msg.Unpack(body) != nil {
					t.Fatal("invalid DNS request")
				}
				msg.Response = true
				resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
				resp.Header.Set("Content-Type", "application/dns-message")
				switch tc.name {
				case "refused":
					msg.RCode = dnsmessage.RCodeRefused
				case "mismatch":
					msg.Questions[0].Name = dnsmessage.MustNewName("other.test.")
				case "truncated":
					msg.Truncated = true
				case "wrong type":
					resp.Header.Set("Content-Type", "text/html")
				case "redirect":
					resp.StatusCode = http.StatusFound
					resp.Header.Set("Location", "https://other.test/")
				case "timeout":
					<-r.Context().Done()
					return nil, r.Context().Err()
				case "transport":
					return nil, errors.New("tenant.test private endpoint")
				}
				wire, err := msg.Pack()
				if err != nil {
					t.Fatal(err)
				}
				if tc.name == "malformed" {
					wire = wire[:3]
				}
				resp.Body = io.NopCloser(bytes.NewReader(wire))
				return resp, nil
			})
			_, err = g.DialContext(t.Context(), "tcp", "git.test:443")
			wantFailure := tc.name == "timeout" || tc.name == "transport"
			if (g.TransportFailures() == 1) != wantFailure || IsGatewayTransportError(err) != wantFailure {
				t.Fatalf("unexpected transport failure classification: %v, %d", err, g.TransportFailures())
			}
			if calls != 1 || err == nil || !strings.Contains(err.Error(), tc.want) ||
				strings.Contains(err.Error(), "tenant.test") || strings.Contains(err.Error(), "git.test") {
				t.Fatalf("got %d requests and error %v, want one request and %q", calls, err, tc.want)
			}
		})
	}
}

func TestGatewayProbeUsesPolicyAndResetsStreak(t *testing.T) {
	for _, ipv4 := range []bool{true, false} {
		g, err := NewGatewayDialer("tenant.test", nil, ipv4, !ipv4, time.Second,
			func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("probe must not connect to the resolved host")
				return nil, nil
			})
		if err != nil {
			t.Fatal(err)
		}
		g.client.Transport = gatewayRoundTrip(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			return nil, errors.New("simulated TLS failure")
		})
		for range 2 {
			if err := g.Probe(t.Context()); !IsGatewayTransportError(err) {
				t.Fatalf("missing probe failure: %v", err)
			}
		}
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		_ = g.Probe(canceled)
		if g.TransportFailures() != 2 {
			t.Fatalf("caller cancellation changed streak: %d", g.TransportFailures())
		}
		g.client.Transport = gatewayRoundTrip(func(r *http.Request) (*http.Response, error) {
			defer func() { _ = r.Body.Close() }()
			var m dnsmessage.Message
			body, err := io.ReadAll(r.Body)
			if err != nil || m.Unpack(body) != nil || len(m.Questions) != 1 || r.URL.String() != "https://tenant.test/dns-query" {
				t.Fatal("invalid probe")
			}
			q := m.Questions[0]
			if q.Name.String() != "cloudflare.com." || (ipv4 && q.Type != dnsmessage.TypeA) || (!ipv4 && q.Type != dnsmessage.TypeAAAA) {
				t.Fatalf("unexpected question: %v", q)
			}
			m.Response = true
			if ipv4 {
				m.Answers = []dnsmessage.Resource{gatewayAnswer(q.Name, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}})}
			} else {
				m.Answers = []dnsmessage.Resource{gatewayAnswer(q.Name, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::2").As16()})}
			}
			wire, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {dnsMediaType}}, Body: io.NopCloser(bytes.NewReader(wire))}, nil
		})
		if err := g.Probe(t.Context()); err != nil || g.TransportFailures() != 0 {
			t.Fatalf("probe did not restore health: %v, %d", err, g.TransportFailures())
		}
	}
}
