package internal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Both the DoH connection and the resulting application connections use the
// original WARP dialer. Never let the resolver recursively dial through itself.
type GatewayDialer struct {
	dial    func(context.Context, string, string) (net.Conn, error)
	client  *http.Client
	url     string
	ipv4    bool
	ipv6    bool
	timeout time.Duration
}

func NewGatewayDialer(host string, ips []netip.Addr, ipv4, ipv6 bool, timeout time.Duration,
	dial func(context.Context, string, string) (net.Conn, error)) (*GatewayDialer, error) {
	if host == "" || dial == nil || (!ipv4 && !ipv6) {
		return nil, errors.New("invalid Gateway DNS configuration")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var endpoints []string
	for _, ip := range ips {
		if (ip.Is4() && ipv4) || (ip.Is6() && ipv6) {
			endpoints = append(endpoints, net.JoinHostPort(ip.String(), "443"))
		}
	}
	if len(ips) == 0 {
		// Older policies may supply just the hostname. Only that hostname
		// can use the tunnel's bootstrap DNS, never a proxy target.
		endpoints = []string{net.JoinHostPort(host, "443")}
	}
	if len(endpoints) == 0 {
		return nil, errors.New("no Gateway DNS address for the enabled IP families")
	}

	// Keep the verified tenant name in the URL for TLS and HTTP. Resolving
	// this hostname publicly can reach a different resolver than policy.dns.
	transport := &http.Transport{
		ForceAttemptHTTP2: true, DisableCompression: true,
		IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != net.JoinHostPort(host, "443") {
				return nil, errors.New("unexpected Gateway DNS destination")
			}
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			deadline, _ := ctx.Deadline()
			for i, endpoint := range endpoints {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(endpoints)-i))
				c, err := dial(attempt, network, endpoint)
				stop()
				if err == nil {
					return c, nil
				}
			}
			return nil, errors.New("no reachable Gateway DNS endpoints")
		},
	}
	return &GatewayDialer{
		dial: dial, ipv4: ipv4, ipv6: ipv6, timeout: timeout,
		url: "https://" + host + "/dns-query",
		client: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// URL returns the verified Gateway endpoint used for DoH requests.
func (g *GatewayDialer) URL() string { return g.url }

// CloseIdleConnections drops pooled DoH connections without interrupting active requests.
func (g *GatewayDialer) CloseIdleConnections() {
	g.client.CloseIdleConnections()
}

// DialContext accepts a proxy destination, preserving literal IPs and ports.
// Try IPv4 first so an IPv4-only private hostname needs just one DoH exchange.
func (g *GatewayDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return g.dial(ctx, network, address)
	}
	if host == "" || strings.ContainsAny(host, ":%") {
		return nil, errors.New("invalid Gateway DNS name")
	}
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, errors.New("invalid Gateway DNS name")
	}

	var dialErr error
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		if typ == dnsmessage.TypeA && (!g.ipv4 || strings.HasSuffix(network, "6")) ||
			typ == dnsmessage.TypeAAAA && (!g.ipv6 || strings.HasSuffix(network, "4")) {
			continue
		}
		queryCtx, cancel := context.WithTimeout(ctx, g.timeout)
		ips, err := g.lookup(queryCtx, name, typ)
		cancel()
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			c, err := g.dial(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return c, nil
			}
			dialErr = err
		}
	}
	if dialErr != nil {
		return nil, dialErr
	}
	return nil, errors.New("no usable addresses returned by Gateway DNS")
}

const dnsMediaType = "application/dns-message"

func (g *GatewayDialer) lookup(ctx context.Context, name dnsmessage.Name, typ dnsmessage.Type) ([]netip.Addr, error) {
	q := dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	wire, err := query.Pack()
	if err != nil {
		return nil, errors.New("invalid Gateway DNS query")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(wire))
	if err != nil {
		return nil, errors.New("invalid Gateway DNS endpoint")
	}
	req.Header.Set("Content-Type", dnsMediaType)
	req.Header.Set("Accept", dnsMediaType)
	resp, err := g.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("querying Gateway DNS: %w", ctx.Err())
		}
		// Transport errors may contain the tenant identifier or endpoint.
		return nil, errors.New("relay to Gateway DNS: HTTPS connection failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected Gateway DNS response: HTTP %d", resp.StatusCode)
	}
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if media != dnsMediaType {
		return nil, errors.New("invalid Gateway DNS response content type")
	}
	var reply dnsmessage.Message
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(body) > 65535 || reply.Unpack(body) != nil || !reply.Response || reply.Truncated ||
		reply.ID != query.ID || reply.OpCode != 0 || len(reply.Questions) != 1 || reply.Questions[0] != q {
		return nil, errors.New("invalid Gateway DNS response")
	}
	if reply.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("querying Gateway DNS: %s", reply.RCode)
	}
	return gatewayAddresses(q, reply.Answers)
}

// Only accept addresses for this question or a CNAME in its answer chain.
func gatewayAddresses(q dnsmessage.Question, answers []dnsmessage.Resource) ([]netip.Addr, error) {
	owner := q.Name.String()
	for range 16 {
		var ips []netip.Addr
		var alias string
		for _, rr := range answers {
			if rr.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(rr.Header.Name.String(), owner) {
				continue
			}
			switch rec := rr.Body.(type) {
			case *dnsmessage.CNAMEResource:
				alias = rec.CNAME.String()
			case *dnsmessage.AResource:
				if q.Type == dnsmessage.TypeA {
					ips = append(ips, netip.AddrFrom4(rec.A))
				}
			case *dnsmessage.AAAAResource:
				if q.Type == dnsmessage.TypeAAAA {
					ips = append(ips, netip.AddrFrom16(rec.AAAA))
				}
			}
		}
		if alias == "" {
			return ips, nil
		}
		owner = alias
	}
	return nil, errors.New("invalid Gateway DNS alias chain")
}
