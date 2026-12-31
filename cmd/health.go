package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	healthInterval  = time.Minute
	healthTimeout   = 8 * time.Second
	healthThreshold = 3
	healthCooldown  = 10 * time.Minute
)

// A profile opts in locally. Never put the customer's domains into the binary,
// the account JSON or process arguments.
type healthMonitor struct {
	hosts     []string
	session   *sessionMonitor
	reconnect chan struct{}
	summary   atomic.Value // string read concurrently by the control socket

	// Shared by the site checks and Gateway DNS recovery.
	reconnectMu   sync.Mutex
	lastReconnect time.Time
	reconnects    int

	// Written only by the monitoring loop.
	failures  int
	lastState string
}

var healthLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func loadHealth(profile, team string) (*healthMonitor, error) {
	path := strings.TrimSuffix(profile, ".json") + ".health.json"
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Hosts      []string `json:"hosts"`
		AutoReauth bool     `json:"auto_reauth"`
	}
	if json.Unmarshal(data, &cfg) != nil || len(cfg.Hosts) == 0 || len(cfg.Hosts) > 8 {
		return nil, fmt.Errorf("%s: expected 1 to 8 HTTPS hostnames in hosts", path)
	}
	h := &healthMonitor{reconnect: make(chan struct{})}
	for _, host := range cfg.Hosts {
		host = strings.ToLower(host)
		if !strings.Contains(host, ".") || len(host) > 253 || net.ParseIP(host) != nil || slices.Contains(h.hosts, host) {
			return nil, fmt.Errorf("%s: expected distinct domain names without URLs or ports", path)
		}
		for _, label := range strings.Split(host, ".") {
			if !healthLabel.MatchString(label) {
				return nil, fmt.Errorf("%s: invalid health check hostname", path)
			}
		}
		h.hosts = append(h.hosts, host)
	}
	h.session = newSessionMonitor(team, len(h.hosts), cfg.AutoReauth)
	h.summary.Store("waiting for first check")
	return h, nil
}

func healthClient(addr string) *http.Client {
	return &http.Client{
		Timeout: healthTimeout,
		// Force fresh TLS handshakes through this listener. The SOCKS server
		// receives the hostname and performs the same Gateway lookup as users.
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(&url.URL{Scheme: "socks5h", Host: addr}),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Any HTTP response (including a login redirect or an anonymous 403) proves
// that DNS, TCP and TLS worked. Do not follow login flows or log request data.
func (h *healthMonitor) probe(ctx context.Context, client *http.Client) ([]int, []accessSignal) {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	signals := make([]accessSignal, len(h.hosts))
	codes := make([]int, len(h.hosts))
	var wg sync.WaitGroup
	for i, host := range h.hosts {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+host+"/", nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()
			codes[i] = resp.StatusCode
			if h.session != nil {
				signals[i] = classifyAccess(ctx, client, h.session.team, host, resp)
			}
		})
	}
	wg.Wait()
	return codes, signals
}

// Caller holds reconnectMu. Site checks and DNS recovery share one budget.
func (h *healthMonitor) requestReconnectLocked(now time.Time) bool {
	if now.Sub(h.lastReconnect) < healthCooldown {
		return false
	}
	select {
	case h.reconnect <- struct{}{}:
		h.lastReconnect = now
		h.reconnects++
		return true
	default:
		return false
	}
}

func (h *healthMonitor) record(now time.Time, codes []int) time.Duration {
	up := 0
	for _, code := range codes {
		if code != 0 {
			up++
		}
	}
	state := "healthy"
	next := healthInterval
	h.reconnectMu.Lock()
	switch up {
	case 0:
		state = "unreachable"
		h.failures = min(h.failures+1, healthThreshold)
		if now.Sub(h.lastReconnect) < healthCooldown {
			state = "unreachable, reconnect cooldown"
		} else if h.failures == healthThreshold {
			if h.requestReconnectLocked(now) {
				h.failures = 0
				state = "reconnecting"
				next = 15 * time.Second
			} else {
				state = "waiting for tunnel"
			}
		}
	default:
		h.failures = 0
		if up < len(codes) {
			state = "partial"
		}
	}
	reconnects := h.reconnects
	h.reconnectMu.Unlock()
	summary := fmt.Sprintf("%s (%d/%d reachable, consecutive failures %d/%d, reconnects %d, checked %s)",
		state, up, len(codes), h.failures, healthThreshold, reconnects, now.Format("15:04:05"))
	h.summary.Store(summary)
	if h.lastState != state || (up == 0 && h.failures < healthThreshold) {
		log.Printf("SOCKS health: %s; HTTP %v (0 = no response)", summary, codes)
	}
	h.lastState = state
	return next
}

func (h *healthMonitor) run(ctx context.Context, client *http.Client) {
	defer client.CloseIdleConnections()
	var refresh <-chan struct{}
	if h.session != nil {
		refresh = h.session.wake
	}
	// Allow the listener to enter its accept loop before the first request.
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-refresh:
			timer.Reset(verifyInterval)
		case <-timer.C:
			codes, signals := h.probe(ctx, client)
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			next := h.record(now, codes)
			if h.session != nil {
				next = h.session.observe(ctx, now, signals, next)
			}
			timer.Reset(next)
		}
	}
}
