package cmd

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/txthinking/socks5"
)

func TestHealthProfile(t *testing.T) {
	base := filepath.Join(t.TempDir(), "work")
	h, err := loadHealth(base+".json", "acme")
	if err != nil || h != nil {
		t.Fatal("monitor must be opt-in")
	}
	for _, data := range []string{
		"{", `{"hosts":[]}`, `{"hosts":["a.test","A.test"]}`,
		`{"hosts":["https://a.test/"]}`, `{"hosts":["user@a.test"]}`,
		`{"hosts":["a.test:443"]}`, `{"hosts":["127.0.0.1"]}`,
		`{"hosts":["a..test"]}`, `{"hosts":["-a.test"]}`,
		`{"hosts":["a.test","b.test","c.test","d.test","e.test","f.test","g.test","h.test","i.test"]}`,
	} {
		if err := os.WriteFile(base+".health.json", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if h, err = loadHealth(base+".json", "acme"); err == nil || h != nil {
			t.Fatalf("accepted invalid profile %s", data)
		}
	}
	if err := os.WriteFile(base+".health.json", []byte(`{"hosts":["Git.example.com","ci.example.com"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	h, err = loadHealth(base+".json", "acme")
	if err != nil || !slices.Equal(h.hosts, []string{"git.example.com", "ci.example.com"}) || cap(h.reconnect) != 0 {
		t.Fatalf("unexpected monitor: %v, %v", h, err)
	}
}

func TestHealthReconnect(t *testing.T) {
	// A buffered channel here stands in for a tunnel ready to receive.
	h := &healthMonitor{reconnect: make(chan struct{}, 3)}
	now := time.Unix(1700000000, 0)
	down := []int{0, 0}
	check := func(codes []int, state string, requests int) {
		t.Helper()
		h.record(now, codes)
		if !strings.HasPrefix(h.summary.Load().(string), state+" (") || len(h.reconnect) != requests {
			t.Fatalf("got %s and %d requests, want %s and %d", h.summary.Load(), len(h.reconnect), state, requests)
		}
		now = now.Add(time.Minute)
	}
	check([]int{302, 403}, "healthy", 0)
	check(down, "unreachable", 0)
	check(down, "unreachable", 0)
	check([]int{0, 403}, "partial", 0)
	check(down, "unreachable", 0)
	check(down, "unreachable", 0)
	check(down, "reconnecting", 1)
	check([]int{200, 302}, "healthy", 1)
	for now.Before(h.lastReconnect.Add(healthCooldown)) {
		check(down, "unreachable, reconnect cooldown", 1)
	}
	check(down, "reconnecting", 2)
	if h.reconnects != 2 || h.failures != 0 {
		t.Fatalf("reconnects %d, failures %d", h.reconnects, h.failures)
	}
}

func TestHealthNoQueuedReset(t *testing.T) {
	h := &healthMonitor{reconnect: make(chan struct{})}
	for range 4 {
		h.record(time.Now(), []int{0, 0})
	}
	if h.reconnects != 0 || !h.lastReconnect.IsZero() || h.lastState != "waiting for tunnel" {
		t.Fatal("reset queued with no active tunnel")
	}
	h.record(time.Now(), []int{200, 200})
	if h.lastState != "healthy" || h.failures != 0 {
		t.Fatal("healthy round did not reset the failure streak")
	}
}

// Terminate TLS at a fake loopback SOCKS proxy. Only the proxy may resolve
// the name, and redirects must never send a second request.
func TestHealthThroughSOCKS(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client := healthClient(ln.Addr().String())
	client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	h := &healthMonitor{hosts: []string{"example.com"}}
	for _, code := range []int{302, 403} {
		done := make(chan error, 1)
		go func() { done <- serveHealthProbe(ln, server.TLS, code) }()
		got, _ := h.probe(t.Context(), client)
		if got[0] != code {
			t.Fatalf("expected HTTP %d, got %v", code, got)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	_ = ln.Close()
	if got, _ := h.probe(t.Context(), client); got[0] != 0 {
		t.Fatalf("unexpected response with proxy offline: %v", got)
	}
}

func serveHealthProbe(ln net.Listener, cfg *tls.Config, code int) error {
	c, err := ln.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = socks5.NewNegotiationRequestFrom(c); err != nil {
		return err
	}
	if _, err = socks5.NewNegotiationReply(0).WriteTo(c); err != nil {
		return err
	}
	r, err := socks5.NewRequestFrom(c)
	if err != nil {
		return err
	}
	if r.Cmd != socks5.CmdConnect || r.Address() != "example.com:443" {
		return fmt.Errorf("unexpected SOCKS request: %v", r)
	}
	if _, err = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return err
	}
	conn := tls.Server(c, cfg)
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return err
	}
	_ = req.Body.Close()
	if req.Method != "HEAD" || req.RequestURI != "/" || req.Host != "example.com" || req.Header.Get("Cookie") != "" {
		return fmt.Errorf("unexpected probe: %v", req)
	}
	_, err = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code, http.StatusText(code))
	return err
}

type healthFailureTransport struct{}

func (healthFailureTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("simulated TLS failure")
}

func TestHealthLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		h := &healthMonitor{hosts: []string{"a.example.com", "b.example.com"}, reconnect: make(chan struct{})}
		started := time.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.run(ctx, &http.Client{Transport: healthFailureTransport{}})
		}()
		select {
		case <-h.reconnect:
			if time.Since(started) != 125*time.Second {
				t.Fatalf("unexpected reset after %s", time.Since(started))
			}
		case <-time.After(3 * time.Minute):
			t.Fatal("no reset")
		}
		synctest.Wait()
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if h.failures != 1 || h.reconnects != 1 {
			t.Fatal("expected one recovery probe")
		}
		cancel()
		<-done
	})
}
