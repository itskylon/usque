package cmd

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const testRefresh = "https://acme.cloudflareaccess.com/cdn-cgi/access/refresh-identity"

func TestSessionClassify(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		code                   int
		location, header, body string
		want                   accessSignal
	}{
		{"app login", 302, "/users/sign_in", "", "", appResponse},
		{"jenkins", 403, "", "X-Jenkins", "", appResponse},
		{"app 403", 403, "", "", "", unknownAccess},
		{"cloudflare cdn", 403, "", "CF-Ray", "permission denied", unknownAccess},
		{"access block", 403, "", "CF-Ray", "<title>Forbidden · Cloudflare Access</title>", accessDenied},
		{"refresh link", 403, "", "CF-Ray", `Cloudflare Access <a href="` + testRefresh + `">`, refreshRequired},
		{"unrelated text", 403, "", "CF-Ray", "Cloudflare Access " + testRefresh, accessDenied},
		{"unrelated path", 403, "", "CF-Ray", `Cloudflare Access <a href="` + testRefresh + `-other">`, accessDenied},
		{"server failure", 503, "", "", "", unknownAccess},
		{"refresh", 302, testRefresh + "?token=private", "", "", refreshRequired},
		{"access", 302, "https://acme.cloudflareaccess.com/cdn-cgi/access/login/git.example.org?token=private", "", "", accessLogin},
		{"wrong org", 302, "https://other.cloudflareaccess.com" + refreshPath, "", "", unknownAccess},
		{"deceptive", 302, "https://acme.cloudflareaccess.com.evil.test" + refreshPath, "", "", unknownAccess},
		{"credentials", 302, "https://user@acme.cloudflareaccess.com" + refreshPath, "", "", unknownAccess},
		{"plain http", 302, "http://acme.cloudflareaccess.com" + refreshPath, "", "", unknownAccess},
		{"false prefix", 302, testRefresh + "-evil", "", "", unknownAccess},
		{"login query", 302, "https://evil.test/?next=" + testRefresh, "", "", unknownAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &healthMonitor{hosts: []string{"git.example.org"}, session: newSessionMonitor("acme", 1, false)}
			client := healthClient("127.0.0.1:1")
			gets := 0
			client.Transport = stubTransport(func(r *http.Request) *http.Response {
				if r.URL.String() != "https://git.example.org/" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
					t.Error("probe followed redirect or used credentials")
				}
				res := response(tc.code, "")
				res.Request = r
				if r.Method == "GET" {
					gets++
					return response(tc.code, tc.body)
				}
				if tc.header != "" {
					res.Header.Set(tc.header, "1")
				}
				if tc.location != "" {
					res.Header.Set("Location", tc.location)
				}
				return res
			})
			codes, signals := h.probe(t.Context(), client)
			if codes[0] != tc.code || signals[0] != tc.want || gets > 1 || (gets == 1) != (tc.body != "") {
				t.Fatalf("codes %v signals %v GETs %d", codes, signals, gets)
			}
		})
	}
}

func TestSessionRecovery(t *testing.T) {
	s := newSessionMonitor("Acme", 2, true)
	s.auto = true // exercise macOS behavior on every test host
	now := time.Now()
	var opens, notices int
	s.open = func(_ context.Context, target string) error {
		opens++
		if target != testRefresh {
			t.Errorf("unexpected refresh target %q", target)
		}
		return nil
	}
	s.notify = func(string) { notices++ }
	round := func(a, b accessSignal) time.Duration {
		now = now.Add(time.Minute)
		return s.observe(t.Context(), now, []accessSignal{a, b}, healthInterval)
	}
	round(appResponse, appResponse)
	round(accessLogin, appResponse)
	round(appResponse, accessLogin)
	if opens != 0 || notices != 0 {
		t.Fatal("combined different hosts")
	}
	if next := round(appResponse, accessLogin); next != verifyInterval || opens != 1 || notices != 1 {
		t.Fatal("did not open once and start rechecking")
	}
	round(appResponse, unknownAccess)
	if !strings.Contains(s.status(), "challenge") {
		t.Fatal("inconclusive check erased challenge")
	}
	now = now.Add(time.Hour)
	round(appResponse, accessLogin)
	round(appResponse, accessLogin)
	if opens != 1 || notices != 1 {
		t.Fatal("repeated prompt for same incident")
	}
	if round(appResponse, appResponse) != healthInterval || notices != 2 || !strings.Contains(s.status(), "unverified") {
		t.Fatal("missing recovery")
	}
	round(refreshRequired, appResponse)
	round(refreshRequired, appResponse)
	if opens != 2 {
		t.Fatal("new incident not detected")
	}
	round(appResponse, appResponse)
	round(refreshRequired, appResponse)
	round(refreshRequired, appResponse)
	if opens != 2 {
		t.Fatal("ignored prompt cooldown")
	}
}

func TestSessionNoBlindRefresh(t *testing.T) {
	for _, tc := range []struct {
		signal accessSignal
		auto   bool
	}{
		{accessDenied, true}, {accessLogin, true}, {unknownAccess, true}, {refreshRequired, false},
	} {
		s := newSessionMonitor("acme", 1, tc.auto)
		s.auto = tc.auto
		s.open = func(context.Context, string) error { t.Fatal("unexpected browser"); return nil }
		notices := 0
		s.notify = func(string) { notices++ }
		for range 4 {
			s.observe(t.Context(), time.Now(), []accessSignal{tc.signal}, healthInterval)
		}
		if tc.signal == unknownAccess && notices != 0 || tc.signal != unknownAccess && notices != 1 {
			t.Fatalf("unexpected notifications %d", notices)
		}
	}
	if newSessionMonitor("user@example.org", 1, true) != nil {
		t.Fatal("accepted unsafe team")
	}
}

func TestSessionProfile(t *testing.T) {
	base := filepath.Join(t.TempDir(), "acme")
	for _, enabled := range []bool{false, true} {
		cfg := `{"hosts":["app.example.org"]}`
		if enabled {
			cfg = `{"hosts":["app.example.org"],"auto_reauth":true}`
		}
		if err := os.WriteFile(base+".health.json", []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		h, err := loadHealth(base+".json", "acme")
		if err != nil || h.session == nil || h.session.auto != (enabled && runtime.GOOS == "darwin") {
			t.Fatal("unexpected profile selection")
		}
	}
}

func TestSessionOpenFailure(t *testing.T) {
	s := newSessionMonitor("acme", 1, true)
	s.open = func(context.Context, string) error { return errors.New("sensitive data") }
	if err := s.manual(t.Context()); err == nil || strings.Contains(err.Error(), "sensitive") || !s.checkUntil.IsZero() {
		t.Fatal("unsafe open failure")
	}
}

func TestSessionLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s := newSessionMonitor("acme", 1, true)
		s.auto = true
		var opens, notices, probes atomic.Int32
		s.open = func(context.Context, string) error { opens.Add(1); return nil }
		s.notify = func(string) { notices.Add(1) }
		h := &healthMonitor{hosts: []string{"git.example.org"}, session: s, reconnect: make(chan struct{}, 1)}
		client := healthClient("127.0.0.1:1")
		client.Transport = stubTransport(func(r *http.Request) *http.Response {
			if probes.Add(1) > 3 {
				return response(200, "")
			}
			res := response(302, "")
			res.Request = r
			res.Header.Set("Location", testRefresh)
			return res
		})
		go h.run(ctx, client)
		check := func(after time.Duration, wantProbes, wantOpens, wantNotices int32) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			if probes.Load() != wantProbes || opens.Load() != wantOpens || notices.Load() != wantNotices || len(h.reconnect) != 0 {
				t.Fatalf("probes %d, opens %d, notifications %d, reconnects %d", probes.Load(), opens.Load(), notices.Load(), len(h.reconnect))
			}
		}
		check(5*time.Second, 1, 0, 0)
		check(15*time.Second, 2, 1, 1)
		check(15*time.Second, 3, 1, 1)
		check(15*time.Second, 4, 1, 2)
		check(59*time.Second, 4, 1, 2)
		check(time.Second, 5, 1, 2)
	})
}
