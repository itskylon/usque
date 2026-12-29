package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	refreshPath    = "/cdn-cgi/access/refresh-identity"
	verifyInterval = 15 * time.Second
	verifyWindow   = 5 * time.Minute
	promptCooldown = 30 * time.Minute
)

type accessSignal uint8

const (
	unknownAccess accessSignal = iota
	appResponse
	accessDenied
	accessLogin
	refreshRequired
)

// A browserless probe cannot prove that a user is authenticated. Only
// recognize redirects to the verified tenant, never navigate to a Location.
func accessRedirect(team string, resp *http.Response) accessSignal {
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return unknownAccess
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || u.Scheme != "https" || u.User != nil ||
		!strings.EqualFold(u.Host, team+".cloudflareaccess.com") {
		return unknownAccess
	}
	switch path := u.EscapedPath(); {
	case path == refreshPath:
		return refreshRequired
	case path == "/cdn-cgi/access/login" || strings.HasPrefix(path, "/cdn-cgi/access/login/"):
		return accessLogin
	}
	return unknownAccess
}

func classifyAccess(ctx context.Context, client *http.Client, team, host string, resp *http.Response) accessSignal {
	if signal := accessRedirect(team, resp); signal != unknownAccess {
		return signal
	}
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusUnauthorized:
		// Jenkins normally serves a 403 at / before application login.
		if resp.Header.Get("X-Jenkins") != "" {
			return appResponse
		}
		if resp.Header.Get("CF-Ray") == "" && !strings.EqualFold(resp.Header.Get("Server"), "cloudflare") {
			return unknownAccess
		}
		// HEAD cannot distinguish a Cloudflare Access page from an app
		// behind Cloudflare. Read a bounded prefix, never store or log it.
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
		if err != nil {
			return unknownAccess
		}
		page, err := client.Do(req)
		if err != nil {
			return unknownAccess
		}
		defer func() { _ = page.Body.Close() }()
		if signal := accessRedirect(team, page); signal != unknownAccess {
			return signal
		}
		if page.StatusCode != 401 && page.StatusCode != 403 {
			return unknownAccess
		}
		body, err := io.ReadAll(io.LimitReader(page.Body, 32<<10))
		if err == nil && bytes.Contains(bytes.ToLower(body), []byte("cloudflare access")) {
			target := "https://" + team + ".cloudflareaccess.com" + refreshPath
			if bytes.Contains(body, []byte(`href="`+target+`"`)) || bytes.Contains(body, []byte("href='"+target+"'")) {
				return refreshRequired
			}
			return accessDenied
		}
	case 301, 302, 303, 307, 308:
		u, err := resp.Location()
		if err == nil && u.Scheme == "https" && strings.EqualFold(u.Host, host) && !strings.HasPrefix(u.Path, "/cdn-cgi/") {
			return appResponse
		}
	default:
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return appResponse
		}
	}
	return unknownAccess
}

type accessHistory struct {
	seenApp  bool
	last     accessSignal
	streak   int
	incident bool
}

type sessionMonitor struct {
	team   string
	auto   bool
	open   func(context.Context, string) error
	notify func(string)
	wake   chan struct{}

	mu         sync.Mutex // shared by the health loop and private control socket
	hosts      []accessHistory
	lastPrompt time.Time
	checkUntil time.Time
	alerted    bool
	attempted  bool
	message    string
}

func newSessionMonitor(team string, hosts int, auto bool) *sessionMonitor {
	if !teamLabel.MatchString(team) || hosts == 0 {
		return nil
	}
	return &sessionMonitor{
		team:    strings.ToLower(team),
		auto:    auto && runtime.GOOS == "darwin",
		hosts:   make([]accessHistory, hosts),
		open:    openSessionBrowser,
		notify:  notifySession,
		wake:    make(chan struct{}, 1),
		message: "waiting for first check",
	}
}

func (s *sessionMonitor) status() string {
	// A browser launch can outlast the control socket discovery deadline.
	if !s.mu.TryLock() {
		return fmt.Sprintf("checking; auto_reauth=%t", s.auto)
	}
	defer s.mu.Unlock()
	return fmt.Sprintf("%s; auto_reauth=%t", s.message, s.auto)
}

func (s *sessionMonitor) manual(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.lastPrompt) < verifyInterval {
		return errors.New("recent refresh request, check your browser or retry in 15 seconds")
	}
	if err := s.launch(ctx, now); err != nil {
		return err
	}
	s.attempted = true
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// Only the organization verified by GatewayDNS can select the refresh URL.
// No device registration, callback capture, cookies or tokens are needed.
func (s *sessionMonitor) launch(ctx context.Context, now time.Time) error {
	s.lastPrompt = now
	if err := s.open(ctx, "https://"+s.team+".cloudflareaccess.com"+refreshPath); err != nil {
		s.message = "could not open the browser; run usque reauth from a desktop session"
		return errors.New(s.message)
	}
	s.checkUntil = now.Add(verifyWindow)
	s.message = "browser opened; authentication unverified"
	log.Print("Zero Trust: opened identity refresh, checking site responses")
	return nil
}

// Track each host separately. A success on another host, an outage or a
// generic HTTP 403 must not clear a previously confirmed challenge.
func (s *sessionMonitor) observe(ctx context.Context, now time.Time, signals []accessSignal, next time.Duration) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	var active, normal int
	var prompt bool
	for i, signal := range signals {
		h := &s.hosts[i]
		if signal != h.last {
			h.last = signal
			h.streak = 0
		}
		h.streak++
		switch signal {
		case appResponse:
			h.seenApp = true
			h.incident = false
			normal++
		case accessLogin, refreshRequired, accessDenied:
			if h.streak >= 2 {
				h.incident = true
				if signal == refreshRequired || signal == accessLogin && h.seenApp {
					prompt = true
				}
			} else {
				next = min(next, verifyInterval)
			}
		}
		if h.incident {
			active++
		}
	}
	switch {
	case active > 0:
		s.message = fmt.Sprintf("Cloudflare Access challenge or denial on %d/%d sites; check sign-in or policy", active, len(signals))
		if !s.alerted {
			s.alerted = true
			log.Print("Zero Trust: ", s.message)
			s.notify("企业站点要求验证或拒绝访问。如需重新认证，请运行 usque reauth。")
		}
		if prompt && s.auto && now.Sub(s.lastPrompt) >= promptCooldown && !s.attempted {
			s.attempted = true
			if err := s.launch(ctx, now); err != nil {
				log.Print("Zero Trust: ", err)
			}
		}
	case normal == len(signals):
		if s.alerted {
			s.notify("企业站点已恢复正常响应。")
			log.Print("Zero Trust: monitored sites responding normally again")
		}
		s.alerted = false
		s.attempted = false
		s.checkUntil = time.Time{}
		s.message = "no Access challenge observed (authentication unverified)"
	default:
		s.message = "unknown (inconclusive site responses)"
	}
	if now.Before(s.checkUntil) {
		s.message += "; rechecking after browser launch"
		next = min(next, verifyInterval)
	}
	return next
}
