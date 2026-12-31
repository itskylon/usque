package cmd

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Diniboy1123/usque/internal"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCheckRelease(t *testing.T) {
	for _, tc := range []struct {
		tag, current string
		want         bool
	}{
		{"v1.10.0", "v1.9.9", true}, {"v1.1.1", "v1.1.1", false}, {"v1.2.1", "v1.3.0", false}, {"v1.0.0", "dev", true}, {"v1.2.0-alpha", "dev", false}, {"../bad", "dev", false},
	} {
		if newer(tc.tag, tc.current) != tc.want {
			t.Errorf("wrong version decision: %v", tc)
		}
	}
	old := releaseHTTP
	defer func() { releaseHTTP = old }()
	for _, tc := range []struct {
		code       int
		body, want string
		fail       bool
	}{
		{404, "", "", false}, {403, "", "", true}, {200, `{"tag_name":"v1.2.3"}`, "v1.2.3", false}, {200, `{"tag_name":"v1.2.3","draft":true}`, "", true}, {200, `{"tag_name":"main"}`, "", true},
	} {
		releaseHTTP = &http.Client{Transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != releaseAPI || req.Header.Get("Authorization") != "" {
				t.Fatal("wrong request")
			}
			return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		tag, err := latestVersion(context.Background())
		if (err != nil) != tc.fail || tag != tc.want {
			t.Fatalf("tag=%q, err=%v", tag, err)
		}
	}
}

func TestReleaseIntegrity(t *testing.T) {
	for _, name := range []string{"usque", "../usque", "config.json"} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		f, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(f, "example")
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(t.TempDir(), "usque")
		if err = extractUpdate(b.Bytes(), "bad", dest); err == nil {
			t.Fatal("accepted invalid checksum")
		}
		err = extractUpdate(b.Bytes(), fmt.Sprintf("%x  %s\n", sha256.Sum256(b.Bytes()), macArchive), dest)
		if (err == nil) != (name == "usque") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// No company accounts, network requests or real proxy ports. The test
// exercises the same start/stop, socket registration and SOCKS greeting
// used during upgrades, including a build that cannot launch its service.
func TestUpdateLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("builds real CLI")
	}
	home, err := os.MkdirTemp("/tmp", "u-up-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(home) }()
	home, err = filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".local", "bin")
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "usque")
	backup := filepath.Join(dir, ".usque-previous")
	stage := filepath.Join(dir, "stage")
	if err = os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	candidate := filepath.Join(stage, "usque")
	for path, tag := range map[string]string{bin: "v1.0.0", candidate: "v1.1.0"} {
		c := exec.CommandContext(t.Context(), "go", "build", "-ldflags", "-X github.com/Diniboy1123/usque/cmd.version="+tag, "-o", path, "..")
		if out, e := c.CombinedOutput(); e != nil {
			t.Fatalf("build: %v %s", e, out)
		}
		if out, e := exec.CommandContext(t.Context(), "/usr/bin/codesign", "-f", "-s", "-", path).CombinedOutput(); e != nil {
			t.Fatalf("sign: %v %s", e, out)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	key, _, err := internal.GenerateEcKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peer := testPeer(t)
	cfg, err := enrollmentConfig(&peer, key, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.EndpointV4 = "127.0.0.1"
	original, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(home, "custom.json")
	if err = os.WriteFile(profile, original, 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	p := strconv.Itoa(port)
	defer func() { _ = serviceCommand(bin, "stop", "-p", p) }()
	run := func(args ...string) {
		t.Helper()
		if out, e := exec.CommandContext(t.Context(), bin, args...).CombinedOutput(); e != nil {
			t.Fatalf("%v %v: %s", args, e, out)
		}
	}
	current := func(want string) []instance {
		t.Helper()
		tag, e := inspectBinary(t.Context(), bin)
		if e != nil || tag != want {
			t.Fatalf("want %s got %s (%v)", want, tag, e)
		}
		list, e := managedProxies(bin, os.Stderr)
		if e != nil || len(list) != 1 || list[0].Port != port || list[0].Config != profile {
			t.Fatalf("managed proxies %+v %v", list, e)
		}
		if e = checkSOCKS(list[0]); e != nil {
			t.Fatal(e)
		}
		if data, e := os.ReadFile(profile); e != nil || !bytes.Equal(data, original) {
			t.Fatal("changed profile")
		}
		return list
	}
	run("start", "-p", p, "-c", profile)
	before := current("v1.0.0")
	if err = replaceCLI(bin, candidate, backup, before, io.Discard); err != nil {
		t.Fatal(err)
	}
	current("v1.1.0")
	run("rollback")
	list := current("v1.0.0")
	if err = os.WriteFile(candidate, []byte("#!/bin/sh\nexit 11\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = replaceCLI(bin, candidate, backup, list, io.Discard); err == nil || !strings.Contains(err.Error(), "restored previous version and proxy state") {
		t.Fatalf("expected full recovery, got %v", err)
	}
	current("v1.0.0")
	run("rollback")
	current("v1.1.0")
}
