package cmd

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	releaseAPI  = "https://api.github.com/repos/itskylon/usque/releases/latest"
	releaseBase = "https://github.com/itskylon/usque/releases/download/"
	macArchive  = "usque-macos-universal.zip"
)

var stableTag = regexp.MustCompile(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func versionParts(tag string) []int {
	var parts []int
	for _, s := range strings.Split(strings.TrimPrefix(tag, "v"), ".") {
		n, _ := strconv.Atoi(s)
		parts = append(parts, n)
	}
	return parts
}

func newer(tag, installed string) bool {
	return stableTag.MatchString(tag) && (!stableTag.MatchString(installed) ||
		slices.Compare(versionParts(tag), versionParts(installed)) > 0)
}

var releaseHTTP = &http.Client{
	Timeout: 90 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.Scheme != "https" {
			return errors.New("unexpected release redirect")
		}
		return nil
	},
}

// Only use fixed repository URLs. Never send profile credentials or tokens.
func releaseData(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := releaseHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GitHub download failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound && url == releaseAPI {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("empty, unreadable or oversized release data")
	}
	return data, nil
}

func latestVersion(ctx context.Context) (string, error) {
	data, err := releaseData(ctx, releaseAPI, 1<<20)
	if err != nil || data == nil {
		return "", err
	}
	var release struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if json.Unmarshal(data, &release) != nil || !stableTag.MatchString(release.Tag) || release.Draft || release.Prerelease {
		return "", errors.New("expected a stable vMAJOR.MINOR.PATCH release")
	}
	return release.Tag, nil
}

func downloadUpdate(ctx context.Context, tag, dest string) error {
	url := releaseBase + tag + "/" + macArchive
	sum, err := releaseData(ctx, url+".sha256", 256)
	if err != nil {
		return err
	}
	body, err := releaseData(ctx, url, 64<<20)
	if err != nil {
		return err
	}
	return extractUpdate(body, string(sum), dest)
}

func extractUpdate(body []byte, checksum, dest string) error {
	if strings.TrimSpace(checksum) != fmt.Sprintf("%x  %s", sha256.Sum256(body), macArchive) {
		return errors.New("SHA-256 mismatch; update rejected")
	}
	z, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return err
	}
	const limit = 128 << 20
	if len(z.File) != 1 || z.File[0].Name != "usque" || !z.File[0].Mode().IsRegular() || z.File[0].UncompressedSize64 > limit {
		return errors.New("unexpected macOS package contents")
	}
	r, err := z.File[0].Open()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0755)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(r, limit+1))
	err = f.Close()
	if copyErr != nil || n == 0 || n > limit {
		return errors.New("invalid macOS executable")
	}
	return err
}

func inspectBinary(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "--all-architectures", path).Run(); err != nil {
		return "", errors.New("macOS signature verification failed")
	}
	out, err := exec.CommandContext(ctx, path, "version").Output()
	line, _, _ := strings.Cut(string(out), "\n")
	tag, ok := strings.CutPrefix(line, "usque version: ")
	if err != nil || !ok || tag == "" {
		return "", errors.New("cannot verify Usque version")
	}
	return tag, nil
}
