package cmd

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Keep CGO_ENABLED=0 builds self-contained. A transient app bundle provides
// the presentation context for macOS AuthenticationServices. It registers no
// system-wide URL handler and receives no credentials on its command line.
//
//go:embed login.swift
var loginSwift string

const loginPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.github.usque.cli.login</string>
<key>CFBundleName</key><string>Usque Login</string>
<key>CFBundleExecutable</key><string>UsqueLogin</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSUIElement</key><true/>
</dict></plist>`

func buildLoginHelper(ctx context.Context, dir string) (string, error) {
	contents := filepath.Join(dir, "Usque Login.app", "Contents")
	executable := filepath.Join(contents, "MacOS", "UsqueLogin")
	if err := os.MkdirAll(filepath.Dir(executable), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(contents, "Info.plist"), []byte(loginPlist), 0600); err != nil {
		return "", err
	}
	build := exec.CommandContext(ctx, "/usr/bin/swiftc", "-parse-as-library", "-swift-version", "5", "-o", executable, "-")
	build.Dir = dir
	build.Stdin = strings.NewReader(loginSwift)
	if err := build.Run(); err != nil {
		return "", errors.New("could not build the sign-in window, check Xcode Command Line Tools (xcode-select --install)")
	}
	// Sign the complete temporary bundle, including its Info.plist.
	sign := exec.CommandContext(ctx, "/usr/bin/codesign", "--force", "--sign", "-", filepath.Dir(contents))
	if err := sign.Run(); err != nil {
		return "", errors.New("could not sign the macOS login helper")
	}
	return executable, nil
}

func macSignIn(ctx context.Context, team string) (string, string, error) {
	version, err := exec.CommandContext(ctx, "/usr/bin/sw_vers", "-productVersion").Output()
	if err != nil || len(strings.TrimSpace(string(version))) == 0 {
		return "", "", errors.New("could not read the macOS version")
	}
	dir, err := os.MkdirTemp("", "usque-login-")
	if err != nil {
		return "", "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	executable, err := buildLoginHelper(ctx, dir)
	if err != nil {
		return "", "", err
	}
	browser := exec.CommandContext(ctx, executable, team)
	browser.Dir = dir
	browser.Stderr = io.Discard
	result, err := browser.Output()
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	if err != nil {
		if browser.ProcessState != nil && browser.ProcessState.ExitCode() == 2 {
			return "", "", errors.New("browser login cancelled")
		}
		return "", "", errors.New("macOS browser login failed, run from an interactive Mac desktop session")
	}
	return string(result), strings.TrimSpace(string(version)), nil
}

func init() {
	rootCmd.AddCommand(newLoginCommand(macSignIn))
}
