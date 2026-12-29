//go:build !darwin

package cmd

import (
	"context"
	"errors"
)

func openSessionBrowser(context.Context, string) error {
	return errors.New("browser refresh requires macOS")
}

func notifySession(string) {}
