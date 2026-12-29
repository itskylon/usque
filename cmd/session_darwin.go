package cmd

import (
	"context"
	"log"
	"os/exec"
	"time"
)

func openSessionBrowser(ctx context.Context, target string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/open", target).Run()
}

func notifySession(message string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		const script = `on run argv
display notification (item 1 of argv) with title "Usque · Zero Trust"
end run`
		if err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script, message).Run(); err != nil {
			log.Print("Zero Trust: macOS notification unavailable")
		}
	}()
}

func init() {
	rootCmd.AddCommand(newControlCommand("reauth"))
}
