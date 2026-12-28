package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/internal"
	"github.com/spf13/cobra"
)

var (
	teamLabel      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	assertionValue = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)
)

// Compare the entire origin and path. Never return parser errors containing a
// callback URI, and never pass an empty assertion to personal registration.
func loginAssertion(team, callback string) (string, error) {
	invalid := errors.New("invalid Zero Trust login response for this team")
	if len(callback) > 65536 {
		return "", invalid
	}
	origin, raw, found := strings.Cut(callback, "/auth?token=")
	expected := "com.cloudflare.warp://" + team + ".cloudflareaccess.com"
	if !found || len(origin) != len(expected) || !strings.EqualFold(origin, expected) {
		return "", invalid
	}
	token, err := url.QueryUnescape(raw)
	if err != nil || !assertionValue.MatchString(token) {
		return "", invalid
	}
	return token, nil
}

// A browser session returns only to this process. The CLI never takes the
// callback as an argument, persists it, or prints it.
type signInFunc func(ctx context.Context, team string) (callback, osVersion string, err error)

func newLoginCommand(signIn signInFunc) *cobra.Command {
	var output, name, locale string
	var accept bool
	cmd := &cobra.Command{
		Use:           "login <team>",
		Short:         "Sign in to Cloudflare Zero Trust in the browser (macOS)",
		Long:          "Open the macOS sign-in window and enroll a new Zero Trust device.\nSave to config-<team>.json or a new file specified by -c. Existing files are never replaced.",
		Example:       "  usque login acme\n  usque -c config-acme.json account info",
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		// The inherited config flag is our output, never an input for login.
		PersistentPreRun: func(*cobra.Command, []string) {},
		RunE: func(cmd *cobra.Command, args []string) error {
			if !teamLabel.MatchString(args[0]) {
				return errors.New("enter a single Zero Trust team name, without a URL or domain")
			}
			team := strings.ToLower(args[0])
			path := "config-" + team + ".json"
			if cmd.Flags().Changed("config") {
				path = output
			}
			if path == "" {
				return errors.New("config path is required")
			}
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("%s already exists, use -c with a new filename to enroll another device", path)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if !accept {
				cmd.PrintErrf("Enroll this Mac in %s and accept Cloudflare's Terms of Service (https://www.cloudflare.com/application/terms/)? [y/N] ", team)
				var answer string
				if _, err := fmt.Fscanln(cmd.InOrStdin(), &answer); err != nil || !strings.EqualFold(answer, "y") {
					return errors.New("login cancelled before registration")
				}
			}
			if err := login(cmd, signIn, team, path, name, locale); err != nil {
				return err
			}
			cmd.Printf("Zero Trust organization verified: %s\nConfig saved to %s\n", team, path)
			if !cmd.Flags().Changed("config") {
				cmd.Printf("Check this profile with ./usque -c %s account info\n", path)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "config", "c", "", "new config file (default config-<team>.json)")
	cmd.Flags().StringVarP(&name, "name", "n", "", "device name")
	cmd.Flags().StringVarP(&locale, "locale", "l", internal.DefaultLocale, "locale")
	cmd.Flags().BoolVarP(&accept, "accept-tos", "a", false, "accept Cloudflare Terms of Service without prompting")
	return cmd
}

func login(cmd *cobra.Command, signIn signInFunc, team, path, name, locale string) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
	defer stop()
	// Test directory writability before creating a remote device. Publish
	// the complete 0600 file atomically without replacing a racing writer.
	file, err := os.CreateTemp(filepath.Dir(path), "config-login-*.json.tmp")
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()

	cmd.PrintErrf("Opening the browser for %s.cloudflareaccess.com (5 minute timeout)...\n", team)
	browserCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	callback, osVersion, err := signIn(browserCtx, team)
	cancel()
	if err != nil {
		return err
	}
	jwt, err := loginAssertion(team, callback)
	if err != nil {
		return err
	}
	priv, pub, err := internal.GenerateEcKeyPair()
	if err != nil {
		return err
	}
	cmd.PrintErrln("Enrolling the device and checking the Zero Trust organization...")
	device, err := api.RegisterMac(ctx, team, jwt, osVersion, name, locale, pub)
	if err != nil {
		return err
	}
	cfg, err := enrollmentConfig(device, priv, device.Token, team)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(cfg); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Link(file.Name(), path); err != nil {
		return fmt.Errorf("device enrolled but could not save the new configuration: %w", err)
	}
	return nil
}
