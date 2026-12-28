package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/Diniboy1123/usque/internal"
	"github.com/Diniboy1123/usque/models"
)

// Never forward an Access assertion (a custom header) to a redirect target.
var registrationHTTP = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type registrationClient struct {
	macOS bool
}

var visibleASCII = regexp.MustCompile(`^[!-~]+$`)

func validateDeviceID(id string) error {
	if id == "" {
		return errors.New("missing device ID")
	}
	if len(id) > 256 || id == "." || id == ".." || !visibleASCII.MatchString(id) {
		return errors.New("invalid device ID")
	}
	return nil
}

// Zero Trust IDs are opaque, not necessarily UUIDs. Encode the original ID
// exactly once as one segment, including when accessing account resources.
func newRegistrationRequest(ctx context.Context, method, deviceID, suffix string, body io.Reader) (*http.Request, error) {
	endpoint := internal.ApiUrl + "/" + internal.ApiVersion + "/reg"
	if method != http.MethodPost {
		if err := validateDeviceID(deviceID); err != nil {
			return nil, err
		}
		endpoint += "/" + url.PathEscape(deviceID)
	}
	return http.NewRequestWithContext(ctx, method, endpoint+suffix, body)
}

func (c registrationClient) request(ctx context.Context, method, deviceID, credential string, payload any) (*models.AccountData, error) {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := newRegistrationRequest(ctx, method, deviceID, "", body)
	if err != nil {
		return nil, errors.New("invalid registration request")
	}
	for k, v := range internal.Headers {
		req.Header.Set(k, v)
	}
	if c.macOS {
		version := "dev"
		if info, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(info.Main.Version, "v") {
			version = strings.TrimPrefix(info.Main.Version, "v")
		}
		req.Header.Set("User-Agent", "Usque/"+version+" (macOS)")
		req.Header.Set("CF-Client-Version", "m-"+version+"-1")
	}
	if method == http.MethodPost {
		if credential != "" {
			req.Header.Set("CF-Access-Jwt-Assertion", credential)
		}
	} else {
		req.Header.Set("Authorization", "Bearer "+credential)
	}

	resp, err := registrationHTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if c.macOS {
			return nil, errors.New("could not reach Cloudflare registration API")
		}
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit {
		return nil, errors.New("invalid registration response size")
	}
	if resp.StatusCode != http.StatusOK {
		// A response can echo the assertion or device credentials. Expose status only for login.
		var apiErr models.APIError
		if !c.macOS && json.Unmarshal(raw, &apiErr) == nil {
			return nil, &apiErr
		}
		return nil, fmt.Errorf("registration API returned HTTP %d", resp.StatusCode)
	}
	return decodeRegistration(raw)
}

// Never include response text or credentials in errors. Accept a wrapped
// device only on explicit success and never merge two sources of identity.
func decodeRegistration(raw []byte) (*models.AccountData, error) {
	var reply struct {
		*models.AccountData
		Success *bool              `json:"success"`
		Errors  []models.ErrorInfo `json:"errors"`
		Result  json.RawMessage    `json:"result"`
	}
	invalid := errors.New("invalid Cloudflare registration response")
	if json.Unmarshal(raw, &reply) != nil {
		return nil, invalid
	}
	if len(reply.Errors) != 0 {
		return nil, fmt.Errorf("registration API reported failure (code %d)", reply.Errors[0].Code)
	}
	if reply.Success != nil && !*reply.Success {
		return nil, errors.New("registration API reported failure")
	}
	if reply.Result != nil {
		if reply.AccountData != nil || reply.Success == nil {
			return nil, errors.New("ambiguous Cloudflare registration response")
		}
		if json.Unmarshal(reply.Result, &reply.AccountData) != nil {
			return nil, invalid
		}
	}
	if reply.AccountData == nil {
		return nil, errors.New("missing device ID and token in Cloudflare response")
	}
	return reply.AccountData, nil
}

func matchesTeam(d *models.AccountData, team string) bool {
	return (d.Account.Organization == "" || strings.EqualFold(d.Account.Organization, team)) &&
		(d.Policy.Organization == "" || strings.EqualFold(d.Policy.Organization, team))
}

var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// GatewaySettings keeps the authenticated TLS hostname separate from optional
// bootstrap addresses for the same Gateway resolver.
type GatewaySettings struct {
	Host string
	IPs  []netip.Addr
}

// GatewayDNS reads the current device policy without enrolling or updating
// the device. Only the verified Gateway label may select the DNS tenant.
func GatewayDNS(ctx context.Context, deviceID, token, team string) (GatewaySettings, error) {
	if validateDeviceID(deviceID) != nil || !visibleASCII.MatchString(token) || !dnsLabel.MatchString(team) {
		return GatewaySettings{}, errors.New("invalid Zero Trust profile for Gateway DNS")
	}
	client := registrationClient{macOS: true}
	device, err := client.request(ctx, http.MethodGet, deviceID, token, nil)
	if err != nil {
		return GatewaySettings{}, fmt.Errorf("reading Gateway DNS policy: %w", err)
	}
	if device.ID != deviceID || device.Account.Organization == "" || !matchesTeam(device, team) ||
		(device.Account.AccountType != "" && device.Account.AccountType != "team") {
		return GatewaySettings{}, errors.New("could not verify Gateway DNS device and organization")
	}
	id := device.Policy.GatewayUniqueID
	if !dnsLabel.MatchString(id) {
		return GatewaySettings{}, errors.New("missing or invalid Gateway DNS identifier in device policy")
	}
	if len(device.Policy.DNS.DoHIPs) > 16 {
		return GatewaySettings{}, errors.New("too many Gateway DNS bootstrap addresses")
	}
	settings := GatewaySettings{Host: strings.ToLower(id) + ".cloudflare-gateway.com"}
	for _, raw := range device.Policy.DNS.DoHIPs {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || !publicGatewayIP(ip.Unmap()) {
			return GatewaySettings{}, errors.New("invalid Gateway DNS bootstrap address")
		}
		ip = ip.Unmap()
		if !slices.Contains(settings.IPs, ip) {
			settings.IPs = append(settings.IPs, ip)
		}
	}
	return settings, nil
}

// IsGlobalUnicast includes special-purpose ranges and unallocated IPv6 space.
// Restrict only the resolver bootstrap, never an enterprise DNS answer.
func publicGatewayIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip)) {
		return false
	}
	for _, prefix := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return true
}

// RegisterMac enrolls a new device after the caller has obtained consent and
// an Access assertion. Only the device token survives enrollment.
func RegisterMac(ctx context.Context, team, assertion, osVersion, name, locale string, pubKey []byte) (*models.AccountData, error) {
	if team == "" || strings.TrimSpace(assertion) == "" || osVersion == "" {
		return nil, errors.New("missing Zero Trust registration information")
	}
	key, err := internal.GenerateRandomWgPubkey()
	if err != nil {
		return nil, err
	}
	client := registrationClient{macOS: true}
	device, err := client.request(ctx, http.MethodPost, "", assertion, models.Registration{
		Type: "mac", Model: "Mac", OsVersion: osVersion, Locale: locale, Key: key,
		KeyType: internal.KeyTypeWg, TunType: internal.TunTypeWg, Tos: internal.TimeAsCfString(time.Now()),
	})
	if err != nil {
		return nil, fmt.Errorf("device registration: %w", err)
	}
	if err := validateDeviceID(device.ID); err != nil {
		return nil, fmt.Errorf("device registration: %w", err)
	}
	switch {
	case strings.TrimSpace(device.Token) == "":
		return nil, errors.New("device registration: missing device token")
	case !visibleASCII.MatchString(device.Token):
		return nil, errors.New("device registration: invalid device token")
	case device.Token == assertion:
		return nil, errors.New("device registration: Cloudflare echoed the login assertion instead of a device token")
	}
	mismatch := errors.New("could not verify the requested Zero Trust organization")
	if !matchesTeam(device, team) {
		return nil, mismatch
	}
	enrolled, err := client.request(ctx, http.MethodPatch, device.ID, device.Token, enrollment(pubKey, name))
	if err != nil {
		return nil, fmt.Errorf("MASQUE enrollment: %w", err)
	}
	if err := validateDeviceID(enrolled.ID); err != nil {
		return nil, fmt.Errorf("MASQUE enrollment: %w", err)
	}
	if !matchesTeam(enrolled, team) {
		return nil, mismatch
	}
	// Enrollment can replace a provisional ID with a physical device ID.
	// Confirm ownership of that final ID when its response omits the team.
	if enrolled.Account.Organization == "" && (device.Account.Organization == "" || enrolled.ID != device.ID) {
		current, err := client.request(ctx, http.MethodGet, enrolled.ID, device.Token, nil)
		if err != nil {
			return nil, fmt.Errorf("checking device organization: %w", err)
		}
		if current.ID != enrolled.ID || current.Account.Organization == "" || !matchesTeam(current, team) {
			return nil, mismatch
		}
	}
	enrolled.Token = device.Token
	return enrolled, nil
}
