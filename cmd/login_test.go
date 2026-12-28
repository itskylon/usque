package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
	"github.com/Diniboy1123/usque/models"
	"github.com/spf13/cobra"
)

const (
	callbackBase  = "com.cloudflare.warp://acme.cloudflareaccess.com/auth?token="
	testAssertion = "test.assertion.signature"
	testBearer    = "test-device-bearer"
)

func TestLoginAssertion(t *testing.T) {
	token, err := loginAssertion("acme", callbackBase+"test%2Eassertion.signature")
	if err != nil || token != testAssertion {
		t.Fatal("valid callback was not accepted")
	}
	for _, invalid := range []string{
		"", callbackBase, callbackBase + "a&token=b", callbackBase + "a&x=y", callbackBase + "a#",
		callbackBase + "%0d%0a", callbackBase + "%zz", callbackBase + strings.Repeat("x", 65536),
		"https://acme.cloudflareaccess.com/auth?token=abc",
		"com.cloudflare.warp://other.cloudflareaccess.com/auth?token=abc",
		"com.cloudflare.warp://user@acme.cloudflareaccess.com/auth?token=abc",
		"com.cloudflare.warp://acme.cloudflareaccess.com:443/auth?token=abc",
		"com.cloudflare.warp://acme.cloudflareaccess.com/other?token=abc",
	} {
		if token, err := loginAssertion("acme", invalid); err == nil || token != "" {
			t.Fatal("untrusted callback accepted")
		}
	}
}

type stubTransport func(*http.Request) *http.Response

func (f stubTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func stubAPI(t *testing.T, handler stubTransport) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = handler
	t.Cleanup(func() { http.DefaultTransport = old })
}

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func runLogin(t *testing.T, browser signInFunc, input string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	root := &cobra.Command{Use: "usque", PersistentPreRun: func(*cobra.Command, []string) { t.Fatal("login tried to load an existing profile") }}
	root.PersistentFlags().StringP("config", "c", "config.json", "")
	root.AddCommand(newLoginCommand(browser))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(input))
	root.SetArgs(append([]string{"login"}, args...))
	err := root.ExecuteContext(t.Context())
	for _, secret := range []string{callbackBase, testAssertion, testBearer} {
		if strings.Contains(out.String()+fmt.Sprint(err), secret) {
			t.Fatal("credential leaked to CLI output")
		}
	}
	return out.String(), err
}

func testBrowser(_ context.Context, team string) (string, string, error) {
	if team != "acme" {
		return "", "", errors.New("wrong team")
	}
	return callbackBase + testAssertion, "15.5", nil
}

func testPeer(t *testing.T) models.AccountData {
	t.Helper()
	_, key, err := internal.GenerateEcKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d := models.AccountData{ID: "device-1"}
	d.Config.Interface.Addresses.V4 = "172.16.0.2"
	d.Config.Interface.Addresses.V6 = "2606:4700:110::1"
	peer := models.Peer{PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key}))}
	peer.Endpoint.V4 = "162.159.200.4:443"
	peer.Endpoint.V6 = "[::]:0"
	d.Config.Peers = []models.Peer{peer}
	return d
}

func TestLoginFlow(t *testing.T) {
	for _, lookup := range []bool{false, true} {
		t.Run(fmt.Sprintf("policyLookup=%t", lookup), func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.WriteFile("config.json", []byte("keep-personal"), 0600); err != nil {
				t.Fatal(err)
			}
			device := testPeer(t)
			device.ID = "physical-device-2"
			if !lookup {
				device.Account.Organization = "Acme"
			}
			data, err := json.Marshal(device)
			if err != nil {
				t.Fatal(err)
			}
			requests := 0
			stubAPI(t, func(r *http.Request) *http.Response {
				requests++
				if r.URL.Scheme != "https" || r.URL.Host != "api.cloudflareclient.com" || !strings.Contains(r.UserAgent(), "macOS") {
					t.Fatal("incorrect API origin or client")
				}
				jwt, auth := r.Header.Get("CF-Access-Jwt-Assertion"), r.Header.Get("Authorization")
				if requests > 1 && (jwt != "" || auth != "Bearer "+testBearer) {
					t.Fatal("wrong credential for device request")
				}
				switch r.Method + " " + r.URL.Path {
				case "POST /v0a4471/reg":
					var req models.Registration
					if requests != 1 || jwt != testAssertion || auth != "" || json.NewDecoder(r.Body).Decode(&req) != nil || req.Type != "mac" || req.Model != "Mac" || req.OsVersion != "15.5" || req.Serial != "" || req.Tos == "" {
						t.Fatal("unexpected macOS device registration")
					}
					return response(200, `{"id":"device-1","token":"test-device-bearer"}`)
				case "PATCH /v0a4471/reg/device-1":
					var req models.DeviceUpdate
					if requests != 2 || json.NewDecoder(r.Body).Decode(&req) != nil || req.Key == "" || req.TunType != "masque" || req.Name != "test-mac" {
						t.Fatal("unexpected device enrollment")
					}
					return response(200, string(data))
				case "GET /v0a4471/reg/physical-device-2":
					if !lookup || requests != 3 {
						t.Fatal("unexpected device lookup")
					}
					return response(200, `{"id":"physical-device-2","account":{"organization":"ACME"},"policy":{"organization":"acme"}}`)
				default:
					t.Fatal("unexpected request")
					return nil
				}
			})
			path := "config-acme.json"
			args := []string{"Acme", "-n", "test-mac"}
			if lookup {
				path = "another.json"
				args = append(args, "-c", path)
			}
			out, err := runLogin(t, testBrowser, "y\n", args...)
			if err != nil || !strings.Contains(out, "verified: acme") {
				t.Fatalf("login failed: %s %v", out, err)
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("config missing or not private")
			}
			raw, err := os.ReadFile(path)
			var cfg config.Config
			if err != nil || bytes.Contains(raw, []byte(testAssertion)) || json.Unmarshal(raw, &cfg) != nil || cfg.Organization != "acme" || cfg.AccessToken != testBearer || cfg.ID != "physical-device-2" || cfg.PrivateKey == "" || cfg.EndpointV4 != "162.159.200.4" || cfg.EndpointV6 != "" || cfg.EndpointPubKey != device.Config.Peers[0].PublicKey {
				t.Fatal("incorrect enterprise config")
			}
			personal, _ := os.ReadFile("config.json")
			if string(personal) != "keep-personal" {
				t.Fatal("personal account changed")
			}
		})
	}
}

func TestLoginBeforeEnrollment(t *testing.T) {
	t.Chdir(t.TempDir())
	stubAPI(t, func(*http.Request) *http.Response { t.Fatal("unexpected registration"); return nil })
	noBrowser := func(context.Context, string) (string, string, error) {
		t.Fatal("unexpected browser")
		return "", "", nil
	}
	for _, bad := range []string{"https://example", "..", "-test", "acme.foo", "test-", "bad/team", strings.Repeat("a", 64)} {
		if _, err := runLogin(t, noBrowser, "y\n", "--", bad); err == nil {
			t.Fatal("invalid team accepted")
		}
	}
	if _, err := runLogin(t, noBrowser, "n\n", "acme"); err == nil {
		t.Fatal("missing consent accepted")
	}
	cancel := func(context.Context, string) (string, string, error) { return "", "", context.Canceled }
	if _, err := runLogin(t, cancel, "", "-a", "acme"); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was lost")
	}
	if err := os.Symlink("config.json", "config-acme.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := runLogin(t, noBrowser, "", "-a", "acme"); err == nil {
		t.Fatal("existing symlink accepted")
	}
}

func TestLoginRejectsUnverifiedRegistration(t *testing.T) {
	for _, scenario := range []string{"redirect", "unauthorized", "wrong-company", "personal", "policy-conflict", "wrong-device", "no-peer", "invalid-pin", "racing-writer"} {
		t.Run(scenario, func(t *testing.T) {
			t.Chdir(t.TempDir())
			device := testPeer(t)
			device.Account.Organization = "acme"
			stubAPI(t, func(r *http.Request) *http.Response {
				if r.URL.Host != "api.cloudflareclient.com" {
					t.Fatal("redirect followed")
				}
				if r.Method == "POST" {
					switch scenario {
					case "redirect":
						resp := response(307, "")
						resp.Header.Set("Location", "https://example.invalid/")
						return resp
					case "unauthorized":
						return response(401, `{"errors":[{"message":"test.assertion.signature"}]}`)
					case "wrong-company":
						return response(200, `{"id":"device-1","token":"test-device-bearer","account":{"organization":"other"}}`)
					}
					return response(200, `{"id":"device-1","token":"test-device-bearer"}`)
				}
				switch scenario {
				case "personal":
					return response(200, `{"id":"device-1","account":{"account_type":"free"}}`)
				case "policy-conflict":
					device.Policy.Organization = "other"
				case "wrong-device":
					device.Account.Organization = ""
					if r.Method == "GET" {
						return response(200, `{"id":"unrelated","account":{"organization":"acme"}}`)
					}
					device.ID = "device-2"
				case "no-peer":
					device.Config.Peers = nil
				case "invalid-pin":
					device.Config.Peers[0].PublicKey = "invalid"
				case "racing-writer":
					if err := os.WriteFile("config-acme.json", []byte("keep"), 0600); err != nil {
						t.Fatal(err)
					}
				default:
					t.Fatal("unexpected follow-up call")
				}
				body, _ := json.Marshal(device)
				return response(200, string(body))
			})
			if _, err := runLogin(t, testBrowser, "", "-a", "acme"); err == nil {
				t.Fatal("unexpected login success")
			}
			files, _ := os.ReadDir(".")
			if scenario == "racing-writer" {
				raw, _ := os.ReadFile("config-acme.json")
				if string(raw) != "keep" || len(files) != 1 {
					t.Fatal("concurrent file was not preserved")
				}
			} else if len(files) != 0 {
				t.Fatal("partial config left on disk")
			}
		})
	}
}

func TestEnrollmentEndpoints(t *testing.T) {
	device := testPeer(t)
	for _, test := range []struct {
		v4, v6, team string
		ok           bool
	}{
		{"162.159.197.3:0", "[2606:4700:102::3]:0", "acme", true},
		{"162.159.197.3", "2606:4700:102::3", "acme", true},
		{"162.159.200.4:443", "[::]:0", "acme", true},
		{"162.159.200.4:0", "[::]:0", "acme", false},
		{"10.0.0.1:443", "[::]:0", "acme", false},
		{"100.64.0.1:443", "[::]:0", "acme", false},
		{"127.0.0.1:443", "[::]:0", "acme", false},
		{"162.159.200.4:443", "[::1]:0", "acme", false},
		{"162.159.200.4:443", "", "acme", false},
		{"162.159.197.3:0", "[2606:4700:102::3]:0", "", true},
		{"bad", "x", "", false},
	} {
		ep := &device.Config.Peers[0].Endpoint
		ep.V4, ep.V6 = test.v4, test.v6
		cfg, err := enrollmentConfig(&device, nil, "", test.team)
		if (err == nil) != test.ok || (err == nil && strings.Contains(cfg.EndpointV4, ":")) {
			t.Errorf("incorrect result for %s and %s: %v", test.v4, test.v6, err)
		}
	}
}

// Zero Trust device IDs are opaque. Reserved characters belong to the device ID,
// not to the path, query, or fragment of the request that enrolls the key.
func TestLoginOpaqueRegistrationID(t *testing.T) {
	t.Chdir(t.TempDir())
	const id = "acme:device.1+unit/2?org=x#part%2F"
	device := testPeer(t)
	device.Account.Organization = "acme"
	device.ID = id
	stubAPI(t, func(r *http.Request) *http.Response {
		const devicePath = "/v0a4471/reg/acme:device.1+unit%2F2%3Forg=x%23part%252F"
		if r.URL.RawQuery != "" || r.URL.Fragment != "" {
			t.Fatal("device ID changed the request URL")
		}
		switch r.Method {
		case http.MethodPost:
			return response(200, `{"id":"`+id+`","token":"test-device-bearer"}`)
		case http.MethodPatch:
			if r.URL.EscapedPath() != devicePath {
				t.Fatal("device ID was not sent as a single path segment")
			}
			payload, err := json.Marshal(device)
			if err != nil {
				t.Fatal(err)
			}
			return response(200, string(payload))
		case http.MethodGet:
			if r.URL.EscapedPath() != devicePath+"/account" {
				t.Fatal("account lookup did not use the encoded device path")
			}
			return response(200, `{"organization":"acme"}`)
		default:
			t.Fatal("unexpected request")
			return nil
		}
	})
	if _, err := runLogin(t, testBrowser, "y\n", "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := api.GetAccount(id, testBearer); err != nil {
		t.Fatal(err)
	}
}

func TestLoginWrappedRegistration(t *testing.T) {
	t.Chdir(t.TempDir())
	device := testPeer(t)
	device.ID = "../account:slot=1"
	payload, err := json.Marshal(device)
	if err != nil {
		t.Fatal(err)
	}
	stubAPI(t, func(r *http.Request) *http.Response {
		switch r.Method + " " + r.URL.EscapedPath() {
		case "POST /v0a4471/reg":
			return response(200, `{"success":true,"result":{"id":"device-1","token":"test-device-bearer"}}`)
		case "PATCH /v0a4471/reg/device-1":
			return response(200, `{"success":true,"result":`+string(payload)+`}`)
		case "GET /v0a4471/reg/..%2Faccount:slot=1":
			return response(200, `{"success":true,"result":{"id":"../account:slot=1","account":{"organization":"acme"}}}`)
		default:
			t.Fatal("unexpected request")
			return nil
		}
	})
	if _, err := runLogin(t, testBrowser, "y\n", "acme"); err != nil {
		t.Fatal(err)
	}
}

func TestLoginRegistrationDiagnostics(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"missing-id", `{"token":"test-device-bearer"}`, "missing device ID"},
		{"missing-token", `{"id":"device-1"}`, "missing device token"},
		{"blank-token", `{"id":"device-1","token":" "}`, "missing device token"},
		{"echoed-token", `{"id":"device-1","token":"test.assertion.signature"}`, "echoed the login assertion"},
		{"invalid-token", `{"id":"device-1","token":"test-device-bearer\r\n"}`, "invalid device token"},
		{"dot", `{"id":".","token":"test-device-bearer"}`, "invalid device ID"},
		{"dotdot", `{"id":"..","token":"test-device-bearer"}`, "invalid device ID"},
		{"control", `{"id":"a\n","token":"test-device-bearer"}`, "invalid device ID"},
		{"space", `{"id":"a b","token":"test-device-bearer"}`, "invalid device ID"},
		{"long", `{"id":"` + strings.Repeat("x", 257) + `","token":"test-device-bearer"}`, "invalid device ID"},
		{"failure", `{"success":false,"errors":[{"code":1234,"message":"test.assertion.signature"}]}`, "code 1234"},
		{"failed-with-result", `{"success":false,"result":{"id":"device-1","token":"test-device-bearer"}}`, "reported failure"},
		{"mixed", `{"success":true,"account":{"organization":"other"},"result":{"id":"device-1","token":"test-device-bearer"}}`, "ambiguous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			stubAPI(t, func(r *http.Request) *http.Response {
				if r.Method != http.MethodPost {
					t.Fatal("invalid registration proceeded to key enrollment")
				}
				return response(200, tc.body)
			})
			_, err := runLogin(t, testBrowser, "y\n", "acme")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q in safe diagnostic, got %v", tc.want, err)
			}
			if files, err := os.ReadDir("."); err != nil || len(files) != 0 {
				t.Fatal("failed registration left files behind")
			}
		})
	}
}
