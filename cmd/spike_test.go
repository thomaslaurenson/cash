package cmd

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/thomaslaurenson/cash/internal/vault"
)

// fakeVault answers the requests the spike makes, for one userpass user, and
// records what it was asked.
type fakeVault struct {
	// healthStatus is what the health check answers; zero means 200.
	healthStatus int

	mu       sync.Mutex
	requests []string
	tokens   []string
	revoked  []string
}

const (
	fakeUser     = "jdoe"
	fakePassword = "correct horse"
	fakeToken    = "hvs.spike-token"
)

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("X-Vault-Token")
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if token != "" {
		f.tokens = append(f.tokens, token)
	}
	f.mu.Unlock()

	switch r.Method + " " + r.URL.Path {
	case "GET /v1/sys/health":
		status := f.healthStatus
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"initialized": true, "version": "1.99.0"})
	case "POST /v1/auth/userpass/login/" + fakeUser:
		var body struct {
			Password string `json:"password"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Password != fakePassword {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"invalid username or password"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
			"client_token": fakeToken, "policies": []string{"default"}, "lease_duration": 3600,
		}})
	case "GET /v1/auth/token/lookup-self":
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"display_name": "token", "ttl": 3599}})
	case "POST /v1/auth/token/revoke-self":
		f.mu.Lock()
		f.revoked = append(f.revoked, token)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{}})
	}
}

// seen returns copies of what the fake recorded.
func (f *fakeVault) seen() (requests, tokens, revoked []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests), slices.Clone(f.tokens), slices.Clone(f.revoked)
}

// startVault serves f over TLS and returns its address and the path of a PEM
// file holding the certificate to trust for it.
func startVault(t *testing.T, f *fakeVault) (addr, caCert string) {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	caCert = filepath.Join(t.TempDir(), "ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caCert, block, 0o600); err != nil {
		t.Fatalf("write CA bundle: %v", err)
	}
	return srv.URL, caCert
}

func TestSpikeUserpass(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		via  []string
	}{
		{name: "direct"},
		// The fake answers directly, so auto never starts ssh to the jump host.
		{name: "auto answered directly", via: []string{"--via", "auto", "--jump", "bastion.example.org"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeVault{}
			addr, ca := startVault(t, f)

			args := []string{"spike", "--address", addr, "--ca-cert", ca,
				"--method", "userpass", "--username", fakeUser, "--password-stdin"}
			stdout, stderr, err := runWith(t, nil, fakePassword+"\n", append(args, tc.via...)...)
			if err != nil {
				t.Fatalf("spike error = %v; stderr:\n%s", err, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing", stdout)
			}
			requests, _, revoked := f.seen()
			if !slices.Equal(revoked, []string{fakeToken}) {
				t.Errorf("revoked = %q, want the login token revoked once", revoked)
			}
			if requests[0] != "GET /v1/sys/health" {
				t.Errorf("first request = %q, want the health check before anything else", requests[0])
			}
			if !strings.Contains(stderr, "token revoked") {
				t.Errorf("stderr = %q, want the revoke reported", stderr)
			}
		})
	}
}

// TestSpikeEnvironment checks the Vault CLI's variables define the vault and
// supply a token, which is used and never revoked.
func TestSpikeEnvironment(t *testing.T) {
	t.Parallel()
	f := &fakeVault{}
	addr, ca := startVault(t, f)
	env := map[string]string{"VAULT_ADDR": addr, "VAULT_CACERT": ca, "VAULT_TOKEN": "hvs.supplied"}

	_, stderr, err := runWith(t, env, "", "spike")
	if err != nil {
		t.Fatalf("spike error = %v; stderr:\n%s", err, stderr)
	}
	_, tokens, revoked := f.seen()
	if len(revoked) != 0 {
		t.Errorf("revoked = %q, want a supplied token left alone", revoked)
	}
	if !slices.Contains(tokens, "hvs.supplied") {
		t.Errorf("tokens sent = %q, want VAULT_TOKEN used", tokens)
	}
}

// TestSpikeFlagOverridesEnvironment checks a flag beats its variable.
func TestSpikeFlagOverridesEnvironment(t *testing.T) {
	t.Parallel()
	f := &fakeVault{}
	addr, ca := startVault(t, f)
	env := map[string]string{"VAULT_ADDR": "https://127.0.0.1:1", "VAULT_TOKEN": "hvs.supplied"}

	_, stderr, err := runWith(t, env, "hvs.piped\n", "spike", "--address", addr, "--ca-cert", ca, "--password-stdin")
	if err != nil {
		t.Fatalf("spike error = %v; stderr:\n%s", err, stderr)
	}
	if _, tokens, _ := f.seen(); !slices.Contains(tokens, "hvs.piped") || slices.Contains(tokens, "hvs.supplied") {
		t.Errorf("tokens sent = %q, want only the piped token", tokens)
	}
}

// TestSpikeRejects checks that a run which cannot finish says which flag it
// needs, before connecting to anything.
func TestSpikeRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no address", args: []string{"--method", "token"}, want: "--address"},
		{name: "no method", args: []string{"--address", "VAULT"}, want: "--method"},
		{name: "unknown method", args: []string{"--address", "VAULT", "--method", "oidc"}, want: "--method"},
		{name: "unknown route", args: []string{"--address", "VAULT", "--method", "token", "--password-stdin",
			"--via", "tunnel"}, want: "--via"},
		{name: "jump route without a jump host", args: []string{"--address", "VAULT", "--method", "token",
			"--password-stdin", "--via", "jump"}, want: "--jump"},
		{name: "unknown prompt", args: []string{"--address", "VAULT", "--method", "token", "--password-stdin",
			"--wait", "picker"}, want: "--wait"},
		{name: "no username without a terminal", args: []string{"--address", "VAULT", "--method", "ldap",
			"--password-stdin"}, want: "--username"},
		{name: "no password without a terminal", args: []string{"--address", "VAULT", "--method", "ldap",
			"--username", fakeUser}, want: "--password-stdin"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeVault{}
			addr, _ := startVault(t, f)
			args := slices.Clone(tc.args)
			for i, a := range args {
				if a == "VAULT" {
					args[i] = addr
				}
			}

			stdout, _, err := runWith(t, nil, "secret\n", append([]string{"spike"}, args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("spike %q error = %v, want it to name %s", args, err, tc.want)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing on a failure", stdout)
			}
			if requests, _, _ := f.seen(); len(requests) != 0 {
				t.Errorf("requests = %q, want none before the flags are settled", requests)
			}
		})
	}
}

// TestSpikeVaultRefuses checks that Vault's own refusal comes back as an
// *vault.APIError, and that nothing is revoked when no login succeeded.
func TestSpikeVaultRefuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		health     int
		password   string
		via        []string
		wantStatus int
	}{
		{name: "sealed", health: http.StatusServiceUnavailable, password: fakePassword,
			wantStatus: http.StatusServiceUnavailable},
		// A sealed Vault answered directly, so auto reports it rather than
		// trying the jump host.
		{name: "sealed on the auto route", health: http.StatusServiceUnavailable, password: fakePassword,
			via: []string{"--jump", "bastion.example.org"}, wantStatus: http.StatusServiceUnavailable},
		{name: "wrong password", password: "wrong", wantStatus: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeVault{healthStatus: tc.health}
			addr, ca := startVault(t, f)

			args := []string{"spike", "--address", addr, "--ca-cert", ca,
				"--method", "userpass", "--username", fakeUser, "--password-stdin"}
			stdout, _, err := runWith(t, nil, tc.password+"\n", append(args, tc.via...)...)
			var apiErr *vault.APIError
			if !errors.As(err, &apiErr) || apiErr.Status != tc.wantStatus {
				t.Fatalf("spike error = %v, want an *vault.APIError with status %d", err, tc.wantStatus)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing on a failure", stdout)
			}
			if _, _, revoked := f.seen(); len(revoked) != 0 {
				t.Errorf("revoked = %q, want nothing revoked without a login", revoked)
			}
		})
	}
}

func TestSpikeDebug(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		debug bool
	}{
		{name: "default level", debug: false},
		{name: "debug", debug: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeVault{}
			addr, ca := startVault(t, f)
			args := []string{"spike", "--address", addr, "--ca-cert", ca, "--method", "token", "--password-stdin"}
			if tc.debug {
				args = append(args, "--debug")
			}

			_, stderr, err := runWith(t, nil, "hvs.piped\n", args...)
			if err != nil {
				t.Fatalf("spike error = %v", err)
			}
			if got := strings.Contains(stderr, "level=DEBUG"); got != tc.debug {
				t.Errorf("stderr has debug lines = %t, want %t; stderr:\n%s", got, tc.debug, stderr)
			}
			if strings.Contains(stderr, "hvs.piped") {
				t.Errorf("stderr = %q, want the token never logged", stderr)
			}
		})
	}
}

func TestExpandHome(t *testing.T) {
	t.Parallel()
	home := filepath.Join("home", "jdoe")
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "empty", path: "", want: ""},
		{name: "home alone", path: "~", want: home},
		{name: "under home", path: "~/keys/jump", want: filepath.Join(home, "keys", "jump")},
		{name: "absolute", path: "/etc/vault/ca.pem", want: "/etc/vault/ca.pem"},
		{name: "another user's home left alone", path: "~jdoe/keys", want: "~jdoe/keys"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := expandHome(home, tc.path); got != tc.want {
				t.Errorf("expandHome(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}
