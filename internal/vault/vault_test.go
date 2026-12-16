package vault

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testUser     = "jdoe"
	testPassword = "correct horse"
	testToken    = "hvs.test-token"
)

// fakeVault plays the endpoints Client uses, with the health status a test
// chooses.
type fakeVault struct {
	healthStatus int

	mu      sync.Mutex
	paths   []string
	tokens  []string
	revoked bool
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.paths = append(f.paths, r.Method+" "+r.URL.EscapedPath())
	f.tokens = append(f.tokens, r.Header.Get("X-Vault-Token"))
	f.mu.Unlock()

	switch r.URL.EscapedPath() {
	case "/v1/sys/health":
		if r.URL.Query().Get("standbyok") != "true" || r.URL.Query().Get("perfstandbyok") != "true" {
			http.Error(w, "standby parameters missing", http.StatusBadRequest)
			return
		}
		status := f.healthStatus
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"initialized":true,"sealed":false,"standby":false,"version":"1.99.0"}`))
	case "/v1/auth/userpass/login/" + testUser:
		var body struct {
			Password string `json:"password"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Password != testPassword {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid username or password"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"` + testToken +
			`","policies":["default","ssh"],"lease_duration":3600}}`))
	case "/v1/auth/token/lookup-self":
		if r.Header.Get("X-Vault-Token") == "" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"display_name":"userpass-jdoe","policies":["default"],"ttl":3599}}`))
	case "/v1/auth/token/revoke-self":
		f.mu.Lock()
		f.revoked = true
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[]}`))
	}
}

func (f *fakeVault) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.paths)
}

// startVault serves f over TLS and returns the server and a PEM bundle holding
// its certificate.
func startVault(t *testing.T, f *fakeVault) (*httptest.Server, []byte) {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	return srv, certPEM(srv)
}

func certPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func newClient(t *testing.T, o Options) *Client {
	t.Helper()
	c, err := New(o)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestHealth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		status     int
		wantStatus int
	}{
		{name: "active node", status: http.StatusOK},
		{name: "not initialised", status: http.StatusNotImplemented, wantStatus: http.StatusNotImplemented},
		{name: "sealed", status: http.StatusServiceUnavailable, wantStatus: http.StatusServiceUnavailable},
		{name: "unexpected status", status: http.StatusInternalServerError, wantStatus: http.StatusInternalServerError},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, ca := startVault(t, &fakeVault{healthStatus: tc.status})
			c := newClient(t, Options{Address: srv.URL, CACert: ca})

			h, err := c.Health(t.Context())
			if tc.wantStatus == 0 {
				if err != nil {
					t.Fatalf("Health() error = %v", err)
				}
				if h.Version != "1.99.0" {
					t.Errorf("Health().Version = %q, want 1.99.0", h.Version)
				}
				return
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Status != tc.wantStatus {
				t.Errorf("Health() error = %v, want an *APIError with status %d", err, tc.wantStatus)
			}
		})
	}
}

// TestHealthUnreachable checks that failing to reach Vault is an error, and not
// an *APIError, which would claim Vault had answered.
func TestHealthUnreachable(t *testing.T) {
	t.Parallel()
	srv, ca := startVault(t, &fakeVault{})
	srv.Close()
	c := newClient(t, Options{Address: srv.URL, CACert: ca})

	_, err := c.Health(t.Context())
	if err == nil {
		t.Fatal("Health() error = nil, want an error when nothing answers")
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		t.Errorf("Health() error = %v, want no *APIError when nothing answered", err)
	}
}

func TestTLSServerName(t *testing.T) {
	t.Parallel()
	srv, ca := startVault(t, &fakeVault{})

	// httptest's certificate names example.com and the loopback addresses, so
	// a client connecting to 127.0.0.1 can be told to expect either name.
	tests := []struct {
		name       string
		serverName string
		wantErr    bool
	}{
		{name: "address host", serverName: ""},
		{name: "name on the certificate", serverName: "example.com"},
		{name: "name not on the certificate", serverName: "vault.example.org", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newClient(t, Options{Address: srv.URL, CACert: ca, TLSServerName: tc.serverName})
			_, err := c.Health(t.Context())
			if (err != nil) != tc.wantErr {
				t.Errorf("Health() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestServer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts Options
		want string
	}{
		{name: "host from the address", opts: Options{Address: "https://vault.example.org:8200"}, want: "vault.example.org"},
		{
			name: "TLS server name in place of an IP",
			opts: Options{Address: "https://10.0.0.10:8200", TLSServerName: "vault.example.org"},
			want: "vault.example.org",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := newClient(t, tc.opts).Server(); got != tc.want {
				t.Errorf("Server() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNewRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts Options
	}{
		{name: "not a URL", opts: Options{Address: "://"}},
		{name: "no scheme", opts: Options{Address: "vault.example.org:8200"}},
		{name: "wrong scheme", opts: Options{Address: "ftp://vault.example.org"}},
		{name: "no host", opts: Options{Address: "https://"}},
		{name: "CA bundle without certificates", opts: Options{Address: "https://vault.example.org", CACert: []byte("nonsense")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := New(tc.opts); err == nil {
				t.Errorf("New(%+v) error = nil, want an error", tc.opts)
			}
		})
	}
}

func TestLoginLookupRevoke(t *testing.T) {
	t.Parallel()
	f := &fakeVault{}
	srv, ca := startVault(t, f)
	c := newClient(t, Options{Address: srv.URL, CACert: ca})

	auth, err := c.Login(t.Context(), "userpass", testUser, testPassword)
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if auth.TTL != time.Hour {
		t.Errorf("Login().TTL = %v, want 1h", auth.TTL)
	}
	if !c.Revocable() {
		t.Error("Revocable() = false after a login, want true")
	}

	tok, err := c.LookupSelf(t.Context())
	if err != nil {
		t.Fatalf("LookupSelf() error = %v", err)
	}
	if tok.DisplayName != "userpass-jdoe" || tok.TTL != 3599*time.Second {
		t.Errorf("LookupSelf() = %+v, want userpass-jdoe with a 3599s TTL", tok)
	}

	if err := c.RevokeSelf(t.Context()); err != nil {
		t.Fatalf("RevokeSelf() error = %v", err)
	}
	if c.Revocable() {
		t.Error("Revocable() = true after RevokeSelf, want false")
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.revoked {
		t.Error("Vault saw no revoke-self request")
	}
	if got := f.tokens[len(f.tokens)-1]; got != testToken {
		t.Errorf("revoke-self sent token %q, want %q", got, testToken)
	}
}

func TestLoginRefused(t *testing.T) {
	t.Parallel()
	srv, ca := startVault(t, &fakeVault{})
	c := newClient(t, Options{Address: srv.URL, CACert: ca})

	_, err := c.Login(t.Context(), "userpass", testUser, "wrong")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest {
		t.Fatalf("Login() error = %v, want an *APIError with status 400", err)
	}
	if !slices.Contains(apiErr.Errors, "invalid username or password") {
		t.Errorf("APIError.Errors = %q, want Vault's message", apiErr.Errors)
	}
	if c.Revocable() {
		t.Error("Revocable() = true after a refused login, want false")
	}
}

// TestLoginEscapesUsername checks a user name is one path segment however it
// is spelt, rather than reaching another endpoint.
func TestLoginEscapesUsername(t *testing.T) {
	t.Parallel()
	f := &fakeVault{}
	srv, ca := startVault(t, f)
	c := newClient(t, Options{Address: srv.URL, CACert: ca})

	_, _ = c.Login(t.Context(), "/ldap/", "j doe/../x", testPassword)
	want := "POST /v1/auth/ldap/login/j%20doe%2F..%2Fx"
	if got := f.requests(); !slices.Contains(got, want) {
		t.Errorf("requests = %q, want %q", got, want)
	}
}

func TestUseTokenNotRevocable(t *testing.T) {
	t.Parallel()
	f := &fakeVault{}
	srv, ca := startVault(t, f)
	c := newClient(t, Options{Address: srv.URL, CACert: ca})

	c.UseToken("hvs.supplied")
	if c.Revocable() {
		t.Error("Revocable() = true for a supplied token, want false")
	}
	if _, err := c.LookupSelf(t.Context()); err != nil {
		t.Fatalf("LookupSelf() error = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if got := f.tokens[len(f.tokens)-1]; got != "hvs.supplied" {
		t.Errorf("lookup-self sent token %q, want the supplied one", got)
	}
}

// TestOneConnection checks the transport the plan depends on: every request
// shares one connection, which through a jump host is one ssh process, and
// when Vault closes it for being idle the next request dials a fresh one
// rather than failing.
func TestOneConnection(t *testing.T) {
	t.Parallel()
	closed := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(&fakeVault{})
	srv.Config.IdleTimeout = 50 * time.Millisecond
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	var dials atomic.Int64
	dialer := &net.Dialer{}
	c := newClient(t, Options{
		Address: srv.URL,
		CACert:  certPEM(srv),
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return dialer.DialContext(ctx, network, addr)
		},
	})

	if _, err := c.Health(t.Context()); err != nil {
		t.Fatalf("Health() error = %v", err)
	}
	if _, err := c.Login(t.Context(), "userpass", testUser, testPassword); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials after two requests = %d, want 1", got)
	}

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("server never closed the idle connection")
	}
	if _, err := c.LookupSelf(t.Context()); err != nil {
		t.Fatalf("LookupSelf() after the idle close error = %v", err)
	}
	if got := dials.Load(); got != 2 {
		t.Errorf("dials after the idle close = %d, want 2", got)
	}
}

const (
	testCAKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH8SmMfJBsPzXJBvLKS+jkDMrLjX9eQbWlZWYS3vHugL"
	testCert  = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t\n"
)

// fakeCA plays an SSH secrets engine mounted at ssh_ca_management, with no
// signing key at ssh_ca_empty, answering without a token as Vault does.
type fakeCA struct {
	mu     sync.Mutex
	paths  []string
	tokens []string
	signed map[string]string
}

func (f *fakeCA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.paths = append(f.paths, r.Method+" "+r.URL.EscapedPath())
	f.tokens = append(f.tokens, r.Header.Get("X-Vault-Token"))
	f.mu.Unlock()

	switch r.Method + " " + r.URL.EscapedPath() {
	case "GET /v1/ssh_ca_management/public_key", "GET /v1/team/a%20b/public_key":
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(testCAKey + "\n"))
	case "GET /v1/ssh_ca_empty/public_key":
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[]}`))
	case "GET /v1/ssh_ca_broken/public_key":
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"errors":["internal error"]}`))
	case "POST /v1/ssh_ca_management/sign/ssh_ca_management_role":
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body["valid_principals"] == "root" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["root is not a valid value for valid_principals"]}`))
			return
		}
		f.mu.Lock()
		f.signed = body
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{"data":{"serial_number":"1f","signed_key":` + strconv.Quote(testCert) + `}}`))
	default:
		// Without a token, a path that no SSH mount serves is refused rather
		// than reported missing.
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
	}
}

func TestPublicKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		mount      string
		wantPath   string
		wantNoCA   bool
		wantStatus int
	}{
		{name: "found", mount: "ssh_ca_management", wantPath: "/v1/ssh_ca_management/public_key"},
		{name: "slashes at either end dropped", mount: "/ssh_ca_management/", wantPath: "/v1/ssh_ca_management/public_key"},
		{name: "each segment escaped", mount: "team/a b", wantPath: "/v1/team/a%20b/public_key"},
		{name: "no mount", mount: "ssh_ca_nope", wantNoCA: true},
		{name: "no signing key", mount: "ssh_ca_empty", wantNoCA: true},
		{name: "other failure", mount: "ssh_ca_broken", wantStatus: http.StatusInternalServerError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeCA{}
			srv := httptest.NewTLSServer(f)
			t.Cleanup(srv.Close)
			c := newClient(t, Options{Address: srv.URL, CACert: certPEM(srv)})
			c.UseToken(testToken)

			key, err := c.PublicKey(t.Context(), tc.mount)
			switch {
			case tc.wantNoCA:
				if !errors.Is(err, ErrNoCA) {
					t.Fatalf("PublicKey(%q) error = %v, want ErrNoCA", tc.mount, err)
				}
			case tc.wantStatus != 0:
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Status != tc.wantStatus {
					t.Fatalf("PublicKey(%q) error = %v, want an *APIError with status %d", tc.mount, err, tc.wantStatus)
				}
			default:
				if err != nil {
					t.Fatalf("PublicKey(%q) error = %v", tc.mount, err)
				}
				if key != testCAKey {
					t.Errorf("PublicKey(%q) = %q, want %q without the newline", tc.mount, key, testCAKey)
				}
				if got := f.paths[0]; got != "GET "+tc.wantPath {
					t.Errorf("request = %q, want GET %s", got, tc.wantPath)
				}
			}
			if f.tokens[0] != "" {
				t.Errorf("token sent = %q, want none, so a missing mount reads as missing", f.tokens[0])
			}
		})
	}
}

func TestSign(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		req  SignRequest
		want map[string]string
	}{
		{
			name: "role defaults",
			req:  SignRequest{PublicKey: "ssh-ed25519 AAAA"},
			want: map[string]string{"public_key": "ssh-ed25519 AAAA", "cert_type": "user"},
		},
		{
			name: "principal and ttl",
			req:  SignRequest{PublicKey: "ssh-ed25519 AAAA", Principal: "admin", TTL: 90 * time.Minute},
			want: map[string]string{"public_key": "ssh-ed25519 AAAA", "cert_type": "user",
				"valid_principals": "admin", "ttl": "5400s"},
		},
		{
			name: "ttl rounded up to a second",
			req:  SignRequest{PublicKey: "ssh-ed25519 AAAA", TTL: 1500 * time.Millisecond},
			want: map[string]string{"public_key": "ssh-ed25519 AAAA", "cert_type": "user", "ttl": "2s"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeCA{}
			srv := httptest.NewTLSServer(f)
			t.Cleanup(srv.Close)
			c := newClient(t, Options{Address: srv.URL, CACert: certPEM(srv)})
			c.UseToken(testToken)

			cert, err := c.Sign(t.Context(), "ssh_ca_management", "ssh_ca_management_role", tc.req)
			if err != nil {
				t.Fatalf("Sign() error = %v", err)
			}
			if cert != testCert {
				t.Errorf("Sign() = %q, want %q", cert, testCert)
			}
			if !maps.Equal(f.signed, tc.want) {
				t.Errorf("request body = %v, want %v", f.signed, tc.want)
			}
			if f.tokens[0] != testToken {
				t.Errorf("token sent = %q, want the client's", f.tokens[0])
			}
		})
	}
}

func TestSignRefused(t *testing.T) {
	t.Parallel()
	f := &fakeCA{}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	c := newClient(t, Options{Address: srv.URL, CACert: certPEM(srv)})
	c.UseToken(testToken)

	_, err := c.Sign(t.Context(), "ssh_ca_management", "ssh_ca_management_role",
		SignRequest{PublicKey: "ssh-ed25519 AAAA", Principal: "root"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest {
		t.Fatalf("Sign() error = %v, want an *APIError with status 400", err)
	}
	// The message is the check: it carries Vault's own explanation
	if want := "root is not a valid value"; !strings.Contains(err.Error(), want) {
		t.Errorf("Sign() error = %q, want Vault's message %q", err, want)
	}
}
