package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/thomaslaurenson/cash/internal/vault"
)

// run builds the command tree over a fresh home directory and executes args,
// with nothing on stdin.
func run(t *testing.T, args ...string) (stdout, stderr string, runErr error) {
	t.Helper()
	return runWith(t, "", args...)
}

// runWith builds the command tree over a fresh home directory and executes
// args with input on stdin, capturing both streams.
//
// A fresh tree per call rather than a shared one: flag values persist on a
// cobra command after Execute, so a reused tree leaks state between subtests.
//
// Stdin is a file, which makes the tree non-interactive exactly as a piped
// invocation is, so a command that would otherwise prompt takes its other path.
func runWith(t *testing.T, input string, args ...string) (stdout, stderr string, runErr error) {
	t.Helper()
	return runHome(t, t.TempDir(), input, args...)
}

// runHome is runWith with home as the home directory.
func runHome(t *testing.T, home, input string, args ...string) (stdout, stderr string, runErr error) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "stdin")
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	in, err := os.Open(path)
	if err != nil {
		t.Fatalf("open stdin: %v", err)
	}
	t.Cleanup(func() { _ = in.Close() })

	var out, errOut bytes.Buffer
	root := NewRootCmd(home, false, in, &out, &errOut)
	root.SetArgs(args)
	runErr = root.ExecuteContext(t.Context())

	return out.String(), errOut.String(), runErr
}

// TestRootUnknownFlag guards SilenceUsage. Cobra writes usage-on-error to the
// out writer, so without it a mistyped flag would put the usage text on
// stdout, where a script reads the answer.
func TestRootUnknownFlag(t *testing.T) {
	t.Parallel()

	stdout, _, err := run(t, "--no-such-flag")
	if err == nil {
		t.Fatal("run(--no-such-flag) error = nil, want an error")
	}
	// The message is the check: cobra names the flag, in an error with no type to match
	if !strings.Contains(err.Error(), "--no-such-flag") {
		t.Errorf("error = %v, want it to name the flag", err)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing on a failure", stdout)
	}
}

func TestRootHelp(t *testing.T) {
	t.Parallel()

	stdout, _, err := run(t, "--help")
	if err != nil {
		t.Fatalf("run(--help) error = %v", err)
	}
	for _, want := range []string{"sign", "save", "version", "completion", "--debug"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help = %q, want it to mention %q", stdout, want)
		}
	}
}

const (
	fakeUser     = "jdoe"
	fakePassword = "correct horse"
	fakeToken    = "hvs.login-token"
	fakeSupplied = "hvs.supplied"
)

// fakeVault plays the parts of Vault a sign uses: one user who logs in at any
// auth path, and SSH CAs at ssh_ca_management, ssh_ca_deploy and team/infra.
// Each has a role named after its mount, and the roles in fakeRoles, all of
// which sign for the principals admin and deploy. It signs with a real CA key,
// so what it returns is a certificate ssh would accept.
type fakeVault struct {
	// healthStatus is what the health check answers; zero means 200.
	healthStatus int

	// password is the user's password; empty means fakePassword.
	password string

	// listRoles and readRoles grant the list and read capabilities on every
	// mount's roles, which users often do not have.
	listRoles bool
	readRoles bool

	// unsignable are mounts the token's policy does not let it sign with.
	unsignable []string

	ca ssh.Signer

	mu       sync.Mutex
	requests []string
	revoked  []string
	signed   []map[string]string
}

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	ca, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("make CA signer: %v", err)
	}
	return &fakeVault{ca: ca}
}

var fakeMounts = []string{"ssh_ca_management", "ssh_ca_deploy", "team/infra"}

// fakeRoles are the roles every mount lists, by the allowed_users each reads
// back with. Every one has deploy as its default user.
var fakeRoles = map[string]string{
	"signer":    "admin,deploy,{{identity.entity.name}}",
	"templated": "{{identity.entity.aliases.auth_userpass_1234.name}}",
	"anyone":    "*",
}

// fakeRoleNames are the names of fakeRoles, sorted as Vault lists them.
var fakeRoleNames = []string{"anyone", "signer", "templated"}

// canSign reports whether the token may sign with role on mount.
func (f *fakeVault) canSign(mount, role string) bool {
	if !slices.Contains(fakeMounts, mount) || slices.Contains(f.unsignable, mount) {
		return false
	}
	_, ok := fakeRoles[role]
	return ok || role == mount+"_role"
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("X-Vault-Token")
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/v1/")
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+path)
	f.mu.Unlock()
	authorised := token == fakeToken || token == fakeSupplied

	switch {
	case r.Method == http.MethodGet && path == "sys/health":
		status := f.healthStatus
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"initialized": true, "version": "1.99.0"})
	case r.Method == http.MethodPost && strings.HasPrefix(path, "auth/") && strings.HasSuffix(path, "/login/"+fakeUser):
		var body struct {
			Password string `json:"password"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Password != firstSet(f.password, fakePassword) {
			vaultError(w, http.StatusBadRequest, "invalid username or password")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
			"client_token": fakeToken, "policies": []string{"default"}, "lease_duration": 3600,
		}})
	case r.Method == http.MethodPost && path == "auth/token/revoke-self":
		f.mu.Lock()
		f.revoked = append(f.revoked, token)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/public_key"):
		if !slices.Contains(fakeMounts, strings.TrimSuffix(path, "/public_key")) {
			vaultError(w, http.StatusForbidden, "permission denied")
			return
		}
		_, _ = w.Write(ssh.MarshalAuthorizedKey(f.ca.PublicKey()))
	case r.Method == http.MethodPost && strings.Contains(path, "/sign/") && authorised:
		f.sign(w, r, path)
	case r.Method == http.MethodGet && path == "sys/internal/ui/mounts" && authorised:
		secret := map[string]any{"secret/": map[string]string{"type": "kv"}}
		for _, m := range fakeMounts {
			secret[m+"/"] = map[string]string{"type": "ssh", "description": "CA for " + m}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"secret": secret}})
	case r.Method == http.MethodPost && path == "sys/capabilities-self" && authorised:
		var body struct {
			Paths []string `json:"paths"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		data := map[string][]string{}
		for _, p := range body.Paths {
			mount, role, _ := strings.Cut(p, "/sign/")
			data[p] = []string{"deny"}
			if f.canSign(mount, role) {
				data[p] = []string{"update"}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/roles") && r.URL.Query().Get("list") == "true" &&
		authorised && f.listRoles:
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": fakeRoleNames}})
	case r.Method == http.MethodGet && strings.Contains(path, "/roles/") && authorised && f.readRoles:
		role, _ := url.PathUnescape(path[strings.LastIndex(path, "/roles/")+len("/roles/"):])
		users, ok := fakeRoles[role]
		if !ok {
			vaultError(w, http.StatusNotFound, "")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"allowed_users": users, "default_user": "deploy",
		}})
	default:
		vaultError(w, http.StatusForbidden, "permission denied")
	}
}

func (f *fakeVault) sign(w http.ResponseWriter, r *http.Request, path string) {
	i := strings.LastIndex(path, "/sign/")
	mount := path[:i]
	role, _ := url.PathUnescape(path[i+len("/sign/"):])
	if !f.canSign(mount, role) {
		vaultError(w, http.StatusBadRequest, "unknown role: "+role)
		return
	}
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		vaultError(w, http.StatusBadRequest, "bad request")
		return
	}
	f.mu.Lock()
	f.signed = append(f.signed, body)
	f.mu.Unlock()

	principals := strings.Split(body["valid_principals"], ",")
	for _, p := range principals {
		if p != "admin" && p != "deploy" {
			vaultError(w, http.StatusBadRequest, p+" is not a valid value for valid_principals")
			return
		}
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body["public_key"]))
	if err != nil {
		vaultError(w, http.StatusBadRequest, "failed to parse public_key")
		return
	}
	ttl := time.Hour
	if body["ttl"] != "" {
		ttl, _ = time.ParseDuration(body["ttl"])
	}
	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        ssh.UserCert,
		ValidPrincipals: principals,
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(ttl).Unix()),
	}
	if err := cert.SignCert(rand.Reader, f.ca); err != nil {
		vaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
		"serial_number": "1f", "signed_key": string(ssh.MarshalAuthorizedKey(cert)),
	}})
}

func vaultError(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
}

// seen returns copies of what the fake recorded.
func (f *fakeVault) seen() (requests, revoked []string, signed []map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests), slices.Clone(f.revoked), slices.Clone(f.signed)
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

// fill replaces the placeholders VAULT, CAFILE and KEYS in args.
func fill(args []string, addr, caCert, keyDir string) []string {
	out := slices.Clone(args)
	for i, a := range out {
		switch a {
		case "VAULT":
			out[i] = addr
		case "CAFILE":
			out[i] = caCert
		case "KEYS":
			out[i] = keyDir
		}
	}
	return out
}

// signCmd puts sign in front of args, unless they already run cash save.
func signCmd(args []string) []string {
	if len(args) > 0 && args[0] == "save" {
		return args
	}
	return append([]string{"sign"}, args...)
}

// signArgs is a sign as the fake's user, with the password piped, to which a
// test adds the CAs and the flags it is about.
func signArgs(extra ...string) []string {
	return append([]string{"--address", "VAULT", "--ca-cert", "CAFILE", "--key-dir", "KEYS",
		"--auth-method", "userpass", "--auth-username", fakeUser, "--password-stdin"}, extra...)
}

// readCert reads and parses the certificate for the key at key.
func readCert(t *testing.T, key string) *ssh.Certificate {
	t.Helper()
	data, err := os.ReadFile(key + "-cert.pub")
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("%s-cert.pub holds a %T, want a certificate", key, pub)
	}
	return cert
}

func TestSign(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		args  []string
		input string

		// wantKeys are the key paths stdout should list, relative to home.
		wantKeys       []string
		wantPrincipals []string
		wantRequest    string
		wantBody       map[string]string
		wantLogins     int
		wantRevoked    bool
	}{
		{
			name:     "role naming the mount",
			args:     signArgs("--role", "{mount}_role", "-n", "admin", "--ca", "ssh_ca_management"),
			wantKeys: []string{"keys/ssh_ca_management"}, wantPrincipals: []string{"admin"},
			wantRequest: "POST ssh_ca_management/sign/ssh_ca_management_role", wantLogins: 1, wantRevoked: true,
		},
		{
			name:        "role named outright",
			args:        signArgs("--role", "signer", "-n", "admin", "--ca", "ssh_ca_management"),
			wantKeys:    []string{"keys/ssh_ca_management"},
			wantRequest: "POST ssh_ca_management/sign/signer", wantLogins: 1, wantRevoked: true,
		},
		{
			name:        "mount path with a slash",
			args:        signArgs("--role", "signer", "-n", "admin", "--ca", "team/infra"),
			wantKeys:    []string{"keys/team_infra"},
			wantRequest: "POST team/infra/sign/signer", wantLogins: 1, wantRevoked: true,
		},
		{
			name:     "principal long form",
			args:     signArgs("--role", "signer", "--principal", " deploy ", "--ca", "ssh_ca_management"),
			wantKeys: []string{"keys/ssh_ca_management"}, wantPrincipals: []string{"deploy"},
			wantBody: map[string]string{"valid_principals": "deploy"}, wantLogins: 1, wantRevoked: true,
		},
		{
			name:     "ttl",
			args:     signArgs("--role", "signer", "-n", "admin", "--ttl", "90m", "--ca", "ssh_ca_management"),
			wantKeys: []string{"keys/ssh_ca_management"}, wantBody: map[string]string{"ttl": "5400s", "cert_type": "user"},
			wantLogins: 1, wantRevoked: true,
		},
		{
			name:        "auth path",
			args:        signArgs("--role", "signer", "-n", "admin", "--auth-path", "corp", "--ca", "ssh_ca_management"),
			wantKeys:    []string{"keys/ssh_ca_management"},
			wantRequest: "POST auth/corp/login/jdoe", wantLogins: 1, wantRevoked: true,
		},
		{
			name:     "several CAs, one login",
			args:     signArgs("--role", "signer", "-n", "admin", "--ca", "ssh_ca_management", "--ca", "ssh_ca_deploy"),
			wantKeys: []string{"keys/ssh_ca_management", "keys/ssh_ca_deploy"}, wantLogins: 1, wantRevoked: true,
		},
		{
			name: "key directory under home",
			args: []string{"--address", "VAULT", "--ca-cert", "CAFILE", "--key-dir", "~/certs",
				"--auth-method", "userpass", "--auth-username", fakeUser, "--password-stdin", "--role", "signer", "-n", "admin",
				"--ca", "ssh_ca_management"},
			wantKeys: []string{"certs/ssh_ca_management"}, wantLogins: 1, wantRevoked: true,
		},
		{
			name: "default key directory",
			args: []string{"--address", "VAULT", "--ca-cert", "CAFILE",
				"--auth-method", "userpass", "--auth-username", fakeUser, "--password-stdin", "--role", "signer", "-n", "admin",
				"--ca", "ssh_ca_management"},
			wantKeys: []string{".ssh/ssh_ca_management"}, wantLogins: 1, wantRevoked: true,
		},
		{
			name: "tls server name",
			args: signArgs("--role", "signer", "-n", "admin", "--tls-server-name", "example.com",
				"--ca", "ssh_ca_management"),
			wantKeys: []string{"keys/ssh_ca_management"}, wantLogins: 1, wantRevoked: true,
		},
		{
			// A token the user supplied is used as it is, and never revoked.
			name: "token piped",
			args: []string{"--address", "VAULT", "--ca-cert", "CAFILE", "--key-dir", "KEYS", "--auth-method", "token",
				"--password-stdin", "--role", "signer", "-n", "admin", "--ca", "ssh_ca_management"},
			input:    fakeSupplied + "\n",
			wantKeys: []string{"keys/ssh_ca_management"}, wantLogins: 0, wantRevoked: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeVault(t)
			addr, ca := startVault(t, f)
			home := t.TempDir()
			keyDir := filepath.Join(home, "keys")
			input := tc.input
			if input == "" && slices.Contains(tc.args, "--password-stdin") {
				input = fakePassword + "\n"
			}

			stdout, stderr, err := runHome(t, home, input, signCmd(fill(tc.args, addr, ca, keyDir))...)
			if err != nil {
				t.Fatalf("sign error = %v; stderr:\n%s", err, stderr)
			}

			var want []string
			for _, k := range tc.wantKeys {
				want = append(want, filepath.Join(home, filepath.FromSlash(k)))
			}
			if got := strings.Fields(stdout); !slices.Equal(got, want) {
				t.Errorf("stdout = %q, want the key paths %q", got, want)
			}
			for _, key := range want {
				cert := readCert(t, key)
				if !bytes.Equal(cert.SignatureKey.Marshal(), f.ca.PublicKey().Marshal()) {
					t.Errorf("%s is not signed by the vault's CA", key)
				}
				if tc.wantPrincipals != nil && !slices.Equal(cert.ValidPrincipals, tc.wantPrincipals) {
					t.Errorf("principals = %q, want %q", cert.ValidPrincipals, tc.wantPrincipals)
				}
			}
			if !strings.Contains(stderr, "[+] Signed ") {
				t.Errorf("stderr = %q, want each sign reported", stderr)
			}

			requests, revoked, signed := f.seen()
			if tc.wantRequest != "" && !slices.Contains(requests, tc.wantRequest) {
				t.Errorf("requests = %q, want %q among them", requests, tc.wantRequest)
			}
			logins := 0
			for _, r := range requests {
				if strings.Contains(r, "/login/") {
					logins++
				}
			}
			if logins != tc.wantLogins {
				t.Errorf("logins = %d, want %d", logins, tc.wantLogins)
			}
			if got := slices.Equal(revoked, []string{fakeToken}); got != tc.wantRevoked {
				t.Errorf("revoked = %q, want the login token revoked: %t", revoked, tc.wantRevoked)
			}
			for k, v := range tc.wantBody {
				if signed[0][k] != v {
					t.Errorf("sign request %s = %q, want %q", k, signed[0][k], v)
				}
			}
		})
	}
}

// TestSignSomeFail checks that a target that fails does not stop the others,
// and that a CA that does not exist fails before logging in.
func TestSignSomeFail(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		args        []string
		wantKeys    []string
		wantFailed  []string
		wantLogin   bool
		wantRevoked bool
	}{
		{
			name:       "one CA missing",
			args:       signArgs("--role", "signer", "-n", "admin", "--ca", "ssh_ca_nope", "--ca", "ssh_ca_management"),
			wantKeys:   []string{"ssh_ca_management"},
			wantFailed: []string{"ssh_ca_nope"}, wantLogin: true, wantRevoked: true,
		},
		{
			name:       "every CA missing",
			args:       signArgs("--role", "signer", "-n", "admin", "--ca", "ssh_ca_nope"),
			wantFailed: []string{"ssh_ca_nope"},
		},
		{
			// A comma is part of the mount path, so this is one CA that does
			// not exist rather than two that do.
			name:       "comma kept in the mount path",
			args:       signArgs("--role", "signer", "-n", "admin", "--ca", "ssh_ca_management,ssh_ca_deploy"),
			wantFailed: []string{"ssh_ca_management,ssh_ca_deploy"},
		},
		{
			name:       "principal refused",
			args:       signArgs("--role", "signer", "-n", "root", "--ca", "ssh_ca_management"),
			wantFailed: []string{"ssh_ca_management"}, wantLogin: true, wantRevoked: true,
		},
		{
			name:       "role refused",
			args:       signArgs("--role", "nobody", "-n", "admin", "--ca", "ssh_ca_management"),
			wantFailed: []string{"ssh_ca_management"}, wantLogin: true, wantRevoked: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeVault(t)
			addr, ca := startVault(t, f)
			keyDir := t.TempDir()

			stdout, stderr, err := runWith(t, fakePassword+"\n", signCmd(fill(tc.args, addr, ca, keyDir))...)
			var ec *ExitCodeError
			if !errors.As(err, &ec) || ec.Code != 1 {
				t.Fatalf("sign error = %v, want exit code 1; stderr:\n%s", err, stderr)
			}

			var want []string
			for _, k := range tc.wantKeys {
				want = append(want, filepath.Join(keyDir, k))
			}
			if got := strings.Fields(stdout); !slices.Equal(got, want) {
				t.Errorf("stdout = %q, want %q", got, want)
			}
			for _, name := range tc.wantFailed {
				if !strings.Contains(stderr, "[!] "+name+": ") {
					t.Errorf("stderr = %q, want a [!] line for %s", stderr, name)
				}
				if _, err := os.Stat(filepath.Join(keyDir, name)); err == nil {
					t.Errorf("%s has a key written, want nothing for a failed target", name)
				}
			}
			requests, revoked, _ := f.seen()
			if got := slices.ContainsFunc(requests, func(r string) bool { return strings.Contains(r, "/login/") }); got != tc.wantLogin {
				t.Errorf("logged in = %t, want %t; requests %q", got, tc.wantLogin, requests)
			}
			if got := len(revoked) == 1; got != tc.wantRevoked {
				t.Errorf("revoked = %q, want revoked: %t", revoked, tc.wantRevoked)
			}
		})
	}
}

// TestSignRejects checks that a run which cannot finish says what it needs,
// before connecting to anything.
func TestSignRejects(t *testing.T) {
	t.Parallel()
	ready := []string{"--address", "VAULT", "--auth-method", "token", "--password-stdin", "--role", "signer", "-n", "admin"}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no address", args: []string{"--auth-method", "token", "--ca", "ssh_ca_management"}, want: "--address"},
		{name: "favourite without a vault", args: []string{"mgmt"}, want: "--address"},
		{name: "favourite with a one-off vault", args: append(slices.Clone(ready), "mgmt"), want: `"mgmt"`},
		{name: "no method", args: []string{"--address", "VAULT", "--ca", "ssh_ca_management"}, want: "--auth-method"},
		{name: "unknown method", args: []string{"--address", "VAULT", "--auth-method", "oidc", "--ca", "ssh_ca_management"},
			want: "--auth-method"},
		{name: "jump key without a jump host", args: append(slices.Clone(ready), "--jump-key", "~/.ssh/jump", "--ca", "x"),
			want: "--jump"},
		{name: "no CA", args: ready, want: "--ca"},
		{name: "no role", args: []string{"--address", "VAULT", "--auth-method", "token", "--password-stdin",
			"-n", "admin", "--ca", "x"}, want: "--role"},
		{name: "no principal", args: []string{"--address", "VAULT", "--auth-method", "token", "--password-stdin",
			"--role", "signer", "--ca", "x"}, want: "--principal"},
		{name: "negative ttl", args: append(slices.Clone(ready), "--ttl", "-1h", "--ca", "x"), want: "--ttl"},
		// Vault reads a comma as separating principals, and a certificate is
		// signed for one.
		{name: "two principals", args: []string{"--address", "VAULT", "--auth-method", "token", "--password-stdin",
			"--role", "signer", "-n", "admin,deploy", "--ca", "x"}, want: `--principal "admin,deploy"`},
		{name: "CA climbing out", args: append(slices.Clone(ready), "--ca", "../x"), want: `"../x"`},
		{name: "CA with an empty segment", args: append(slices.Clone(ready), "--ca", "a//b"), want: `"a//b"`},
		{name: "CA with a trailing slash", args: append(slices.Clone(ready), "--ca", "ssh_ca_management/"),
			want: `"ssh_ca_management/"`},
		{name: "CA with a backslash", args: append(slices.Clone(ready), "--ca", `a\b`), want: `"a\\b"`},
		{name: "no username without a terminal", args: []string{"--address", "VAULT", "--auth-method", "ldap",
			"--password-stdin", "--role", "signer", "-n", "admin", "--ca", "x"}, want: "--auth-username"},
		{name: "no password without a terminal", args: []string{"--address", "VAULT", "--auth-method", "ldap",
			"--auth-username", fakeUser, "--role", "signer", "-n", "admin", "--ca", "x"}, want: "--password-stdin"},
		{name: "no token without a terminal", args: []string{"--address", "VAULT", "--auth-method", "token",
			"--role", "signer", "-n", "admin", "--ca", "x"}, want: "--password-stdin"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeVault(t)
			addr, _ := startVault(t, f)

			stdout, _, err := runWith(t, "secret\n", signCmd(fill(tc.args, addr, "", ""))...)
			// The message is the check: it names the flag the user has to fix
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("sign %q error = %v, want it to name %s", tc.args, err, tc.want)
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

// TestSignVaultRefuses checks that a vault that refuses comes back as the
// error, with nothing signed, nothing written and nothing left to revoke.
func TestSignVaultRefuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		health     int
		password   string
		extra      []string
		wantStatus int
	}{
		{name: "sealed", health: http.StatusServiceUnavailable, password: fakePassword,
			wantStatus: http.StatusServiceUnavailable},
		{name: "wrong password", password: "wrong", wantStatus: http.StatusBadRequest},
		{name: "certificate for another name", password: fakePassword,
			extra: []string{"--tls-server-name", "vault.example.org"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeVault(t)
			f.healthStatus = tc.health
			addr, ca := startVault(t, f)
			keyDir := t.TempDir()

			args := signArgs(append(slices.Clone(tc.extra), "--role", "signer", "-n", "admin", "--ca", "ssh_ca_management")...)
			stdout, _, err := runWith(t, tc.password+"\n", signCmd(fill(args, addr, ca, keyDir))...)
			if err == nil {
				t.Fatal("sign error = nil, want the refusal")
			}
			var apiErr *vault.APIError
			if tc.wantStatus != 0 && (!errors.As(err, &apiErr) || apiErr.Status != tc.wantStatus) {
				t.Errorf("sign error = %v, want an *vault.APIError with status %d", err, tc.wantStatus)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing on a failure", stdout)
			}
			if _, revoked, signed := f.seen(); len(revoked) != 0 || len(signed) != 0 {
				t.Errorf("revoked %q, signed %d, want neither without a login", revoked, len(signed))
			}
			if entries, _ := os.ReadDir(keyDir); len(entries) != 0 {
				t.Errorf("key directory holds %d files, want none", len(entries))
			}
		})
	}
}

func TestSignDebug(t *testing.T) {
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
			f := newFakeVault(t)
			addr, ca := startVault(t, f)
			args := signArgs("--role", "signer", "-n", "admin", "--ca", "ssh_ca_management")
			if tc.debug {
				args = append(args, "--debug")
			}

			_, stderr, err := runWith(t, fakePassword+"\n", signCmd(fill(args, addr, ca, t.TempDir()))...)
			if err != nil {
				t.Fatalf("sign error = %v", err)
			}
			if got := strings.Contains(stderr, "level=DEBUG"); got != tc.debug {
				t.Errorf("stderr has debug lines = %t, want %t; stderr:\n%s", got, tc.debug, stderr)
			}
			for _, secret := range []string{fakePassword, fakeToken} {
				if strings.Contains(stderr, secret) {
					t.Errorf("stderr = %q, want %q never logged", stderr, secret)
				}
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
