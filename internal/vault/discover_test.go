package vault

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

// reply is a canned response.
type reply struct {
	status int
	body   string
}

// canned answers each "METHOD /v1/path?query" it is given a reply for, and
// refuses anything else as Vault refuses a path the token has no grant on.
type canned struct {
	replies map[string]reply

	mu     sync.Mutex
	bodies []string
}

func (c *canned) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body json.RawMessage
	_ = json.NewDecoder(r.Body).Decode(&body)
	c.mu.Lock()
	c.bodies = append(c.bodies, string(body))
	c.mu.Unlock()

	req := r.Method + " " + r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		req += "?" + r.URL.RawQuery
	}
	rep, ok := c.replies[req]
	if !ok {
		rep = reply{http.StatusForbidden, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`}
	}
	w.WriteHeader(rep.status)
	_, _ = w.Write([]byte(rep.body))
}

// cannedClient returns a client holding a token, talking to a server that
// gives replies.
func cannedClient(t *testing.T, replies map[string]reply) (*Client, *canned) {
	t.Helper()
	f := &canned{replies: replies}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	c := newClient(t, Options{Address: srv.URL, CACert: certPEM(srv)})
	c.UseToken(testToken)
	return c, f
}

// uiMounts is what sys/internal/ui/mounts returned for a token that can sign
// with two SSH CAs, trimmed.
const uiMounts = `{"data":{"auth":{"userpass/":{"type":"userpass"}},"secret":{
	"cubbyhole/":{"type":"cubbyhole","description":"per-token private secret storage"},
	"ssh_ca_management/":{"type":"ssh","description":"management hosts"},
	"team/infra/":{"type":"ssh","description":""},
	"ssh_ca_deploy/":{"type":"ssh","description":""},
	"secret/":{"type":"kv","description":"key/value secret storage"}}}}`

func TestSSHMounts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		reply      reply
		want       []Mount
		wantStatus int
	}{
		{
			name:  "SSH mounts only, sorted, without the slash",
			reply: reply{http.StatusOK, uiMounts},
			want: []Mount{
				{Path: "ssh_ca_deploy"},
				{Path: "ssh_ca_management", Description: "management hosts"},
				{Path: "team/infra"},
			},
		},
		{name: "none", reply: reply{http.StatusOK, `{"data":{"secret":{"secret/":{"type":"kv"}}}}`}},
		{name: "refused", reply: reply{http.StatusForbidden, `{"errors":["permission denied"]}`},
			wantStatus: http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _ := cannedClient(t, map[string]reply{"GET /v1/sys/internal/ui/mounts": tc.reply})
			got, err := c.SSHMounts(t.Context())
			if tc.wantStatus != 0 {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Status != tc.wantStatus {
					t.Fatalf("SSHMounts() error = %v, want an *APIError with status %d", err, tc.wantStatus)
				}
				return
			}
			if err != nil {
				t.Fatalf("SSHMounts() error = %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("SSHMounts() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRoles(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		mount      string
		want       []string
		wantStatus int
	}{
		{name: "listed", mount: "ssh_ca_management", want: []string{"ops", "ssh_ca_management_role"}},
		{name: "mount path escaped", mount: "team/a b", want: []string{"signer"}},
		{name: "none", mount: "ssh_ca_empty"},
		{name: "not found with a message", mount: "ssh_ca_nope", wantStatus: http.StatusNotFound},
		{name: "no list capability", mount: "ssh_ca_deploy", wantStatus: http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _ := cannedClient(t, map[string]reply{
				"GET /v1/ssh_ca_management/roles?list=true": {http.StatusOK,
					`{"data":{"keys":["ops","ssh_ca_management_role"]}}`},
				"GET /v1/team/a%20b/roles?list=true":   {http.StatusOK, `{"data":{"keys":["signer"]}}`},
				"GET /v1/ssh_ca_empty/roles?list=true": {http.StatusNotFound, `{"errors":[]}`},
				"GET /v1/ssh_ca_nope/roles?list=true": {http.StatusNotFound,
					`{"errors":["no handler for route \"ssh_ca_nope/roles\""]}`},
			})
			got, err := c.Roles(t.Context(), tc.mount)
			if tc.wantStatus != 0 {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Status != tc.wantStatus || apiErr.Method != "LIST" {
					t.Fatalf("Roles(%q) error = %v, want an *APIError for LIST with status %d", tc.mount, err, tc.wantStatus)
				}
				return
			}
			if err != nil {
				t.Fatalf("Roles(%q) error = %v", tc.mount, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Roles(%q) = %q, want %q", tc.mount, got, tc.want)
			}
		})
	}
}

func TestRole(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		role       string
		want       Role
		wantStatus int
	}{
		{
			name: "users and templates as given",
			role: "ssh_ca_management_role",
			want: Role{
				AllowedUsers: []string{"admin", "management", "{{identity.entity.aliases.auth_userpass_c9fb996a.name}}"},
				DefaultUser:  "admin",
			},
		},
		{name: "any user", role: "open", want: Role{AllowedUsers: []string{"*"}}},
		{name: "role name escaped", role: "a b", want: Role{DefaultUser: "deploy"}},
		{name: "no read capability", role: "hidden", wantStatus: http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _ := cannedClient(t, map[string]reply{
				"GET /v1/ssh_ca_management/roles/ssh_ca_management_role": {http.StatusOK, `{"data":{
					"allowed_users":"admin, management,,{{identity.entity.aliases.auth_userpass_c9fb996a.name}}",
					"default_user":"admin","key_type":"ca"}}`},
				"GET /v1/ssh_ca_management/roles/open": {http.StatusOK, `{"data":{"allowed_users":"*"}}`},
				"GET /v1/ssh_ca_management/roles/a%20b": {http.StatusOK,
					`{"data":{"allowed_users":"","default_user":"deploy"}}`},
			})
			got, err := c.Role(t.Context(), "ssh_ca_management", tc.role)
			if tc.wantStatus != 0 {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Status != tc.wantStatus {
					t.Fatalf("Role(%q) error = %v, want an *APIError with status %d", tc.role, err, tc.wantStatus)
				}
				return
			}
			if err != nil {
				t.Fatalf("Role(%q) error = %v", tc.role, err)
			}
			if !slices.Equal(got.AllowedUsers, tc.want.AllowedUsers) || got.DefaultUser != tc.want.DefaultUser {
				t.Errorf("Role(%q) = %+v, want %+v", tc.role, *got, tc.want)
			}
		})
	}
}

func TestCanSign(t *testing.T) {
	t.Parallel()
	checks := []SignCheck{
		{Mount: "ssh_ca_management", Role: "ssh_ca_management_role"},
		{Mount: "ssh_ca_deploy", Role: "ssh_ca_deploy_role"},
		{Mount: "ssh_ca_empty", Role: "ssh_ca_empty_role"},
		{Mount: "team/infra", Role: "signer"},
		{Mount: "ssh_ca_root", Role: "r"},
		{Mount: "ssh_ca_mixed", Role: "r"},
	}
	// The shape Vault answers in, with each path in data and again at the top
	// level. team/infra is missing, so cash cannot tell for it.
	c, f := cannedClient(t, map[string]reply{
		"POST /v1/sys/capabilities-self": {http.StatusOK, `{
			"ssh_ca_management/sign/ssh_ca_management_role":["update"],
			"data":{
				"ssh_ca_management/sign/ssh_ca_management_role":["update"],
				"ssh_ca_deploy/sign/ssh_ca_deploy_role":["read","list"],
				"ssh_ca_empty/sign/ssh_ca_empty_role":["deny"],
				"ssh_ca_root/sign/r":["root"],
				"ssh_ca_mixed/sign/r":["deny","update"]}}`},
	})

	got, err := c.CanSign(t.Context(), checks)
	if err != nil {
		t.Fatalf("CanSign() error = %v", err)
	}
	want := map[SignCheck]bool{
		checks[0]: true,
		checks[1]: false,
		checks[2]: false,
		checks[4]: true,
		checks[5]: false,
	}
	if !maps.Equal(got, want) {
		t.Errorf("CanSign() = %v, want %v", got, want)
	}
	var sent struct {
		Paths []string `json:"paths"`
	}
	if err := json.Unmarshal([]byte(f.bodies[0]), &sent); err != nil {
		t.Fatalf("read request body: %v", err)
	}
	if want := "team/infra/sign/signer"; !slices.Contains(sent.Paths, want) {
		t.Errorf("paths sent = %q, want %q unescaped among them", sent.Paths, want)
	}
}

func TestCanSignRefused(t *testing.T) {
	t.Parallel()
	c, _ := cannedClient(t, nil)
	_, err := c.CanSign(t.Context(), []SignCheck{{Mount: "ssh_ca_management", Role: "r"}})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		t.Fatalf("CanSign() error = %v, want an *APIError with status 403", err)
	}
}

// TestAPIErrorFlattens checks that Vault's list-of-errors form, which a 403
// takes, is reported on one line.
func TestAPIErrorFlattens(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "one error", body: `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`,
			want: "permission denied (GET p: 403)"},
		{name: "two errors", body: `{"errors":["2 errors occurred:\n\t* a\n\t* b\n\n"]}`,
			want: "a; b (GET p: 403)"},
		{name: "plain", body: `{"errors":["ttl is larger than maximum allowed 43200"]}`,
			want: "ttl is larger than maximum allowed 43200 (GET p: 403)"},
		{name: "none", body: `{"errors":[]}`, want: "no message (GET p: 403)"},
		{name: "not JSON", body: `upstream timed out`, want: "no message (GET p: 403)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := apiError(http.MethodGet, "p", http.StatusForbidden, []byte(tc.body)).Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}
