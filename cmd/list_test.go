package cmd

import (
	"os"
	"strings"
	"testing"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/favourites"
)

// TestList checks the bare invocation lists each favourite with the time its
// certificate has left, without connecting.
func TestList(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	other := favourites.Favourite{Name: "other", Vault: "prod", CA: "ssh_ca_management", Principal: "ops"}
	r.write(t, nil, favMgmt, favDeploy, other)
	if _, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "mgmt", "--ttl", "1h", "--password-stdin"); err != nil {
		t.Fatalf("sign error = %v; stderr:\n%s", err, stderr)
	}
	before, _, _ := r.prod.seen()

	stdout, _, err := runHome(t, r.home, "")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	want := [][]string{
		{"NAME", "VAULT", "CA", "PRINCIPAL", "CERTIFICATE"},
		{"mgmt", "prod", "ssh_ca_management", "admin", "59m", "left"},
		{"deploy", "dev", "ssh_ca_deploy", "deploy", "no", "certificate"},
		{"other", "prod", "ssh_ca_management", "ops", "for", "another", "principal"},
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != len(want) {
		t.Fatalf("list = %q, want %d lines", stdout, len(want))
	}
	for i, line := range lines {
		if got := strings.Fields(line); strings.Join(got, " ") != strings.Join(want[i], " ") {
			t.Errorf("line %d = %q, want %q", i, got, want[i])
		}
	}
	if after, _, _ := r.prod.seen(); len(after) != len(before) {
		t.Errorf("list made requests %q, want none", after[len(before):])
	}
}

func TestListNothingSaved(t *testing.T) {
	t.Parallel()
	stdout, _, err := runHome(t, t.TempDir(), "")
	if err != nil || stdout != "" {
		t.Errorf("list = %q, %v; want nothing on stdout and no error", stdout, err)
	}
}

func TestListRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		config string
		args   []string
		want   string
	}{
		{name: "a favourite as an argument", args: []string{"mgmt"}, want: `unknown command "mgmt"`},
		{name: "a broken config", config: `{"version": 1, "min_valid": "1h", "vaults": {}}`, want: `unknown key "min_valid"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			if tc.config != "" {
				if err := os.MkdirAll(config.Dir(home), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(config.Path(home), []byte(tc.config), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, _, err := runHome(t, home, "", tc.args...)
			// The message is the check: it names what the user has to fix
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("cash %q error = %v, want it to say %q", tc.args, err, tc.want)
			}
		})
	}
}
