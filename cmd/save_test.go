package cmd

import (
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/favourites"
)

// saveArgs is a cash save of the favourite name on the fake at addr, with the
// vault given by flags, to which a test adds the flags it is about.
func saveArgs(name, addr, caCert, keyDir string, extra ...string) []string {
	args := append([]string{"save", name}, signArgs("-n", "admin", "--role", "{mount}_role")...)
	return fill(append(args, extra...), addr, caCert, keyDir)
}

// TestSaveVault checks cash save with --address saves the vault with the
// favourite: under the name --vault gives or the favourite's, or not at all
// when a configured vault has the same settings.
func TestSaveVault(t *testing.T) {
	t.Parallel()
	f := newFakeVault(t)
	addr, caCert := startVault(t, f)
	want := config.Vault{Address: addr, CACert: caCert, AuthMethod: config.MethodUserpass, AuthUsername: fakeUser}

	tests := []struct {
		name string
		// before are cash save runs made first, by favourite name and extra
		// flags.
		before    [][]string
		extra     []string
		wantVault string
		wantSaved bool
		wantNames []string
	}{
		{name: "no config", wantVault: "mgmt", wantSaved: true, wantNames: []string{"mgmt"}},
		{name: "named by --vault", extra: []string{"--vault", "sre"}, wantVault: "sre", wantSaved: true,
			wantNames: []string{"sre"}},
		{name: "a second line on the same vault", before: [][]string{{"first", "--vault", "sre"}},
			extra: []string{"--vault", "sre"}, wantVault: "sre", wantNames: []string{"sre"}},
		{name: "matched without --vault", before: [][]string{{"first", "--vault", "sre"}},
			wantVault: "sre", wantNames: []string{"sre"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			keyDir := filepath.Join(home, "keys")
			for _, b := range tc.before {
				if _, stderr, err := runHome(t, home, fakePassword+"\n",
					saveArgs(b[0], addr, caCert, keyDir, append(b[1:], "--ca", "ssh_ca_deploy")...)...); err != nil {
					t.Fatalf("save %s error = %v; stderr:\n%s", b[0], err, stderr)
				}
			}

			args := saveArgs("mgmt", addr, caCert, keyDir, append(tc.extra, "--ca", "ssh_ca_management")...)
			_, stderr, err := runHome(t, home, fakePassword+"\n", args...)
			if err != nil {
				t.Fatalf("save error = %v; stderr:\n%s", err, stderr)
			}
			saved := "[+] Saved vault " + tc.wantVault + "\n[+] Saved favourite mgmt"
			if got := strings.Contains(stderr, saved); got != tc.wantSaved {
				t.Errorf("stderr = %q, want the vault saved: %t", stderr, tc.wantSaved)
			}
			if !strings.Contains(stderr, "[+] Saved favourite mgmt") {
				t.Errorf("stderr = %q, want the favourite saved", stderr)
			}

			cfg, err := config.Load(config.Path(home))
			if err != nil {
				t.Fatal(err)
			}
			got := cfg.Vaults[tc.wantVault]
			known := got.KnownCAs["ssh_ca_management"]
			got.KnownCAs = nil
			if !slices.Equal(cfg.Names(), tc.wantNames) || !reflect.DeepEqual(got, want) {
				t.Errorf("config vaults = %+v, want only %s: %+v", cfg.Vaults, tc.wantVault, want)
			}
			if fp := ssh.FingerprintSHA256(f.ca.PublicKey()); known != fp {
				t.Errorf("vault %s known CA ssh_ca_management = %q, want %q", tc.wantVault, known, fp)
			}
			favs, err := favourites.Load(favourites.Path(home))
			if err != nil {
				t.Fatal(err)
			}
			wantFav := favourites.Favourite{Name: "mgmt", Vault: tc.wantVault, CA: "ssh_ca_management",
				Role: "ssh_ca_management_role", Principal: "admin"}
			if got, ok := favs.Get("mgmt"); !ok || got != wantFav {
				t.Errorf("saved %+v, %t; want %+v", got, ok, wantFav)
			}

			stdout, stderr, err := runHome(t, home, fakePassword+"\n", "sign", "mgmt", "--key-dir", keyDir, "--password-stdin")
			if err != nil || strings.TrimSpace(stdout) != filepath.Join(keyDir, "ssh_ca_management") {
				t.Errorf("sign mgmt = %q, %v; stderr:\n%s", stdout, err, stderr)
			}
		})
	}
}

// TestSaveVaultConfigured checks a vault given by flags with the settings of
// a configured one is that vault, whose own role setting is left alone.
func TestSaveVaultConfigured(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.write(t, nil)
	prod := r.vaults["prod"]

	args := []string{"save", "mgmt", "--address", prod["address"].(string), "--ca-cert", prod["ca_cert"].(string),
		"--auth-method", "userpass", "--auth-username", fakeUser, "-n", "admin", "--ca", "ssh_ca_management",
		"--password-stdin"}
	_, stderr, err := runHome(t, r.home, fakePassword+"\n", args...)
	if err != nil {
		t.Fatalf("save error = %v; stderr:\n%s", err, stderr)
	}
	if strings.Contains(stderr, "Saved vault") {
		t.Errorf("stderr = %q, want no vault saved", stderr)
	}
	cfg, err := config.Load(config.Path(r.home))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Names(), []string{"dev", "prod"}) || cfg.Vaults["prod"].Role != "{mount}_role" {
		t.Errorf("config vaults = %+v, want dev and prod unchanged", cfg.Vaults)
	}
	favs, err := favourites.Load(favourites.Path(r.home))
	if err != nil {
		t.Fatal(err)
	}
	// The role is prod's own setting, as a sign on prod would use.
	want := favourites.Favourite{Name: "mgmt", Vault: "prod", CA: "ssh_ca_management",
		Role: "ssh_ca_management_role", Principal: "admin"}
	if got, ok := favs.Get("mgmt"); !ok || got != want {
		t.Errorf("saved %+v, %t; want %+v", got, ok, want)
	}
}

// TestSaveVaultRejects checks a vault given by flags that cannot be saved is
// refused before anything connects.
func TestSaveVaultRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// copyProd adds a vault with prod's settings under this name.
		copyProd string
		fav      string
		extra    []string
		user     string
		want     string
	}{
		{name: "--vault with other settings", fav: "x", extra: []string{"--vault", "dev"},
			want: `vault "dev" in the config has other settings`},
		{name: "the favourite's name taken by a vault", fav: "dev", user: "other",
			want: `vault "dev" in the config has other settings: pass --vault`},
		{name: "two vaults match", fav: "x", copyProd: "prod2",
			want: "vaults prod, prod2 have these settings: pass --vault"},
		{name: "a vault name with a slash", fav: "x", extra: []string{"--vault", "a/b"},
			want: "--vault"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			if tc.copyProd != "" {
				r.vaults[tc.copyProd] = maps.Clone(r.vaults["prod"])
			}
			r.write(t, nil)
			prod := r.vaults["prod"]
			user := fakeUser
			if tc.user != "" {
				user = tc.user
			}
			args := append([]string{"save", tc.fav, "--address", prod["address"].(string),
				"--ca-cert", prod["ca_cert"].(string), "--auth-method", "userpass", "--auth-username", user,
				"-n", "admin", "--ca", "ssh_ca_management", "--password-stdin"}, tc.extra...)
			_, _, err := runHome(t, r.home, fakePassword+"\n", args...)
			// The message is the check: it names the vault or flag the user has to fix
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("save error = %v, want it to say %q", err, tc.want)
			}
			if requests, _, _ := r.prod.seen(); len(requests) != 0 {
				t.Errorf("requests = %q, want none before the vault is settled", requests)
			}
		})
	}
}
