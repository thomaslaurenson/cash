package cmd

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/favourites"
)

const devPassword = "dev horse"

// rig is a home directory whose config has two vaults, each a fake: prod,
// whose role setting names the role after the mount, and dev, with no role
// setting and its own password.
type rig struct {
	home      string
	prod, dev *fakeVault
	vaults    map[string]map[string]any
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{home: t.TempDir(), prod: newFakeVault(t), dev: newFakeVault(t)}
	r.dev.password = devPassword
	entry := func(f *fakeVault) map[string]any {
		addr, caCert := startVault(t, f)
		return map[string]any{"address": addr, "ca_cert": caCert, "auth_method": "userpass", "auth_username": fakeUser}
	}
	r.vaults = map[string]map[string]any{"prod": entry(r.prod), "dev": entry(r.dev)}
	r.vaults["prod"]["role"] = "{mount}_role"
	return r
}

// write puts the config, with extra top-level keys, and favs in the rig's
// home.
func (r *rig) write(t *testing.T, extra map[string]any, favs ...favourites.Favourite) {
	t.Helper()
	cfg := map[string]any{"version": 1, "vaults": r.vaults}
	maps.Copy(cfg, extra)
	writeJSON(t, config.Path(r.home), cfg)
	if len(favs) > 0 {
		writeJSON(t, favourites.Path(r.home), favourites.File{Version: 1, Favourites: favs})
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

var (
	favMgmt   = favourites.Favourite{Name: "mgmt", Vault: "prod", CA: "ssh_ca_management", Principal: "admin"}
	favDeploy = favourites.Favourite{Name: "deploy", Vault: "dev", CA: "ssh_ca_deploy", Role: "signer",
		Principal: "deploy", TTL: "90m"}
)

// TestSignConfigured signs targets on configured vaults, with the passwords
// piped one line per vault in the order the vaults first appear.
func TestSignConfigured(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		extra map[string]any
		favs  []favourites.Favourite
		args  []string
		input string

		// wantKeys are the key paths stdout should list, relative to home.
		wantKeys       []string
		wantPrincipals []string
		wantProd       []string
		wantDev        []string
		wantBody       map[string]string
	}{
		{
			name: "favourite, role from the vault's setting",
			favs: []favourites.Favourite{favMgmt}, args: []string{"mgmt"}, input: fakePassword,
			wantKeys: []string{".ssh/ssh_ca_management"}, wantPrincipals: []string{"admin"},
			wantProd: []string{"POST ssh_ca_management/sign/ssh_ca_management_role"},
		},
		{
			name: "favourite's role, principal and ttl",
			favs: []favourites.Favourite{favDeploy}, args: []string{"deploy"}, input: devPassword,
			wantKeys: []string{".ssh/ssh_ca_deploy"}, wantPrincipals: []string{"deploy"},
			wantDev: []string{"POST ssh_ca_deploy/sign/signer"}, wantBody: map[string]string{"ttl": "5400s"},
		},
		{
			name: "flags override the favourite",
			favs: []favourites.Favourite{favDeploy}, input: devPassword,
			args:     []string{"deploy", "--role", "{mount}_role", "-n", "admin", "--ttl", "1h"},
			wantKeys: []string{".ssh/ssh_ca_deploy"}, wantPrincipals: []string{"admin"},
			wantDev: []string{"POST ssh_ca_deploy/sign/ssh_ca_deploy_role"}, wantBody: map[string]string{"ttl": "3600s"},
		},
		{
			// dev appears first, so it takes the first line.
			name: "favourites on two vaults",
			favs: []favourites.Favourite{favMgmt, favDeploy}, args: []string{"deploy", "mgmt"},
			input:    devPassword + "\n" + fakePassword,
			wantKeys: []string{".ssh/ssh_ca_deploy", ".ssh/ssh_ca_management"},
		},
		{
			// The favourite is on dev, which therefore takes the first line.
			name: "favourite and CAs, in that order",
			favs: []favourites.Favourite{favDeploy}, input: devPassword + "\n" + fakePassword,
			args: []string{"deploy", "--vault", "prod", "--ca", "team/infra", "--ca", "ssh_ca_management",
				"-n", "admin"},
			wantKeys: []string{".ssh/ssh_ca_deploy", ".ssh/team_infra", ".ssh/ssh_ca_management"},
		},
		{
			name: "CA on a vault", input: devPassword,
			args:     []string{"--vault", "dev", "--ca", "ssh_ca_deploy", "--role", "signer", "-n", "admin"},
			wantKeys: []string{".ssh/ssh_ca_deploy"}, wantDev: []string{"POST ssh_ca_deploy/sign/signer"},
		},
		{
			name: "key directory from the config", extra: map[string]any{"key_dir": "~/certs"},
			favs: []favourites.Favourite{favMgmt}, args: []string{"mgmt"}, input: fakePassword,
			wantKeys: []string{"certs/ssh_ca_management"},
		},
		{
			name: "--key-dir over the config", extra: map[string]any{"key_dir": "~/certs"},
			favs: []favourites.Favourite{favMgmt}, args: []string{"mgmt", "--key-dir", "~/other"}, input: fakePassword,
			wantKeys: []string{"other/ssh_ca_management"},
		},
		{
			name: "vault flag for one run",
			favs: []favourites.Favourite{favMgmt}, args: []string{"mgmt", "--auth-path", "corp"}, input: fakePassword,
			wantKeys: []string{".ssh/ssh_ca_management"}, wantProd: []string{"POST auth/corp/login/" + fakeUser},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.write(t, tc.extra, tc.favs...)

			args := append(signCmd(tc.args), "--password-stdin")
			stdout, stderr, err := runHome(t, r.home, tc.input+"\n", args...)
			if err != nil {
				t.Fatalf("sign error = %v; stderr:\n%s", err, stderr)
			}
			var want []string
			for _, k := range tc.wantKeys {
				want = append(want, filepath.Join(r.home, filepath.FromSlash(k)))
			}
			if got := strings.Fields(stdout); !slices.Equal(got, want) {
				t.Errorf("stdout = %q, want the key paths %q", got, want)
			}
			for _, key := range want {
				cert := readCert(t, key)
				if tc.wantPrincipals != nil && !slices.Equal(cert.ValidPrincipals, tc.wantPrincipals) {
					t.Errorf("%s principals = %q, want %q", key, cert.ValidPrincipals, tc.wantPrincipals)
				}
			}
			for _, c := range []struct {
				f    *fakeVault
				want []string
			}{{r.prod, tc.wantProd}, {r.dev, tc.wantDev}} {
				requests, _, signed := c.f.seen()
				for _, w := range c.want {
					if !slices.Contains(requests, w) {
						t.Errorf("requests = %q, want %q among them", requests, w)
					}
				}
				for k, v := range tc.wantBody {
					if len(signed) > 0 && signed[0][k] != v {
						t.Errorf("sign request %s = %q, want %q", k, signed[0][k], v)
					}
				}
			}
		})
	}
}

// TestSignConfiguredRejects checks that a run which cannot finish says why
// before connecting to anything.
func TestSignConfiguredRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		favs   []favourites.Favourite
		one    bool
		broken string
		args   []string
		want   string
	}{
		{name: "unknown favourite", favs: []favourites.Favourite{favMgmt, favDeploy}, args: []string{"web"},
			want: `no favourite "web": the favourites are mgmt, deploy`},
		{name: "no favourites saved", args: []string{"web"}, want: "none are saved"},
		{name: "unknown vault", args: []string{"--vault", "test", "--ca", "x"},
			want: `no vault "test" in the config: the vaults are dev, prod`},
		{name: "CA without a vault", args: []string{"--ca", "x"}, want: "pass --vault"},
		// Even the only vault needs --vault without a terminal.
		{name: "CA on the only vault", one: true, args: []string{"--ca", "x"},
			want: "stdin is not a terminal, so pass --vault"},
		{name: "vault without a CA beside a favourite", favs: []favourites.Favourite{favMgmt},
			args: []string{"mgmt", "--vault", "prod"}, want: "pass --ca"},
		{name: "vault flags across two vaults", favs: []favourites.Favourite{favMgmt, favDeploy},
			args: []string{"mgmt", "deploy", "--jump", "bastion"}, want: "these targets are on prod, dev"},
		{name: "favourite on a vault not configured",
			favs: []favourites.Favourite{{Name: "old", Vault: "staging", CA: "x"}}, args: []string{"old"},
			want: `favourite "old": no vault "staging"`},
		{name: "favourite with a bad ttl", favs: []favourites.Favourite{{Name: "f", Vault: "prod", CA: "x", TTL: "8"}},
			args: []string{"f"}, want: `favourite "f": ttl "8"`},
		{name: "favourite with two principals",
			favs: []favourites.Favourite{{Name: "f", Vault: "prod", CA: "x", Principal: "a,b"}},
			args: []string{"f"}, want: `favourite "f": principal "a,b"`},
		{name: "save with two targets", args: []string{"save", "both", "--vault", "prod", "--ca", "x", "--ca", "y"},
			want: "cash save signs one target"},
		{name: "save under a name taken", favs: []favourites.Favourite{favMgmt},
			args: []string{"save", "mgmt", "--vault", "prod", "--ca", "x"}, want: "already exists"},
		{name: "save as a command", args: []string{"save", "version", "--vault", "prod", "--ca", "x"},
			want: "cash command"},
		{name: "save with vault flags", args: []string{"save", "new", "--vault", "prod", "--ca", "x", "--jump", "b"},
			want: "pass --address to save them as a vault"},
		{name: "save without a CA", args: []string{"save", "new", "--vault", "prod"},
			want: "stdin is not a terminal, so pass --ca"},
		{name: "save with no name", args: []string{"save", "--vault", "prod", "--ca", "x"},
			want: "the favourite's name"},
		{name: "empty flag", favs: []favourites.Favourite{favMgmt}, args: []string{"mgmt", "--jump", ""},
			want: "--jump is empty"},
		{name: "no username for the vault", favs: []favourites.Favourite{favMgmt}, args: []string{"mgmt"},
			broken: "auth_username", want: `set auth_username for vault "prod"`},
		{name: "config with an unknown key", args: []string{"mgmt"}, broken: "key", want: `unknown key "rol"`},
		{name: "nothing named", args: nil, want: "name a favourite, or pass --ca"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			if tc.one {
				delete(r.vaults, "dev")
			}
			switch tc.broken {
			case "auth_username":
				delete(r.vaults["prod"], "auth_username")
			case "key":
				r.vaults["prod"]["rol"] = "x"
			}
			r.write(t, nil, tc.favs...)

			args := append(signCmd(tc.args), "--password-stdin", "-n", "admin")
			stdout, _, err := runHome(t, r.home, fakePassword+"\n", args...)
			// The message is the check: it names what the user has to fix
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("sign %q error = %v, want it to say %q", tc.args, err, tc.want)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing on a failure", stdout)
			}
			for _, f := range []*fakeVault{r.prod, r.dev} {
				if requests, _, _ := f.seen(); len(requests) != 0 {
					t.Errorf("requests = %q, want none before the targets are settled", requests)
				}
			}
		})
	}
}

// TestSignOneOffRejects checks the targets that name a configured vault
// cannot go with --address.
func TestSignOneOffRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "vault", args: []string{"--vault", "prod", "--ca", "x"}, want: "--vault"},
		{name: "no config and no address", args: []string{"--ca", "x"}, want: "pass --address"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := tc.args
			if tc.name != "no config and no address" {
				args = append([]string{"--address", "https://vault.example.org", "--auth-method", "token"}, args...)
			}
			_, _, err := runWith(t, "", signCmd(args)...)
			// The message is the check: it names the flag the user has to fix
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("sign %q error = %v, want it to name %s", args, err, tc.want)
			}
		})
	}
}

// TestSignSeveralVaultsOneFails checks that a vault that cannot be reached
// fails only its own targets, and still takes its line of stdin, so the next
// vault reads its own password.
func TestSignSeveralVaultsOneFails(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.dev.healthStatus = http.StatusServiceUnavailable
	r.write(t, nil, favMgmt, favDeploy)

	stdout, stderr, err := runHome(t, r.home, devPassword+"\n"+fakePassword+"\n", "sign", "deploy", "mgmt", "--password-stdin")
	var ec *ExitCodeError
	if !errors.As(err, &ec) || ec.Code != 1 {
		t.Fatalf("sign error = %v, want exit code 1; stderr:\n%s", err, stderr)
	}
	if want := filepath.Join(r.home, ".ssh", "ssh_ca_management"); strings.TrimSpace(stdout) != want {
		t.Errorf("stdout = %q, want only %s", stdout, want)
	}
	if !strings.Contains(stderr, "[!] dev: vault is sealed") {
		t.Errorf("stderr = %q, want the sealed vault reported", stderr)
	}
}

// TestSave checks cash save keeps the target as it signed, and that the
// favourite then signs on its own.
func TestSave(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.write(t, nil)

	_, stderr, err := runHome(t, r.home, fakePassword+"\n", "save", "mgmt", "--vault", "prod",
		"--ca", "ssh_ca_management", "-n", "admin", "--ttl", "8h", "--password-stdin")
	if err != nil {
		t.Fatalf("save error = %v; stderr:\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "[+] Saved favourite mgmt") {
		t.Errorf("stderr = %q, want the save reported", stderr)
	}
	favs, err := favourites.Load(favourites.Path(r.home))
	if err != nil {
		t.Fatal(err)
	}
	want := favourites.Favourite{Name: "mgmt", Vault: "prod", CA: "ssh_ca_management",
		Role: "ssh_ca_management_role", Principal: "admin", TTL: "8h"}
	if got, ok := favs.Get("mgmt"); !ok || got != want {
		t.Errorf("saved %+v, %t; want %+v", got, ok, want)
	}

	stdout, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "mgmt", "--password-stdin")
	if err != nil || strings.TrimSpace(stdout) != filepath.Join(r.home, ".ssh", "ssh_ca_management") {
		t.Errorf("sign mgmt = %q, %v; stderr:\n%s", stdout, err, stderr)
	}
}

// TestSaveNotAfterAFailedSign checks a target that did not sign is not saved.
func TestSaveNotAfterAFailedSign(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.write(t, nil)

	_, _, err := runHome(t, r.home, fakePassword+"\n", "save", "mgmt", "--vault", "prod",
		"--ca", "ssh_ca_management", "-n", "root", "--password-stdin")
	if err == nil {
		t.Fatal("sign error = nil, want the refused principal")
	}
	if _, err := os.Stat(favourites.Path(r.home)); err == nil {
		t.Error("favourites.json was written, want nothing saved for a failed sign")
	}
}

func TestShortDuration(t *testing.T) {
	t.Parallel()
	tests := []struct {
		d    time.Duration
		want string
	}{
		{d: 8 * time.Hour, want: "8h"},
		{d: 90 * time.Minute, want: "1h30m"},
		{d: 45 * time.Minute, want: "45m"},
		{d: 90 * time.Second, want: "1m30s"},
		{d: 2*time.Hour + 5*time.Second, want: "2h0m5s"},
	}
	for _, tc := range tests {
		if got := shortDuration(tc.d); got != tc.want {
			t.Errorf("shortDuration(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestTimeLeft(t *testing.T) {
	t.Parallel()
	tests := []struct {
		d    time.Duration
		want string
	}{
		{d: 30 * time.Second, want: "under a minute"},
		{d: 42 * time.Minute, want: "42m"},
		{d: 9*time.Hour + 12*time.Minute + 30*time.Second, want: "9h 12m"},
		{d: 50 * time.Hour, want: "2d 2h"},
	}
	for _, tc := range tests {
		if got := timeLeft(tc.d); got != tc.want {
			t.Errorf("timeLeft(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestCompleteConfigured(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.write(t, nil, favMgmt, favDeploy)
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "favourites", args: []string{""}, want: []string{"mgmt", "deploy"}},
		{name: "a prefix narrows them", args: []string{"m"}, want: []string{"mgmt"}},
		{name: "one already given is not offered", args: []string{"mgmt", ""}, want: []string{"deploy"}},
		{name: "vaults", args: []string{"--vault", ""}, want: []string{"dev", "prod"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stdout, _, err := runHome(t, r.home, "", append([]string{"__complete", "sign"}, tc.args...)...)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(stdout), "\n")
			var got []string
			for _, l := range lines[:len(lines)-1] {
				name, _, _ := strings.Cut(l, "\t")
				if name != "completion" && name != "help" && name != "save" && name != "version" {
					got = append(got, name)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("complete(%q) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}
}

// TestKnownCAs checks each CA a run reaches is recorded in its vault's
// known_cas in the config, and that neither a CA that does not exist nor one
// reached on a one-off vault is.
func TestKnownCAs(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.write(t, nil, favMgmt, favDeploy)
	if _, stderr, err := runHome(t, r.home, fakePassword+"\n"+devPassword+"\n", "sign", "mgmt", "deploy", "--password-stdin"); err != nil {
		t.Fatalf("sign error = %v; stderr:\n%s", err, stderr)
	}
	if _, _, err := runHome(t, r.home, fakePassword+"\n", "sign", "--vault", "prod", "--ca", "ssh_ca_nope",
		"-n", "admin", "--password-stdin"); err == nil {
		t.Fatal("sign with a missing CA error = nil, want exit code 1")
	}
	addr, caCert := startVault(t, r.prod)
	if _, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "--address", addr, "--ca-cert", caCert,
		"--auth-method", "userpass", "--auth-username", fakeUser, "--role", "signer", "-n", "admin",
		"--ca", "team/infra", "--password-stdin"); err != nil {
		t.Fatalf("one-off sign error = %v; stderr:\n%s", err, stderr)
	}

	cfg, err := config.Load(config.Path(r.home))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"prod": {"ssh_ca_management": ssh.FingerprintSHA256(r.prod.ca.PublicKey())},
		"dev":  {"ssh_ca_deploy": ssh.FingerprintSHA256(r.dev.ca.PublicKey())},
	}
	if !slices.Equal(cfg.Names(), []string{"dev", "prod"}) {
		t.Errorf("vaults = %q, want only dev and prod", cfg.Names())
	}
	for name, w := range want {
		if got := cfg.Vaults[name].KnownCAs; !maps.Equal(got, w) {
			t.Errorf("vault %s known_cas = %q, want %q", name, got, w)
		}
	}
}

// setKnownCAs replaces the known_cas of vault in the config under home.
func setKnownCAs(t *testing.T, home, vault string, known map[string]string) {
	t.Helper()
	path := config.Path(home)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cv := cfg.Vaults[vault]
	cv.KnownCAs = known
	cfg.Vaults[vault] = cv
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
}

// TestCurrent checks a certificate that has not expired is skipped without
// connecting, and each thing that makes it sign again.
func TestCurrent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    []string
		before  func(t *testing.T, home string)
		wantNew bool
	}{
		{name: "current, skipped"},
		{name: "--force", args: []string{"--force"}, wantNew: true},
		{name: "another principal", args: []string{"-n", "deploy"}, wantNew: true},
		{name: "CA not recorded", wantNew: true, before: func(t *testing.T, home string) {
			setKnownCAs(t, home, "prod", nil)
		}},
		{name: "CA recorded differs", wantNew: true, before: func(t *testing.T, home string) {
			setKnownCAs(t, home, "prod", map[string]string{"ssh_ca_management": "SHA256:another"})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.write(t, nil, favMgmt)
			if _, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "mgmt", "--ttl", "1h", "--password-stdin"); err != nil {
				t.Fatalf("first sign error = %v; stderr:\n%s", err, stderr)
			}
			if tc.before != nil {
				tc.before(t, r.home)
			}
			before, _, _ := r.prod.seen()

			args := append([]string{"sign", "mgmt", "--password-stdin"}, tc.args...)
			stdout, stderr, err := runHome(t, r.home, fakePassword+"\n", args...)
			if err != nil {
				t.Fatalf("second sign error = %v; stderr:\n%s", err, stderr)
			}
			if want := filepath.Join(r.home, ".ssh", "ssh_ca_management"); strings.TrimSpace(stdout) != want {
				t.Errorf("stdout = %q, want the key path whether signed or not", stdout)
			}
			after, _, _ := r.prod.seen()
			if signedAgain := len(after) > len(before); signedAgain != tc.wantNew {
				t.Errorf("connected again = %t, want %t; requests %q", signedAgain, tc.wantNew, after[len(before):])
			}
		})
	}
}

// TestCurrentExpired checks a certificate stands until it expires, and not
// after, and that on a one-off vault, which records no CAs, it never does.
func TestCurrentExpired(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.write(t, nil, favMgmt)
	if _, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "mgmt", "--ttl", "1h", "--password-stdin"); err != nil {
		t.Fatalf("sign error = %v; stderr:\n%s", err, stderr)
	}
	cfg, err := config.Load(config.Path(r.home))
	if err != nil {
		t.Fatal(err)
	}
	s := &signRun{}
	tg := target{ca: "ssh_ca_management", principal: "admin", key: filepath.Join(r.home, ".ssh", "ssh_ca_management")}
	v := vaultSettings{name: "prod", knownCAs: cfg.Vaults["prod"].KnownCAs}
	if _, why := s.current(tg, v, time.Now()); why != "" {
		t.Errorf("current() now = %q, want it to stand", why)
	}
	if _, why := s.current(tg, v, time.Now().Add(2*time.Hour)); why != "the certificate has expired" {
		t.Errorf("current() after an hour = %q, want it expired", why)
	}
	v.name = ""
	if _, why := s.current(tg, v, time.Now()); why != "a one-off vault has no CAs recorded" {
		t.Errorf("current() on a one-off vault = %q, want it never to stand", why)
	}
}

// TestCurrentTakesTheLine checks a vault that needs no login still takes its
// line of stdin, so the next vault reads its own password.
func TestCurrentTakesTheLine(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.write(t, nil, favMgmt, favDeploy)
	if _, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "mgmt", "--ttl", "1h", "--password-stdin"); err != nil {
		t.Fatalf("first sign error = %v; stderr:\n%s", err, stderr)
	}
	stdout, stderr, err := runHome(t, r.home, "not needed\n"+devPassword+"\n", "sign", "mgmt", "deploy", "--password-stdin")
	if err != nil {
		t.Fatalf("sign error = %v; stderr:\n%s", err, stderr)
	}
	if got := strings.Fields(stdout); len(got) != 2 {
		t.Errorf("stdout = %q, want both key paths", got)
	}
}

// TestReplace checks a sign that would replace a valid certificate from
// another CA fails without a terminal, unless --replace is given. prod and dev
// both have a CA at ssh_ca_management, so they share its key file.
func TestReplace(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		replace     bool
		wantReplace bool
	}{
		{name: "refused without --replace"},
		{name: "--replace", replace: true, wantReplace: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.write(t, nil, favMgmt)
			if _, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "mgmt", "--password-stdin"); err != nil {
				t.Fatalf("first sign error = %v; stderr:\n%s", err, stderr)
			}
			args := []string{"sign", "--vault", "dev", "--ca", "ssh_ca_management", "--role", "signer", "-n", "admin",
				"--password-stdin"}
			if tc.replace {
				args = append(args, "--replace")
			}
			_, stderr, err := runHome(t, r.home, devPassword+"\n", args...)
			if tc.wantReplace && err != nil {
				t.Fatalf("sign --replace error = %v; stderr:\n%s", err, stderr)
			}
			if !tc.wantReplace && !strings.Contains(stderr, "is from another CA and valid for another") {
				t.Errorf("err = %v, stderr = %q; want the other CA's certificate reported", err, stderr)
			}

			cert := readCert(t, filepath.Join(r.home, ".ssh", "ssh_ca_management"))
			want := r.prod.ca.PublicKey()
			if tc.wantReplace {
				want = r.dev.ca.PublicKey()
			}
			if ssh.FingerprintSHA256(cert.SignatureKey) != ssh.FingerprintSHA256(want) {
				t.Errorf("certificate signed by %s, want %s", ssh.FingerprintSHA256(cert.SignatureKey),
					ssh.FingerprintSHA256(want))
			}
		})
	}
}
