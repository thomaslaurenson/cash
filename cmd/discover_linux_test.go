//go:build linux

package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/thomaslaurenson/cash/internal/favourites"
)

// newPTY opens a pseudo terminal, 80 columns by 24 rows, and returns both
// ends. The menus put the terminal into raw mode and the password prompt turns
// off echo, and neither works on a pipe.
func newPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo terminals: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock the pty: %v", err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("find the pty number: %v", err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pty: %v", err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		t.Fatalf("size the pty: %v", err)
	}
	return master, slave
}

// screen collects what a terminal shows, for a test to wait on while cash is
// still writing to it.
type screen struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *screen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// ansi matches the escape sequences the menus move the cursor and wipe lines
// with.
var ansi = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// plain is what a person would read in raw terminal output.
func plain(s string) string {
	return strings.ReplaceAll(ansi.ReplaceAllString(s, ""), "\r", "")
}

// step is one answer typed at the terminal: once want is shown, keys are
// typed.
type step struct {
	want string
	keys string
}

// runTerminal runs cash sign with args, with a pseudo terminal as stdin and stderr, as at a
// person's terminal, and types each step's keys once its prompt is shown. It
// returns stdout, what the terminal showed as plain text, and the error.
func runTerminal(t *testing.T, home string, steps []step, args ...string) (stdout, shown string, runErr error) {
	t.Helper()
	stdout, raw, runErr := runTerminalRaw(t, home, false, steps, args...)
	return stdout, plain(raw), runErr
}

// runTerminalRaw is runTerminal with NO_COLOR set or not, returning what the
// terminal showed with its escapes left in.
func runTerminalRaw(t *testing.T, home string, noColour bool, steps []step, args ...string) (stdout, raw string, runErr error) {
	t.Helper()
	master, slave := newPTY(t)
	var scr screen
	go func() { _, _ = io.Copy(&scr, master) }()

	var out bytes.Buffer
	root := NewRootCmd(home, noColour, slave, &out, slave)
	root.SetArgs(append([]string{"sign"}, args...))
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(t.Context()) }()

	from := 0
	for _, s := range steps {
		from = waitFor(t, &scr, from, s.want, done)
		if _, err := master.WriteString(s.keys); err != nil {
			t.Fatalf("type %q: %v", s.keys, err)
		}
	}
	select {
	case runErr = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("cash did not finish; the terminal shows:\n%s", plain(scr.String()))
	}
	return out.String(), settle(&scr), runErr
}

// waitFor waits until want is shown after offset from, and returns the offset
// just past it.
func waitFor(t *testing.T, scr *screen, from int, want string, done <-chan error) int {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		if i := strings.Index(scr.String()[from:], want); i >= 0 {
			return from + i + len(want)
		}
		select {
		case err := <-done:
			t.Fatalf("cash finished (%v) before showing %q; the terminal shows:\n%s", err, want, plain(scr.String()))
		case <-deadline:
			t.Fatalf("cash did not show %q; the terminal shows:\n%s", want, plain(scr.String()))
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// settle returns what the terminal shows once the reader has caught up with
// the last of cash's output.
func settle(scr *screen) string {
	last := ""
	for range 50 {
		time.Sleep(20 * time.Millisecond)
		now := scr.String()
		if now == last {
			break
		}
		last = now
	}
	return last
}

// TestDiscoverColour checks the menus are styled at a terminal, and left plain
// when NO_COLOR is set.
func TestDiscoverColour(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		noColour   bool
		wantStyled bool
	}{
		{name: "colour at a terminal", wantStyled: true},
		{name: "NO_COLOR set", noColour: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeVault(t)
			addr, ca := startVault(t, f)
			args := fill([]string{"--address", "VAULT", "--ca-cert", "CAFILE", "--key-dir", "KEYS",
				"--auth-method", "userpass", "--auth-username", fakeUser, "--role", "signer", "-n", "admin"},
				addr, ca, t.TempDir())
			steps := []step{{"Password for jdoe: ", fakePassword + "\r"}, {"Select a CA", "manage\r"}}

			_, raw, err := runTerminalRaw(t, t.TempDir(), tc.noColour, steps, args...)
			if err != nil {
				t.Fatalf("sign error = %v; the terminal shows:\n%s", err, plain(raw))
			}
			// The filter's match is bold, and each mount's description dim.
			for _, style := range []string{"\x1b[1mmanage\x1b[0m", "\x1b[2mCA for ssh_ca_deploy\x1b[0m"} {
				if got := strings.Contains(raw, style); got != tc.wantStyled {
					t.Errorf("the terminal shows %q: %t, want %t", style, got, tc.wantStyled)
				}
			}
		})
	}
}

// TestDiscoverAtATerminal walks the menus a sign opens at a terminal when it
// is not told the CA, the role or the principal.
func TestDiscoverAtATerminal(t *testing.T) {
	t.Parallel()
	password := step{"Password for jdoe: ", fakePassword + "\r"}
	login := []string{"--address", "VAULT", "--ca-cert", "CAFILE", "--key-dir", "KEYS",
		"--auth-method", "userpass", "--auth-username", fakeUser}
	tests := []struct {
		name       string
		listRoles  bool
		readRoles  bool
		unsignable []string
		args       []string
		steps      []step

		wantKeys       []string
		wantPrincipals []string
		wantRequest    string
		wantShown      []string
		wantNotShown   []string
	}{
		{
			// The role is not known, so there is no sign path to check, and
			// every SSH CA is offered. The principal menu opens on the default.
			name:      "CA, role and principal from menus",
			listRoles: true, readRoles: true,
			steps: []step{password, {"Select a CA", "manage\r"}, {"Select a role", "sig\r"},
				{"Select a principal", "\r"}},
			wantKeys: []string{"ssh_ca_management"}, wantPrincipals: []string{"deploy"},
			wantRequest: "POST ssh_ca_management/sign/signer",
			wantShown: []string{"[?] Select a CA: ssh_ca_management", "[?] Select a role: signer",
				"[?] Select a principal: deploy", "[+] Signed ssh_ca_management for deploy"},
		},
		{
			name:      "arrow keys",
			listRoles: true, readRoles: true,
			args: []string{"--role", "signer"},
			steps: []step{password, {"Select a CA", "\x1b[B\x1b[B\r"},
				{"Select a principal", "\x1b[A\r"}},
			wantKeys: []string{"team_infra"}, wantPrincipals: []string{"admin"},
			wantRequest: "POST team/infra/sign/signer",
		},
		{
			// With the role known, the CA the token cannot sign with is left
			// out, and the one left is taken without a menu.
			name:       "only one CA the token can sign with",
			unsignable: []string{"ssh_ca_management", "team/infra"},
			args:       []string{"--role", "{mount}_role", "-n", "admin"},
			steps:      []step{password},
			wantKeys:   []string{"ssh_ca_deploy"}, wantPrincipals: []string{"admin"},
			wantRequest:  "POST sys/capabilities-self",
			wantShown:    []string{"[*] Only one CA: ssh_ca_deploy"},
			wantNotShown: []string{"Select a CA"},
		},
		{
			name:      "another principal typed",
			readRoles: true,
			args:      []string{"--ca", "ssh_ca_management", "--role", "signer"},
			steps: []step{password, {"Select a principal", "another\r"},
				{"[?] Principal: ", "admin\r"}},
			wantKeys: []string{"ssh_ca_management"}, wantPrincipals: []string{"admin"},
			wantShown: []string{"[?] Select a principal: Another principal"},
		},
		{
			name:     "role that cannot be read",
			args:     []string{"--ca", "ssh_ca_management", "--role", "signer"},
			steps:    []step{password, {"[?] Principal: ", "admin\r"}},
			wantKeys: []string{"ssh_ca_management"}, wantPrincipals: []string{"admin"},
			wantNotShown: []string{"Select a principal"},
		},
		{
			name:      "role allowing only templates",
			readRoles: true,
			args:      []string{"--ca", "ssh_ca_management", "--role", "templated"},
			steps:     []step{password, {"[?] Principal: ", "deploy\r"}},
			wantKeys:  []string{"ssh_ca_management"}, wantPrincipals: []string{"deploy"},
		},
		{
			name:      "role allowing anyone",
			readRoles: true,
			args:      []string{"--ca", "ssh_ca_management", "--role", "anyone"},
			steps:     []step{password, {"[?] Principal: ", "admin\r"}},
			wantKeys:  []string{"ssh_ca_management"}, wantPrincipals: []string{"admin"},
		},
		{
			// Each question names the CA it is about, and they all come before
			// the first sign.
			name:      "several CAs",
			listRoles: true,
			args:      []string{"--ca", "ssh_ca_management", "--ca", "ssh_ca_deploy", "-n", "admin"},
			steps: []step{password, {"Select a role for ssh_ca_management", "signer\r"},
				{"Select a role for ssh_ca_deploy", "anyone\r"}},
			wantKeys:  []string{"ssh_ca_management", "ssh_ca_deploy"},
			wantShown: []string{"[?] Select a role for ssh_ca_deploy: anyone"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeVault(t)
			f.listRoles, f.readRoles, f.unsignable = tc.listRoles, tc.readRoles, tc.unsignable
			addr, ca := startVault(t, f)
			keyDir := t.TempDir()

			args := fill(append(slices.Clone(login), tc.args...), addr, ca, keyDir)
			stdout, shown, err := runTerminal(t, t.TempDir(), tc.steps, args...)
			if err != nil {
				t.Fatalf("sign error = %v; the terminal shows:\n%s", err, shown)
			}

			var want []string
			for _, k := range tc.wantKeys {
				want = append(want, filepath.Join(keyDir, k))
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
			requests, revoked, _ := f.seen()
			if tc.wantRequest != "" && !slices.Contains(requests, tc.wantRequest) {
				t.Errorf("requests = %q, want %q among them", requests, tc.wantRequest)
			}
			if !slices.Equal(revoked, []string{fakeToken}) {
				t.Errorf("revoked = %q, want the login token", revoked)
			}
			for _, s := range tc.wantShown {
				if !strings.Contains(shown, s) {
					t.Errorf("the terminal shows:\n%s\nwant %q", shown, s)
				}
			}
			for _, s := range tc.wantNotShown {
				if strings.Contains(shown, s) {
					t.Errorf("the terminal shows:\n%s\nwant no %q", shown, s)
				}
			}
		})
	}
}

// TestDiscoverFails checks the ways discovery stops: backing out of a menu,
// which ends the run, and a target it cannot finish, which fails that target
// alone. Either way the token is revoked.
func TestDiscoverFails(t *testing.T) {
	t.Parallel()
	password := step{"Password for jdoe: ", fakePassword + "\r"}
	login := []string{"--address", "VAULT", "--ca-cert", "CAFILE", "--key-dir", "KEYS",
		"--auth-method", "userpass", "--auth-username", fakeUser}
	tests := []struct {
		name       string
		listRoles  bool
		unsignable []string
		args       []string
		steps      []step

		wantCancelled bool
		wantErr       string
		wantKeys      []string
		wantShown     string
	}{
		{name: "ctrl-c at the CA menu", steps: []step{password, {"Select a CA", "\x03"}}, wantCancelled: true},
		{name: "escape at the CA menu", steps: []step{password, {"Select a CA", "\x1b"}}, wantCancelled: true},
		{
			name:  "ctrl-c at the principal menu",
			args:  []string{"--ca", "ssh_ca_management", "--role", "signer"},
			steps: []step{password, {"[?] Principal: ", "\x04"}}, wantCancelled: true,
		},
		{
			name:      "no principal typed",
			args:      []string{"--ca", "ssh_ca_management", "--role", "signer"},
			steps:     []step{password, {"[?] Principal: ", " \r"}},
			wantShown: "[!] ssh_ca_management: no principal given",
		},
		{
			name:      "two principals typed",
			args:      []string{"--ca", "ssh_ca_management", "--role", "signer"},
			steps:     []step{password, {"[?] Principal: ", "admin, deploy\r"}},
			wantShown: `[!] ssh_ca_management: principal "admin, deploy": name one principal, without commas`,
		},
		{
			// cash never guesses a role, so it says how to name one.
			name:  "roles that cannot be listed",
			args:  []string{"--ca", "ssh_ca_management", "-n", "admin"},
			steps: []step{password},
			wantShown: "[!] ssh_ca_management: list roles: permission denied (LIST ssh_ca_management/roles: 403); " +
				"pass --role, or have the list capability granted on ssh_ca_management/roles",
		},
		{
			name:      "one target fails, the other signs",
			listRoles: true,
			args:      []string{"--ca", "ssh_ca_nope", "--ca", "ssh_ca_deploy", "-n", "admin"},
			steps:     []step{password, {"Select a role", "signer\r"}},
			wantKeys:  []string{"ssh_ca_deploy"},
			wantShown: "[!] ssh_ca_nope: no SSH CA",
		},
		{
			name:       "no CA the token can sign with",
			unsignable: fakeMounts,
			args:       []string{"--role", "{mount}_role", "-n", "admin"},
			steps:      []step{password},
			wantErr:    `lets this token sign with role "{mount}_role"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeVault(t)
			f.listRoles, f.unsignable = tc.listRoles, tc.unsignable
			addr, ca := startVault(t, f)
			keyDir := t.TempDir()

			args := fill(append(slices.Clone(login), tc.args...), addr, ca, keyDir)
			stdout, shown, err := runTerminal(t, t.TempDir(), tc.steps, args...)

			var ec *ExitCodeError
			switch {
			case tc.wantCancelled:
				if !errors.Is(err, ErrCancelled) {
					t.Errorf("sign error = %v, want ErrCancelled", err)
				}
			case tc.wantErr != "":
				// The message is the check: it names what the user has to fix
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("sign error = %v, want it to say %q", err, tc.wantErr)
				}
			case !errors.As(err, &ec) || ec.Code != 1:
				t.Errorf("sign error = %v, want exit code 1", err)
			}
			var want []string
			for _, k := range tc.wantKeys {
				want = append(want, filepath.Join(keyDir, k))
			}
			if got := strings.Fields(stdout); !slices.Equal(got, want) {
				t.Errorf("stdout = %q, want %q", got, want)
			}
			if tc.wantShown != "" && !strings.Contains(shown, tc.wantShown) {
				t.Errorf("the terminal shows:\n%s\nwant %q", shown, tc.wantShown)
			}
			if _, revoked, _ := f.seen(); !slices.Equal(revoked, []string{fakeToken}) {
				t.Errorf("revoked = %q, want the login token", revoked)
			}
		})
	}
}

// TestPickAtATerminal walks the menus a sign opens before logging in, when no
// target is named or the vault is left to choose.
func TestPickAtATerminal(t *testing.T) {
	t.Parallel()
	password := step{"Password for jdoe: ", fakePassword + "\r"}
	tests := []struct {
		name   string
		favs   []favourites.Favourite
		one    bool
		signed bool
		args   []string
		steps  []step

		wantKeys  []string
		wantShown []string
	}{
		{
			name:      "favourite from the menu",
			favs:      []favourites.Favourite{favMgmt, favDeploy},
			steps:     []step{{"Select a favourite", "mgmt\r"}, password},
			wantKeys:  []string{"ssh_ca_management"},
			wantShown: []string{"prod ssh_ca_management, no certificate", "[?] Select a favourite: mgmt"},
		},
		{
			// The certificate signed before the run is in the menu's detail,
			// and --force signs again though it has not expired.
			name: "favourite menu shows the time left", signed: true,
			favs:      []favourites.Favourite{favMgmt},
			args:      []string{"--force"},
			steps:     []step{{"Select a favourite", "\r"}, password},
			wantKeys:  []string{"ssh_ca_management"},
			wantShown: []string{"prod ssh_ca_management, 59m left"},
		},
		{
			name: "something else, then a vault and a CA",
			favs: []favourites.Favourite{favMgmt},
			args: []string{"-n", "admin"},
			steps: []step{{"Select a favourite", "some\r"}, {"Select a vault", "prod\r"}, password,
				{"Select a CA", "team\r"}},
			wantKeys:  []string{"team_infra"},
			wantShown: []string{"[?] Select a favourite: Something else", "[?] Select a vault: prod", "[?] Select a CA: team/infra"},
		},
		{
			name:      "no favourites goes straight to the vaults",
			args:      []string{"-n", "admin"},
			steps:     []step{{"Select a vault", "prod\r"}, password, {"Select a CA", "deploy\r"}},
			wantKeys:  []string{"ssh_ca_deploy"},
			wantShown: []string{"[?] Select a vault: prod"},
		},
		{
			name:      "the only vault for --ca",
			one:       true,
			args:      []string{"--ca", "ssh_ca_management", "-n", "admin"},
			steps:     []step{password},
			wantKeys:  []string{"ssh_ca_management"},
			wantShown: []string{"[*] Only one vault: prod"},
		},
		{
			name:     "a vault without a CA opens the CA menu",
			args:     []string{"--vault", "prod", "-n", "admin"},
			steps:    []step{password, {"Select a CA", "manage\r"}},
			wantKeys: []string{"ssh_ca_management"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			if tc.one {
				delete(r.vaults, "dev")
			}
			r.write(t, nil, tc.favs...)
			keyDir := filepath.Join(r.home, ".ssh")
			if tc.signed {
				_, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "mgmt", "--ttl", "1h", "--password-stdin")
				if err != nil {
					t.Fatalf("sign before the run: %v; stderr:\n%s", err, stderr)
				}
			}

			stdout, shown, err := runTerminal(t, r.home, tc.steps, tc.args...)
			if err != nil {
				t.Fatalf("sign error = %v; the terminal shows:\n%s", err, shown)
			}
			var want []string
			for _, k := range tc.wantKeys {
				want = append(want, filepath.Join(keyDir, k))
			}
			if got := strings.Fields(stdout); !slices.Equal(got, want) {
				t.Errorf("stdout = %q, want %q", got, want)
			}
			for _, s := range tc.wantShown {
				if !strings.Contains(shown, s) {
					t.Errorf("the terminal shows:\n%s\nwant %q", shown, s)
				}
			}
		})
	}
}

// TestReplaceAtATerminal checks the question before replacing a valid
// certificate from another CA, which keeps it unless Replace it is chosen.
func TestReplaceAtATerminal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		keys        string
		wantReplace bool
	}{
		{name: "keep it", keys: "\r"},
		{name: "replace it", keys: "replace\r", wantReplace: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.write(t, nil, favMgmt)
			if _, stderr, err := runHome(t, r.home, fakePassword+"\n", "sign", "mgmt", "--password-stdin"); err != nil {
				t.Fatalf("first sign error = %v; stderr:\n%s", err, stderr)
			}
			steps := []step{{"Password for jdoe: ", devPassword + "\r"},
				{"has a certificate from another CA", tc.keys}}
			_, shown, err := runTerminal(t, r.home, steps, "--vault", "dev", "--ca", "ssh_ca_management",
				"--role", "signer", "-n", "admin")
			if tc.wantReplace {
				if err != nil || !strings.Contains(shown, "[+] Signed ssh_ca_management") {
					t.Errorf("sign error = %v; the terminal shows:\n%s\nwant it signed", err, shown)
				}
				return
			}
			if !strings.Contains(shown, "[!] ssh_ca_management: kept the certificate from another CA") {
				t.Errorf("err = %v; the terminal shows:\n%s\nwant the certificate kept", err, shown)
			}
			cert := readCert(t, filepath.Join(r.home, ".ssh", "ssh_ca_management"))
			if ssh.FingerprintSHA256(cert.SignatureKey) != ssh.FingerprintSHA256(r.prod.ca.PublicKey()) {
				t.Error("the certificate was replaced, want it kept")
			}
		})
	}
}
