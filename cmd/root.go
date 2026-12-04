// Package cmd wires cash's command line interface. Everything it does beyond
// argument parsing and printing lives under internal.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/thomaslaurenson/cash/internal/keys"
	"github.com/thomaslaurenson/cash/internal/signer"
	"github.com/thomaslaurenson/cash/internal/ui"
)

// ErrCancelled is returned when the person backs out of a prompt. The entry
// point reports it as cancelled and exits 1, since nothing was signed.
var ErrCancelled = ui.ErrCancelled

// ExitCodeError is returned by a command that has already produced its output
// and needs to set the process exit code itself.
type ExitCodeError struct{ Code int }

// Error returns the empty string, so the entry point exits with Code and prints
// no second message.
func (e *ExitCodeError) Error() string { return "" }

// App holds the dependencies every subcommand shares.
type App struct {
	// home is the directory every ~ path resolves against.
	home string

	// in is a file rather than a reader because a prompt needs its file
	// descriptor to turn off echo and switch to raw mode.
	in *os.File

	// noColour says whether NO_COLOR is set, which keeps the menus plain.
	noColour bool

	// debug is set by --debug, and logger is built from it before a command
	// runs.
	debug  bool
	logger *slog.Logger
}

// NewRootCmd builds the command tree, reading answers from in and writing
// output to out and errw.
//
// home and noColour, whether NO_COLOR is set, are read from the process by the
// entry point and passed in, so that nothing below has to look them up for
// itself. No setting comes from the environment, so nothing else is.
//
// The streams are parameters rather than the process ones so that a test can
// build the same tree this binary does and read back what it wrote.
func NewRootCmd(home string, noColour bool, in *os.File, out, errw io.Writer) *cobra.Command {
	a := &App{
		home:     home,
		in:       in,
		noColour: noColour,
		logger:   slog.New(slog.DiscardHandler),
	}

	var f signFlags
	root := &cobra.Command{
		Use:               "cash [favourite...]",
		Short:             "Sign SSH keys with a Vault SSH CA",
		Args:              cobra.ArbitraryArgs,
		SilenceErrors:     true,
		SilenceUsage:      true,
		Version:           Version,
		ValidArgsFunction: a.completeFavourites,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			a.logger = newLogger(cmd.ErrOrStderr(), a.debug)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runSign(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), f, args)
		},
	}
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errw)
	root.PersistentFlags().BoolVar(&a.debug, "debug", false, "write diagnostics to stderr")
	f.register(root.Flags())

	root.AddCommand(newVersionCmd())
	return root
}

// newLogger returns the logger for diagnostics, which go to w. A run logs
// nothing below a warning unless debug is set, so a script sees only the
// answer.
func newLogger(w io.Writer, debug bool) *slog.Logger {
	level := slog.LevelWarn
	if debug {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}

// isTerminal reports whether w is a terminal. Only the process's own streams
// can be one, so a writer a test supplies never is.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && ui.IsTerminal(f)
}

// progressWriter returns errw when it is a terminal, for [*] progress lines,
// and a writer that discards them when it is not: nobody reads progress from a
// log file.
func progressWriter(errw io.Writer) io.Writer {
	if isTerminal(errw) {
		return errw
	}
	return io.Discard
}

// terminalSize measures the terminal menus are drawn on, w, or gives the
// default size when w is not one.
func terminalSize(w io.Writer) ui.Size {
	if f, ok := w.(*os.File); ok {
		return ui.TerminalSize(f)
	}
	return ui.Size{}
}

// vaultFlags are the flags named after a vault's settings.
type vaultFlags struct {
	address       string
	method        string
	authPath      string
	username      string
	caCert        string
	tlsServerName string
	keyPrefix     string
	jump          string
	jumpKey       string
}

func (f *vaultFlags) register(fl *pflag.FlagSet) {
	fl.StringVar(&f.address, "address", "", "vault URL, defining a one-off vault")
	fl.StringVar(&f.method, "method", "", "auth method: ldap, userpass or token")
	fl.StringVar(&f.authPath, "auth-path", "", "path the auth method is enabled at")
	fl.StringVar(&f.username, "username", "", "login name for ldap and userpass")
	fl.StringVar(&f.caCert, "ca-cert", "", "PEM file of the CA that signed Vault's TLS certificate")
	fl.StringVar(&f.tlsServerName, "tls-server-name", "", "name Vault's TLS certificate is checked against")
	fl.StringVar(&f.keyPrefix, "key-prefix", "", "prefix added to the CA name to name key files")
	fl.StringVar(&f.jump, "jump", "", "ssh destination of the jump host, which every connection then goes through")
	fl.StringVar(&f.jumpKey, "jump-key", "", "identity file for the jump host")
}

// signFlags are the bare invocation's flags.
type signFlags struct {
	vault         vaultFlags
	cas           []string
	role          string
	principal     string
	ttl           time.Duration
	keyDir        string
	passwordStdin bool
}

func (f *signFlags) register(fl *pflag.FlagSet) {
	// An array rather than a slice, so a comma stays part of the mount path
	// instead of splitting one CA into two.
	fl.StringArrayVar(&f.cas, "ca", nil, "CA to sign with, by its mount path, repeatable")
	fl.StringVarP(&f.principal, "principal", "n", "", "principal to sign for")
	fl.StringVar(&f.role, "role", "", "role to sign with, where {mount} stands for the mount path")
	fl.DurationVar(&f.ttl, "ttl", 0, "requested certificate lifetime, such as 8h")
	fl.StringVar(&f.keyDir, "key-dir", "", "where key pairs and certificates are written")
	fl.BoolVar(&f.passwordStdin, "password-stdin", false, "read the password or token from stdin")
	f.vault.register(fl)
}

// signSettings is what a sign does, once its flags are settled.
type signSettings struct {
	vault vaultSettings

	// targets are the CAs named by --ca. With none, a CA is chosen from a
	// menu after logging in.
	targets []target

	// keyDir is where a target's key pair goes, and principal what
	// --principal named for every target.
	keyDir    string
	principal string

	ttl           time.Duration
	passwordStdin bool

	// interactive says whether stdin is a terminal. Without one nothing
	// prompts, and ssh runs in batch mode.
	interactive bool
}

// target is one CA to sign with, resolved as far as it can be before
// connecting. An empty role or principal is chosen after logging in.
type target struct {
	// ca is the CA's mount path, which is also how messages name it.
	ca        string
	role      string
	principal string
	key       string
}

// outcome is how signing one target went: the key path, or why it failed.
type outcome struct {
	key string
	err error
}

// runSign is the bare invocation, which signs with each CA named by --ca, or
// with one chosen from a menu.
//
// It prints the key path of every target that signed on out, in the order the
// CAs were given, so that ssh -i "$(cash ...)" works. A target that fails does not
// stop the others: each failure is a [!] line, and the run exits 1.
func (a *App) runSign(ctx context.Context, out, errw io.Writer, f signFlags, args []string) error {
	s, err := a.signSettings(f, args)
	if err != nil {
		return err
	}
	// Colour is only ever drawn in interactive mode, where a person reads the
	// menus at a terminal.
	colour := s.interactive && isTerminal(errw) && !a.noColour
	u := ui.New(a.in, errw, s.interactive, terminalSize(errw), ui.NewPalette(colour))

	outcomes, err := a.signOnVault(ctx, s, u, errw)
	if err != nil {
		return err
	}
	failed := false
	for _, o := range outcomes {
		if o.err != nil {
			failed = true
			continue
		}
		fmt.Fprintln(out, o.key)
	}
	if failed {
		return &ExitCodeError{Code: 1}
	}
	return nil
}

// signOnVault connects to the vault, logs in once, asks for whatever the
// targets still need and signs each one, reporting each as it signs or fails.
// An error is a failure of the vault itself, such as no route to it or a
// refused login, or the person backing out, and applies to every target.
func (a *App) signOnVault(ctx context.Context, s signSettings, u *ui.UI, errw io.Writer) ([]outcome, error) {
	r, err := a.connect(ctx, s.vault, s.interactive, errw)
	if err != nil {
		return nil, err
	}
	defer r.client.Close()

	// Each named CA's key is read before logging in, which needs no token, so
	// that a CA that does not exist fails before a password is asked for.
	targets := s.targets
	outcomes := make([]outcome, len(targets))
	caKeys := make([]ssh.PublicKey, len(targets))
	pending := 0
	for i, t := range targets {
		caKeys[i], outcomes[i].err = a.caKey(ctx, r, t)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if outcomes[i].err != nil {
			fmt.Fprintf(errw, "[!] %s: %v\n", t.ca, outcomes[i].err)
			continue
		}
		pending++
	}
	if len(targets) > 0 && pending == 0 {
		return outcomes, nil
	}

	if err := a.login(ctx, r, s.vault, s.passwordStdin, u); err != nil {
		return nil, err
	}
	defer a.revoke(ctx, r, errw)

	progress := progressWriter(errw)
	if len(targets) == 0 {
		t, err := a.chooseCA(ctx, r, s, u, progress)
		if err != nil {
			return nil, err
		}
		key, err := a.caKey(ctx, r, t)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		targets = []target{t}
		caKeys = []ssh.PublicKey{key}
		outcomes = []outcome{{err: err}}
		if err != nil {
			fmt.Fprintf(errw, "[!] %s: %v\n", t.ca, err)
			return outcomes, nil
		}
	}

	// Every question is asked before anything is signed, so they come together
	// rather than between the signs.
	for i := range targets {
		if outcomes[i].err != nil {
			continue
		}
		err := a.discover(ctx, r, u, progress, &targets[i], len(targets) > 1)
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		if errors.Is(err, ErrCancelled) {
			return nil, err
		}
		if err != nil {
			outcomes[i].err = err
			fmt.Fprintf(errw, "[!] %s: %v\n", targets[i].ca, err)
		}
	}

	for i, t := range targets {
		if outcomes[i].err != nil {
			continue
		}
		rctx, cancel := r.requestContext(ctx)
		res, err := signer.Sign(rctx, r.client, signer.Request{
			Key:       t.key,
			Mount:     t.ca,
			Role:      t.role,
			CAKey:     caKeys[i],
			Principal: t.principal,
			TTL:       s.ttl,
		})
		cancel()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err != nil {
			outcomes[i].err = err
			fmt.Fprintf(errw, "[!] %s: %v\n", t.ca, err)
			continue
		}
		outcomes[i].key = res.Key
		fmt.Fprintf(errw, "[+] Signed %s for %s, %s\n",
			t.ca, strings.Join(res.Cert.ValidPrincipals, ", "), validity(res.Cert))
	}
	return outcomes, nil
}

// caKey reads the public key of the CA t signs with.
func (a *App) caKey(ctx context.Context, r *route, t target) (ssh.PublicKey, error) {
	rctx, cancel := r.requestContext(ctx)
	defer cancel()
	line, err := r.client.PublicKey(rctx, t.ca)
	if err != nil {
		return nil, err
	}
	key, err := keys.ParsePublicKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("read the key of CA %q: %w", t.ca, err)
	}
	a.logger.Debug("read CA key", slog.String("mount", t.ca), slog.String("fingerprint", ssh.FingerprintSHA256(key)))
	return key, nil
}

// validity says until when cert is valid, in local time.
func validity(cert *ssh.Certificate) string {
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return "valid until revoked"
	}
	until := time.Unix(int64(cert.ValidBefore), 0)
	return "valid until " + until.Format("2006-01-02 15:04")
}

// signSettings settles f and args. Everything that would stop a run is found
// here, before anything connects.
func (a *App) signSettings(f signFlags, args []string) (signSettings, error) {
	s := signSettings{
		ttl:           f.ttl,
		passwordStdin: f.passwordStdin,
		interactive:   ui.IsTerminal(a.in),
	}
	v, err := a.oneOffVault(f.vault)
	if err != nil {
		return s, err
	}
	v.role = f.role
	s.vault = v

	// A favourite names a configured vault, so it never goes with --address.
	if len(args) > 0 {
		return s, fmt.Errorf("favourite %q cannot be used with --address: name the CA with --ca", args[0])
	}

	s.principal = strings.TrimSpace(f.principal)
	if err := checkPrincipal(s.principal); err != nil {
		return s, fmt.Errorf("--principal %w", err)
	}
	if s.ttl < 0 {
		return s, fmt.Errorf("--ttl %s: want a positive duration", s.ttl)
	}

	s.keyDir = expandHome(a.home, firstSet(f.keyDir, filepath.Join(a.home, ".ssh")))
	for _, ca := range f.cas {
		t, err := newTarget(ca, v, s.keyDir, s.principal)
		if err != nil {
			return s, err
		}
		s.targets = append(s.targets, t)
	}

	// Without a terminal nothing can be chosen, so every choice needs its flag,
	// even where Vault would offer only one option. A script that works today
	// must not start signing with something else the day a second appears.
	if !s.interactive {
		switch {
		case len(s.targets) == 0:
			return s, errors.New("stdin is not a terminal, so pass --ca")
		case v.role == "":
			return s, errors.New("stdin is not a terminal, so pass --role")
		case s.principal == "":
			return s, errors.New("stdin is not a terminal, so pass --principal")
		case v.method != methodToken && v.username == "":
			return s, errors.New("stdin is not a terminal, so pass --username")
		case !s.passwordStdin:
			return s, errors.New("stdin is not a terminal, so pass --password-stdin")
		}
	}
	return s, nil
}

// checkPrincipal rejects a principal that Vault would read as more than one.
// A certificate is signed for one principal, and valid_principals is a list
// separated by commas, so a comma would ask for several.
func checkPrincipal(p string) error {
	if strings.Contains(p, ",") {
		return fmt.Errorf("%q: name one principal, without commas", p)
	}
	return nil
}

// oneOffVault settles a vault defined entirely by flags.
func (a *App) oneOffVault(f vaultFlags) (vaultSettings, error) {
	v := vaultSettings{
		address:       f.address,
		caCertPath:    expandHome(a.home, f.caCert),
		tlsServerName: f.tlsServerName,
		method:        f.method,
		username:      f.username,
		keyPrefix:     f.keyPrefix,
		jump:          f.jump,
		jumpKey:       expandHome(a.home, f.jumpKey),
	}
	if v.address == "" {
		return v, errors.New("no vault: pass --address")
	}

	switch v.method {
	case methodLDAP, methodUserpass, methodToken:
	case "":
		return v, errors.New("no auth method: pass --method ldap, userpass or token")
	default:
		return v, fmt.Errorf("--method %q: want ldap, userpass or token", v.method)
	}
	v.authPath = firstSet(f.authPath, v.method)

	// Without a jump host the key would be ignored and the run would connect
	// directly, which a person who named a jump key did not ask for.
	if v.jumpKey != "" && v.jump == "" {
		return v, errors.New("--jump-key needs --jump")
	}
	return v, nil
}

// newTarget resolves the CA at mount path ca on v, with its key under keyDir,
// signing for principal.
//
// A mount path becomes both a URL path and a file name, so it is checked as
// both: no empty, "." or ".." segment, which could step outside the mount or
// the key directory, and no backslash, which is a separator on Windows. It is
// never trimmed or rewritten, so a trailing "/" is an error rather than
// quietly dropped.
func newTarget(ca string, v vaultSettings, keyDir, principal string) (target, error) {
	for seg := range strings.SplitSeq(ca, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return target{}, fmt.Errorf("--ca %q: want path segments separated by single slashes", ca)
		}
	}
	if strings.Contains(ca, `\`) {
		return target{}, fmt.Errorf("--ca %q: a backslash cannot be part of a key file name", ca)
	}
	return target{
		ca:        ca,
		role:      v.roleFor(ca),
		principal: principal,
		key:       filepath.Join(keyDir, v.keyPrefix+strings.ReplaceAll(ca, "/", "_")),
	}, nil
}

// firstSet returns the first of values that is not empty.
func firstSet(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// expandHome resolves a leading ~ in p against home, on Windows too.
func expandHome(home, p string) string {
	if p == "~" {
		return home
	}
	if len(p) >= 2 && p[0] == '~' && os.IsPathSeparator(p[1]) {
		return filepath.Join(home, p[2:])
	}
	return p
}
