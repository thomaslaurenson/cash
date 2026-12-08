// Package cmd wires cash's command line interface. Everything it does beyond
// argument parsing and printing lives under internal.
package cmd

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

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
	// home is the directory every ~ path resolves against, and the one cash's
	// own files live under.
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

	root := &cobra.Command{
		Use:   "cash",
		Short: "Sign SSH keys with a Vault SSH CA",
		Long: "Sign SSH keys with a Vault SSH CA.\n\n" +
			"With no command, cash lists the favourites and the time each certificate has left.",
		Example: `  # List the favourites and the time each certificate has left
  cash

  # Sign a favourite
  cash sign mgmt

  # Sign with a CA, then save it as a favourite
  cash save mgmt --vault prod --ca ssh_ca_management`,
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		SilenceErrors:     true,
		SilenceUsage:      true,
		Version:           Version,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			a.logger = newLogger(cmd.ErrOrStderr(), a.debug)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runList(cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errw)
	root.PersistentFlags().BoolVar(&a.debug, "debug", false, "write diagnostics to stderr")

	root.AddCommand(a.newSignCmd())
	root.AddCommand(a.newSaveCmd())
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
	authMethod    string
	authPath      string
	authUsername  string
	caCert        string
	tlsServerName string
	jump          string
	jumpKey       string
}

func (f *vaultFlags) register(fl *pflag.FlagSet) {
	fl.StringVar(&f.address, "address", "", "vault URL, defining a one-off vault")
	fl.StringVar(&f.authMethod, "auth-method", "", "auth method: ldap, userpass or token")
	fl.StringVar(&f.authPath, "auth-path", "", "path the auth method is enabled at, defaulting to the method's name")
	fl.StringVar(&f.authUsername, "auth-username", "", "login name for ldap and userpass, asked for at a terminal when not given")
	fl.StringVar(&f.caCert, "ca-cert", "", "PEM file of the CA that signed Vault's TLS certificate, defaulting to the system trust store")
	fl.StringVar(&f.tlsServerName, "tls-server-name", "", "name Vault's TLS certificate is checked against, defaulting to the host in the address")
	fl.StringVar(&f.jump, "jump", "", "jump host every connection goes through, as [user@]host[:port] or an ssh config alias, connecting directly when not given")
	fl.StringVar(&f.jumpKey, "jump-key", "", "identity file for the jump host, defaulting to your ssh config and agent")
}

// anySet reports whether any flag that changes a configured vault was given.
// --address is not one: it defines a one-off vault instead.
func (f vaultFlags) anySet() bool {
	return f.authMethod != "" || f.authPath != "" || f.authUsername != "" || f.caCert != "" ||
		f.tlsServerName != "" || f.jump != "" || f.jumpKey != ""
}

// signFlags are cash sign's flags, which cash save shares.
type signFlags struct {
	vault         vaultFlags
	vaultName     string
	cas           []string
	role          string
	principal     string
	ttl           time.Duration
	keyDir        string
	passwordStdin bool

	// save is the name cash save keeps the target as, and empty on the bare
	// invocation.
	save string

	force   bool
	replace bool
}

func (f *signFlags) register(fl *pflag.FlagSet) {
	// An array rather than a slice, so a comma stays part of the mount path
	// instead of splitting one CA into two.
	fl.StringArrayVar(&f.cas, "ca", nil, "CA to sign with, by its mount path, repeatable, chosen from a menu at a terminal when not given")
	fl.StringVar(&f.vaultName, "vault", "", "configured vault the --ca targets are on, defaulting at a terminal to the only one configured")
	fl.StringVarP(&f.principal, "principal", "n", "", "principal to sign for, chosen from the role's principals at a terminal when not given")
	fl.StringVar(&f.role, "role", "", "role to sign with, where {mount} stands for the mount path, defaulting to the vault's role, else chosen at a terminal")
	fl.DurationVar(&f.ttl, "ttl", 0, "certificate lifetime sent to Vault, such as 8h, defaulting to the role's default")
	fl.StringVar(&f.keyDir, "key-dir", "", "where key pairs and certificates are written, defaulting to key_dir in the config, else ~/.ssh")
	fl.BoolVar(&f.passwordStdin, "password-stdin", false, "read the password or token from stdin, one line per vault")
	fl.BoolVar(&f.force, "force", false, "sign even when the current certificate has not expired")
	fl.BoolVar(&f.replace, "replace", false, "replace a valid certificate signed by a different CA without asking")
	f.vault.register(fl)
}

// noEmptyFlags rejects a string flag given an empty value. No flag removes a
// setting for one run, so an empty value that was quietly ignored would look
// as if it had.
func noEmptyFlags(fl *pflag.FlagSet) error {
	var err error
	fl.Visit(func(f *pflag.Flag) {
		if err == nil && f.Value.Type() == "string" && f.Value.String() == "" {
			err = fmt.Errorf("--%s is empty", f.Name)
		}
	})
	return err
}

// reservedNames are the names a favourite cannot take: every subcommand and
// alias, which a bare argument runs instead of naming a favourite. They are
// read off the tree rather than listed, so a new subcommand is never missed.
func reservedNames(root *cobra.Command) []string {
	var names []string
	for _, c := range root.Commands() {
		names = append(names, c.Name())
		names = append(names, c.Aliases...)
	}
	return names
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
