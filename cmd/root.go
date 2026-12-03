// Package cmd wires cash's command line interface. Everything it does beyond
// argument parsing and printing lives under internal.
package cmd

import (
	"errors"
	"io"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/thomaslaurenson/cash/internal/ui"
)

// errNotImplemented is what the bare invocation returns until signing exists.
var errNotImplemented = errors.New("signing is not implemented yet")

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

	// getenv is the only way into the environment. A test supplies its own,
	// so it never sees the developer's VAULT_* variables and stays parallel.
	getenv func(string) string

	// in is a file rather than a reader because a prompt needs its file
	// descriptor to turn off echo and switch to raw mode.
	in *os.File

	// debug is set by --debug, and logger is built from it before a command
	// runs.
	debug  bool
	logger *slog.Logger
}

// NewRootCmd builds the command tree, reading answers from in and writing
// output to out and errw.
//
// home and getenv are read from the process by the entry point and passed in,
// so that cmd is the only package that knows about either and nothing under
// internal has to look them up for itself.
//
// The streams are parameters rather than the process ones so that a test can
// build the same tree this binary does and read back what it wrote.
func NewRootCmd(home string, getenv func(string) string, in *os.File, out, errw io.Writer) *cobra.Command {
	a := &App{
		home:   home,
		getenv: getenv,
		in:     in,
		logger: slog.New(slog.DiscardHandler),
	}

	root := &cobra.Command{
		Use:               "cash [target...]",
		Short:             "Sign SSH keys with a Vault SSH CA",
		Args:              cobra.ArbitraryArgs,
		SilenceErrors:     true,
		SilenceUsage:      true,
		Version:           Version,
		ValidArgsFunction: a.completeTargets,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			a.logger = newLogger(cmd.ErrOrStderr(), a.debug)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runSign(cmd, args)
		},
	}
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errw)
	root.PersistentFlags().BoolVar(&a.debug, "debug", false, "write diagnostics to stderr")

	root.AddCommand(newVersionCmd(), a.newSpikeCmd())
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

// runSign is the bare invocation, which signs each target named in args.
func (a *App) runSign(_ *cobra.Command, _ []string) error {
	return errNotImplemented
}
