// Command cash signs SSH keys with a Vault SSH CA.
//
// It is an entry point only. The command line lives in cmd, and everything
// below it in internal.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/thomaslaurenson/cash/cmd"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Read here, at the boundary that owns the process, so that nothing below
	// has to ask the environment for itself.
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}

	root := cmd.NewRootCmd(home, os.Getenv, os.Stdin, os.Stdout, os.Stderr)
	if err := root.ExecuteContext(ctx); err != nil {
		// Asked of the context rather than the error, because a cancelled
		// operation reports its own symptom instead of the cancellation: a
		// killed ssh says "signal: killed". Only the context knows why the
		// work stopped, and an interrupt the user asked for needs no message.
		if errors.Is(ctx.Err(), context.Canceled) {
			os.Exit(130)
		}
		var ec *cmd.ExitCodeError
		if errors.As(err, &ec) {
			os.Exit(ec.Code)
		}
		// Backing out is not a failure worth a [!] line, but it still exits 1:
		// nothing was signed, and "cash mgmt && ssh host" must not carry on.
		if errors.Is(err, cmd.ErrCancelled) {
			fmt.Fprintln(os.Stderr, "[*] cancelled")
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
}
