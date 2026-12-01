package cmd

import "github.com/spf13/cobra"

// completeTargets completes the bare target arguments, offered alongside the
// subcommand names cobra lists for the first one.
//
// It offers no candidates while cash has no config or favourites to read them
// from. It still reports ShellCompDirectiveNoFileComp, because leaving the
// directive at its default makes the shell fall back to filenames after the
// first target, as in "cash mgmt <TAB>", and a target is never a local path.
//
// CA names are never offered, because finding them needs a login.
func (a *App) completeTargets(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveNoFileComp
}
