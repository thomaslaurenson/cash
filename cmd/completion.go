package cmd

import "github.com/spf13/cobra"

// completeFavourites completes the bare arguments, which are favourite names,
// offered alongside the subcommand names cobra lists for the first one.
//
// It offers no candidates while cash has no favourites to read them from. It
// still reports ShellCompDirectiveNoFileComp, because leaving the directive at
// its default makes the shell fall back to filenames after the first argument,
// as in "cash mgmt <TAB>", and a favourite is never a local path.
func (a *App) completeFavourites(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveNoFileComp
}
