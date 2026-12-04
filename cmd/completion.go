package cmd

import (
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/favourites"
)

// completeFavourites completes the bare arguments, which are favourite names,
// offered alongside the subcommand names cobra lists for the first one. A
// favourite already given is not offered again.
//
// It reports ShellCompDirectiveNoFileComp even with nothing to offer, because
// leaving the directive at its default makes the shell fall back to filenames,
// and a favourite is never a local path.
func (a *App) completeFavourites(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	favs, err := favourites.Load(favourites.Path(a.home))
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}
	var names []string
	for _, name := range favs.Names() {
		if strings.HasPrefix(name, toComplete) && !slices.Contains(args, name) {
			names = append(names, name)
		}
	}
	return names, cobra.ShellCompDirectiveNoFileComp
}

// completeVaults completes --vault with the names of the configured vaults.
// With no config there are none to offer, which is not an error; a config that
// cannot be read is.
func (a *App) completeVaults(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg, err := config.Load(config.Path(a.home))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}
	var names []string
	for _, name := range cfg.Names() {
		if strings.HasPrefix(name, toComplete) {
			names = append(names, name)
		}
	}
	return names, cobra.ShellCompDirectiveNoFileComp
}
