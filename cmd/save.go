package cmd

import (
	"errors"

	"github.com/spf13/cobra"
)

// newSaveCmd builds save, which signs one target as cash sign does,
// then saves it as a favourite. A vault given by flags is saved too.
func (a *App) newSaveCmd() *cobra.Command {
	var f signFlags
	cmd := &cobra.Command{
		Use:   "save <name>",
		Short: "Sign one target, then save it as a favourite",
		Example: `  # Sign with a CA on a configured vault, then save it as the favourite mgmt
  cash save mgmt --vault prod --ca ssh_ca_management

  # The same with a vault given by flags, saving the vault as prod too
  cash save mgmt --vault prod --address https://vault.example.org --auth-method ldap --ca ssh_ca_management`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 {
				return errors.New("save takes one argument, the favourite's name: cash save <name>")
			}
			return nil
		},
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := noEmptyFlags(cmd.Flags()); err != nil {
				return err
			}
			f.save = args[0]
			return a.runSign(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), f, nil, reservedNames(cmd.Root()))
		},
	}
	f.register(cmd.Flags())
	cmd.Flags().Lookup("ca").Usage = "CA to sign with, by its mount path, chosen from a menu at a terminal when not given"
	cmd.Flags().Lookup("vault").Usage = "configured vault the favourite goes on, or with --address, the name to save the vault as"
	_ = cmd.RegisterFlagCompletionFunc("vault", a.completeVaults)
	return cmd
}
