package cmd

import (
	"errors"

	"github.com/spf13/cobra"
)

// newSaveCmd builds save, which signs one target as the bare invocation does,
// then saves it as a favourite. A vault given by flags is saved too.
func (a *App) newSaveCmd() *cobra.Command {
	var f signFlags
	cmd := &cobra.Command{
		Use:   "save <name>",
		Short: "Sign one target, then save it as a favourite",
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
			f.minValidSet = cmd.Flags().Changed("min-valid")
			f.save = args[0]
			return a.runSign(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), f, nil, reservedNames(cmd.Root()))
		},
	}
	f.register(cmd.Flags())
	cmd.Flags().Lookup("vault").Usage = "configured vault the favourite goes on, or with --address, the name to save the vault as"
	_ = cmd.RegisterFlagCompletionFunc("vault", a.completeVaults)
	return cmd
}
