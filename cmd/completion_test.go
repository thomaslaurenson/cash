package cmd

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestCompletionScript checks that every shell cobra supports gets a script on
// stdout, since printing it is the only way a user can install one.
func TestCompletionScript(t *testing.T) {
	t.Parallel()
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			stdout, _, err := run(t, "completion", shell)
			if err != nil {
				t.Fatalf("run(completion %s) error = %v", shell, err)
			}
			if !strings.Contains(stdout, "cash") {
				t.Errorf("completion %s printed no script naming cash", shell)
			}
		})
	}
}

// complete runs cobra's hidden completion request, the one a shell script makes
// on every tab press, and returns the candidates and the directive.
func complete(t *testing.T, args ...string) ([]string, cobra.ShellCompDirective) {
	t.Helper()

	stdout, _, err := run(t, append([]string{cobra.ShellCompRequestCmd}, args...)...)
	if err != nil {
		t.Fatalf("run(%s %v) error = %v", cobra.ShellCompRequestCmd, args, err)
	}

	// The reply is one candidate per line, then ":<directive>" on the last.
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	last := lines[len(lines)-1]
	var directive cobra.ShellCompDirective
	if _, err := fmt.Sscanf(last, ":%d", &directive); err != nil {
		t.Fatalf("reply %q ends in %q, want a directive", stdout, last)
	}

	var names []string
	for _, line := range lines[:len(lines)-1] {
		name, _, _ := strings.Cut(line, "\t")
		names = append(names, name)
	}
	return names, directive
}

func TestCompleteFavourites(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "first argument offers the subcommands", args: []string{""}, want: []string{"sign", "save", "version"}},
		{name: "a prefix narrows the subcommands", args: []string{"s"}, want: []string{"sign", "save"}},
		{name: "cash takes no arguments", args: []string{"mgmt", ""}},
		{name: "sign with nothing saved", args: []string{"sign", ""}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, directive := complete(t, tc.args...)
			for _, want := range tc.want {
				if !slices.Contains(got, want) {
					t.Errorf("complete(%q) = %v, want it to include %q", tc.args, got, want)
				}
			}
			if len(tc.want) == 0 && len(got) != 0 {
				t.Errorf("complete(%q) = %v, want nothing", tc.args, got)
			}
			if directive != cobra.ShellCompDirectiveNoFileComp {
				t.Errorf("complete(%q) directive = %v, want NoFileComp, since a favourite is never a file",
					tc.args, directive)
			}
		})
	}
}
