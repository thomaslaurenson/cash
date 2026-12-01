package cmd

import (
	"strings"
	"testing"
)

func TestVersionFrom(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		injected string
		module   string
		want     string
	}{
		{
			name:     "an injected version wins",
			injected: "1.2.3", module: "v9.9.9", want: "1.2.3",
		},
		{
			name:     "go install falls back to the module version",
			injected: "dev", module: "v1.2.3", want: "1.2.3",
		},
		{
			name:     "a working tree build stays dev",
			injected: "dev", module: "(devel)", want: "dev",
		},
		{
			name:     "no module version stays dev",
			injected: "dev", module: "", want: "dev",
		},
		{
			name:     "a module version without a v prefix is kept as is",
			injected: "dev", module: "1.2.3", want: "1.2.3",
		},
		{
			name:     "a prerelease module version keeps its suffix",
			injected: "dev", module: "v1.2.3-rc.1", want: "1.2.3-rc.1",
		},
		{
			name:     "a pseudo-version is not a release, so it stays dev",
			injected: "dev", module: "v0.0.0-20261202120000-abcdef123456", want: "dev",
		},
		{
			name:     "a pseudo-version below a tag stays dev",
			injected: "dev", module: "v1.2.4-0.20261202120000-abcdef123456", want: "dev",
		},
		{
			name:     "a dirty working tree stays dev",
			injected: "dev", module: "v0.0.0-20261202120000-abcdef123456+dirty", want: "dev",
		},
		{
			name:     "build metadata on a tag is still not a plain release",
			injected: "dev", module: "v1.2.3+dirty", want: "dev",
		},
		{
			name:     "a pseudo-version above a prerelease tag stays dev",
			injected: "dev", module: "v1.2.3-rc.1.0.20261202120000-abcdef123456", want: "dev",
		},
		{
			name:     "a build number is not mistaken for a pseudo-version",
			injected: "dev", module: "v1.2.3-20261202120000", want: "1.2.3-20261202120000",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := versionFrom(tc.injected, tc.module); got != tc.want {
				t.Errorf("versionFrom(%q, %q) = %q, want %q", tc.injected, tc.module, got, tc.want)
			}
		})
	}
}

// TestVersionCommand is the functional half: the version has to reach stdout,
// where something can read it back, both from the subcommand and from the
// --version flag cobra adds to the root.
func TestVersionCommand(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
	}{
		{name: "subcommand", args: []string{"version"}},
		{name: "flag", args: []string{"--version"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stdout, _, err := run(t, tc.args...)
			if err != nil {
				t.Fatalf("run(%v) error = %v", tc.args, err)
			}
			if !strings.HasPrefix(stdout, "cash version ") {
				t.Errorf("stdout = %q, want it to start with the binary name and version", stdout)
			}
			if !strings.Contains(stdout, Version) {
				t.Errorf("stdout = %q, want it to carry %q", stdout, Version)
			}
		})
	}
}

func TestVersionRejectsArguments(t *testing.T) {
	t.Parallel()

	stdout, _, err := run(t, "version", "extra")
	if err == nil {
		t.Fatal("run(version extra) error = nil, want an error")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no version printed on a failure", stdout)
	}
}
