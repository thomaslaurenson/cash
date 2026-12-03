package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// noEnv is an environment with nothing set, so a test never sees the
// developer's VAULT_* variables.
func noEnv(string) string { return "" }

// run builds the command tree over a fresh home directory and executes args,
// with nothing in the environment and nothing on stdin.
func run(t *testing.T, args ...string) (stdout, stderr string, runErr error) {
	t.Helper()
	return runWith(t, nil, "", args...)
}

// runWith builds the command tree over a fresh home directory and executes
// args with env as the environment and input on stdin, capturing both
// streams.
//
// A fresh tree per call rather than a shared one: flag values persist on a
// cobra command after Execute, so a reused tree leaks state between subtests.
//
// Stdin is a file, which makes the tree non-interactive exactly as a piped
// invocation is, so a command that would otherwise prompt takes its other path.
func runWith(t *testing.T, env map[string]string, input string, args ...string) (stdout, stderr string, runErr error) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "stdin")
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	in, err := os.Open(path)
	if err != nil {
		t.Fatalf("open stdin: %v", err)
	}
	t.Cleanup(func() { _ = in.Close() })

	getenv := noEnv
	if env != nil {
		getenv = func(key string) string { return env[key] }
	}

	var out, errOut bytes.Buffer
	root := NewRootCmd(t.TempDir(), getenv, in, &out, &errOut)
	root.SetArgs(args)
	runErr = root.ExecuteContext(t.Context())

	return out.String(), errOut.String(), runErr
}

func TestRootSign(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
	}{
		{name: "no target"},
		{name: "one target", args: []string{"mgmt"}},
		{name: "several targets", args: []string{"mgmt", "prod/deploy"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stdout, _, err := run(t, tc.args...)
			if !errors.Is(err, errNotImplemented) {
				t.Errorf("run(%v) error = %v, want %v", tc.args, err, errNotImplemented)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing on a failure", stdout)
			}
		})
	}
}

// TestRootUnknownFlag guards SilenceUsage. Cobra writes usage-on-error to the
// out writer, so without it a mistyped flag would put the usage text on
// stdout, where a script reads the answer.
func TestRootUnknownFlag(t *testing.T) {
	t.Parallel()

	stdout, _, err := run(t, "--no-such-flag")
	if err == nil {
		t.Fatal("run(--no-such-flag) error = nil, want an error")
	}
	if !strings.Contains(err.Error(), "--no-such-flag") {
		t.Errorf("error = %v, want it to name the flag", err)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing on a failure", stdout)
	}
}

func TestRootHelp(t *testing.T) {
	t.Parallel()

	stdout, _, err := run(t, "--help")
	if err != nil {
		t.Fatalf("run(--help) error = %v", err)
	}
	for _, want := range []string{"cash [target...]", "version", "completion", "--debug"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help = %q, want it to mention %q", stdout, want)
		}
	}
	if strings.Contains(stdout, "spike") {
		t.Errorf("help = %q, want the spike command hidden", stdout)
	}
}
