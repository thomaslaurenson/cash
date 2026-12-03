//go:build !windows

package keys

import "os"

// restrict makes the file at path readable and writable by its owner alone.
func restrict(path string) error {
	return os.Chmod(path, 0o600)
}
