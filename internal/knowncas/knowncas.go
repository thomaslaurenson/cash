// Package knowncas records the fingerprint of each SSH CA cash has reached, in
// ~/.cash/known_cas.json. It is how a certificate on disk is matched to the CA
// that signed it without connecting to Vault.
package knowncas

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/keys"
)

// Version is the schema version of the file.
const Version = 1

const filename = "known_cas.json"

// File is the known CAs file: the fingerprint of each CA, by vault and mount.
type File struct {
	Version int               `json:"version"`
	CAs     map[string]string `json:"cas"`
}

// Path returns where the file is kept under home.
func Path(home string) string {
	return filepath.Join(config.Dir(home), filename)
}

// key joins a vault and a mount path into the name a CA is recorded under, as
// in "prod/ssh_ca_management". The vault is its name in the config, or the
// address of a one-off vault.
func key(vault, mount string) string {
	return vault + "/" + mount
}

// Load reads the file at path. A missing file knows no CAs yet.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &File{Version: Version, CAs: map[string]string{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var f File
	if err := config.Decode(data, &f); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if f.Version != Version {
		return nil, fmt.Errorf("read %s: version %d: want %d", path, f.Version, Version)
	}
	if f.CAs == nil {
		f.CAs = map[string]string{}
	}
	return &f, nil
}

// Get returns the fingerprint recorded for the CA at mount on vault.
func (f *File) Get(vault, mount string) (string, bool) {
	fp, ok := f.CAs[key(vault, mount)]
	return fp, ok
}

// Record notes fingerprint as the CA at mount on vault, and reports whether
// that changed what the file holds.
func (f *File) Record(vault, mount, fingerprint string) bool {
	k := key(vault, mount)
	if f.CAs[k] == fingerprint {
		return false
	}
	f.CAs[k] = fingerprint
	return true
}

// Save writes f to path, making its directory when there is none. The file is
// replaced whole, so a reader never sees half of it.
func Save(path string, f *File) error {
	f.Version = Version
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("make %s: %w", filepath.Dir(path), err)
	}
	return keys.WriteFiles(keys.File{Path: path, Data: append(data, '\n')})
}
