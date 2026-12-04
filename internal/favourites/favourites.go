// Package favourites keeps the named signs saved in ~/.cash/favourites.json.
package favourites

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/keys"
)

// Version is the schema version of the favourites file.
const Version = 1

const filename = "favourites.json"

// ErrExists reports that a favourite of that name is already saved.
var ErrExists = errors.New("favourite already exists")

// Favourite is a saved target: a CA on a configured vault, and optionally what
// to sign it with, so a run needs to ask Vault nothing more.
type Favourite struct {
	Name  string `json:"name"`
	Vault string `json:"vault"`
	CA    string `json:"ca"`

	Role      string `json:"role,omitempty"`
	Principal string `json:"principal,omitempty"`

	// TTL is the lifetime to ask for, as a Go duration such as "8h".
	TTL string `json:"ttl,omitempty"`
}

// File is the favourites file.
type File struct {
	Version    int         `json:"version"`
	Favourites []Favourite `json:"favourites"`
}

// Path returns where the favourites file is kept under home.
func Path(home string) string {
	return filepath.Join(config.Dir(home), filename)
}

// Load reads and checks the favourites file at path. A missing file is no
// favourites, since none have been saved yet.
//
// Only the shape is checked here: a name, a vault and a CA on every favourite,
// and no name twice. Whether the vault exists, and what the other fields
// mean, is checked when a favourite is used, against the config it is used
// with.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &File{Version: Version}, nil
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
	seen := make(map[string]bool, len(f.Favourites))
	for _, fav := range f.Favourites {
		if err := fav.check(); err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if seen[fav.Name] {
			return nil, fmt.Errorf("read %s: favourite %q is saved twice", path, fav.Name)
		}
		seen[fav.Name] = true
	}
	return &f, nil
}

// check reports a favourite missing a field every favourite needs.
func (fav Favourite) check() error {
	if err := config.CheckName(fav.Name); err != nil {
		return fmt.Errorf("favourite %w", err)
	}
	switch {
	case fav.Vault == "":
		return fmt.Errorf("favourite %q: vault is required", fav.Name)
	case fav.CA == "":
		return fmt.Errorf("favourite %q: ca is required", fav.Name)
	}
	return nil
}

// Get returns the favourite called name.
func (f *File) Get(name string) (Favourite, bool) {
	i := slices.IndexFunc(f.Favourites, func(fav Favourite) bool { return fav.Name == name })
	if i < 0 {
		return Favourite{}, false
	}
	return f.Favourites[i], true
}

// Names returns the names of the favourites, in the order they are saved.
func (f *File) Names() []string {
	names := make([]string, len(f.Favourites))
	for i, fav := range f.Favourites {
		names[i] = fav.Name
	}
	return names
}

// CheckNew reports whether a new favourite could be saved as name: a usable
// name, none of reserved, and not already taken. reserved are the names of
// cash's subcommands, which a bare argument would run instead.
func (f *File) CheckNew(name string, reserved []string) error {
	if err := config.CheckName(name); err != nil {
		return err
	}
	if slices.Contains(reserved, name) {
		return fmt.Errorf("%q is a cash command", name)
	}
	if _, ok := f.Get(name); ok {
		return fmt.Errorf("%q: %w", name, ErrExists)
	}
	return nil
}

// Add adds fav, after the same checks as CheckNew.
func (f *File) Add(fav Favourite, reserved []string) error {
	if err := f.CheckNew(fav.Name, reserved); err != nil {
		return err
	}
	if err := fav.check(); err != nil {
		return err
	}
	f.Favourites = append(f.Favourites, fav)
	return nil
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
