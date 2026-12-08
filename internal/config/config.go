// Package config reads cash's settings from ~/.cash/config.json: where key
// pairs go, and the vaults a sign can use.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/thomaslaurenson/cash/internal/keys"
)

// Version is the schema version of the config file.
const Version = 1

// DirName is cash's directory under the home directory, which holds the config
// and the files cash writes beside it.
const DirName = ".cash"

const filename = "config.json"

// Auth methods, as the method setting names them.
const (
	MethodLDAP     = "ldap"
	MethodUserpass = "userpass"
	MethodToken    = "token"
)

// Config is the config file.
type Config struct {
	Version int `json:"version"`

	// KeyDir is where key pairs and certificates are written. Empty leaves it
	// to the default.
	KeyDir string `json:"key_dir,omitempty"`

	// MinValid is how long a certificate must still have left for a run to
	// skip signing it, as a Go duration such as "1h". Empty always signs.
	MinValid string `json:"min_valid,omitempty"`

	// Vaults are the vaults, by name.
	Vaults map[string]Vault `json:"vaults"`
}

// Vault is one way of reaching one Vault server: its address, how to log in,
// and the route there.
type Vault struct {
	Address       string `json:"address"`
	Method        string `json:"method"`
	AuthPath      string `json:"auth_path,omitempty"`
	Username      string `json:"username,omitempty"`
	CACert        string `json:"ca_cert,omitempty"`
	TLSServerName string `json:"tls_server_name,omitempty"`

	// Role is the role to sign with on every mount, where {mount} stands for
	// the mount path.
	Role string `json:"role,omitempty"`

	KeyPrefix string `json:"key_prefix,omitempty"`

	// Jump is the ssh destination of the jump host. Set, every connection goes
	// through it; empty, cash connects directly.
	Jump    string `json:"jump,omitempty"`
	JumpKey string `json:"jump_key,omitempty"`
}

// Dir returns cash's directory under home.
func Dir(home string) string {
	return filepath.Join(home, DirName)
}

// Path returns where the config file is kept under home.
func Path(home string) string {
	return filepath.Join(Dir(home), filename)
}

// Load reads and checks the config file at path. A missing file is an error
// wrapping fs.ErrNotExist, so a caller can tell it from a broken one.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return c, nil
}

// Parse reads and checks a config. Every vault is checked, not only the ones a
// run uses, so a mistake is reported the first time the file is read.
//
// An unknown key is an error rather than ignored, so a misspelt setting is
// caught instead of quietly having no effect.
func Parse(data []byte) (*Config, error) {
	var c Config
	if err := Decode(data, &c); err != nil {
		return nil, err
	}
	if c.Version != Version {
		return nil, fmt.Errorf("version %d: want %d", c.Version, Version)
	}
	if len(c.Vaults) == 0 {
		return nil, errors.New("no vaults")
	}
	if c.MinValid != "" {
		if d, err := time.ParseDuration(c.MinValid); err != nil || d < 0 {
			return nil, fmt.Errorf("min_valid %q: want a duration, such as 1h", c.MinValid)
		}
	}
	for _, name := range c.Names() {
		if err := CheckName(name); err != nil {
			return nil, fmt.Errorf("vault %w", err)
		}
		if err := c.Vaults[name].Check(Key); err != nil {
			return nil, fmt.Errorf("vault %q: %w", name, err)
		}
	}
	return &c, nil
}

// Save writes c to path, making its directory when there is none. The file is
// replaced whole, so a reader never sees half of it.
func Save(path string, c *Config) error {
	c.Version = Version
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("make %s: %w", filepath.Dir(path), err)
	}
	return keys.WriteFiles(keys.File{Path: path, Data: append(data, '\n')})
}

// Matching returns the names of the vaults with the same settings as v, apart
// from role, sorted.
//
// role is left out because a vault given by flags never has one: --role is
// saved with the favourite instead, so it cannot tell two vaults apart.
func (c *Config) Matching(v Vault) []string {
	v.Role = ""
	var names []string
	for _, name := range c.Names() {
		w := c.Vaults[name]
		w.Role = ""
		if w == v {
			names = append(names, name)
		}
	}
	return names
}

// MinValidDuration returns min_valid as a duration, or zero when it is not
// set. Parse has already checked it.
func (c *Config) MinValidDuration() time.Duration {
	d, _ := time.ParseDuration(c.MinValid)
	return d
}

// Names returns the names of the vaults, sorted.
func (c *Config) Names() []string {
	names := make([]string, 0, len(c.Vaults))
	for name := range c.Vaults {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Key names a setting as the config file spells it, for an error about a
// vault in the file.
func Key(key string) string {
	return key
}

// Flag names a setting as its flag, for an error about a vault given by
// flags.
func Flag(key string) string {
	return "--" + strings.ReplaceAll(key, "_", "-")
}

// Check reports the first thing wrong with v, naming each setting with name,
// which is Key or Flag depending on where v came from.
func (v Vault) Check(name func(string) string) error {
	if v.Address == "" {
		return fmt.Errorf("%s is required", name("address"))
	}
	u, err := url.Parse(v.Address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%s %q: want an http or https URL with a host", name("address"), v.Address)
	}
	switch v.Method {
	case MethodLDAP, MethodUserpass, MethodToken:
	case "":
		return fmt.Errorf("%s is required: ldap, userpass or token", name("method"))
	default:
		return fmt.Errorf("%s %q: want ldap, userpass or token", name("method"), v.Method)
	}
	// Without a jump host the key would be ignored and the run would connect
	// directly, which a person who named a jump key did not ask for.
	if v.JumpKey != "" && v.Jump == "" {
		return fmt.Errorf("%s needs %s", name("jump_key"), name("jump"))
	}
	return nil
}

// CheckName reports whether name can name a vault or a favourite.
//
// A name is typed as an argument and shown in menus, and a vault's name is
// joined to a mount path with "/" to record its CA, so it is held to printable
// ASCII with no "/", no whitespace and no leading "-".
func CheckName(name string) error {
	switch {
	case name == "":
		return errors.New(`"": want a name`)
	case strings.HasPrefix(name, "-"):
		return fmt.Errorf("%q: a name cannot start with -, which reads as a flag", name)
	case strings.ContainsFunc(name, func(r rune) bool {
		return r > unicode.MaxASCII || !unicode.IsPrint(r) || unicode.IsSpace(r) || r == '/' || r == '\\'
	}):
		return fmt.Errorf("%q: want printable ASCII with no spaces or slashes", name)
	}
	return nil
}

// Decode decodes the JSON in data into v, refusing unknown keys and anything
// after the first value. The files cash reads all hold one value, and a key it
// does not know is more likely a typo than something to ignore.
func Decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// The decoder reports an unknown key as `json: unknown field "x"`.
		// "key" is the config file's own word for it.
		msg := strings.TrimPrefix(err.Error(), "json: ")
		if rest, ok := strings.CutPrefix(msg, "unknown field "); ok {
			return fmt.Errorf("unknown key %s", rest)
		}
		return errors.New(msg)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one JSON value")
	}
	return nil
}
