package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const example = `{
  "version": 1,
  "key_dir": "~/.ssh",
  "vaults": {
    "prod": {
      "address": "https://vault.example.org",
      "auth_method": "ldap",
      "auth_username": "jdoe",
      "role": "{mount}_role",
      "jump": "jdoe@bastion.example.org",
      "known_cas": {
        "ssh_ca_management": "SHA256:Xq3ZdK0m9uYJ4bS8f1tWcA7nLr2pVe6hGiQo5MzTxNs"
      }
    },
    "prod-onsite": {
      "address": "https://vault.example.org",
      "auth_method": "ldap",
      "auth_username": "jdoe",
      "role": "{mount}_role"
    },
    "prod-local": {
      "address": "http://127.0.0.1:8200",
      "auth_method": "token"
    }
  }
}`

func TestParse(t *testing.T) {
	t.Parallel()
	c, err := Parse([]byte(example))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if want := []string{"prod", "prod-local", "prod-onsite"}; !slices.Equal(c.Names(), want) {
		t.Errorf("Names() = %q, want %q", c.Names(), want)
	}
	want := Vault{Address: "https://vault.example.org", AuthMethod: "ldap", AuthUsername: "jdoe",
		Role: "{mount}_role", Jump: "jdoe@bastion.example.org",
		KnownCAs: map[string]string{"ssh_ca_management": "SHA256:Xq3ZdK0m9uYJ4bS8f1tWcA7nLr2pVe6hGiQo5MzTxNs"}}
	if got := c.Vaults["prod"]; !reflect.DeepEqual(got, want) {
		t.Errorf("vault prod = %+v, want %+v", got, want)
	}
	if c.KeyDir != "~/.ssh" {
		t.Errorf("KeyDir = %q, want ~/.ssh", c.KeyDir)
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()
	vault := func(fields string) string {
		return `{"version": 1, "vaults": {"prod": {` + fields + `}}}`
	}
	tests := []struct {
		name string
		data string
		want string
	}{
		{name: "not JSON", data: `{"version": 1,`, want: "unexpected EOF"},
		{name: "two values", data: vault(`"address": "https://v", "auth_method": "ldap"`) + `{}`, want: "more than one"},
		{name: "unknown top-level key", data: `{"version": 1, "keydir": "~/k", "vaults": {}}`, want: `unknown key "keydir"`},
		{name: "unknown vault key", data: vault(`"address": "https://v", "auth_method": "ldap", "rol": "x"`),
			want: `unknown key "rol"`},
		{name: "no version", data: `{"vaults": {}}`, want: "version 0: want 1"},
		{name: "later version", data: `{"version": 2, "vaults": {}}`, want: "version 2: want 1"},
		{name: "no vaults", data: `{"version": 1}`, want: "no vaults"},
		{name: "min_valid, no longer a setting", data: `{"version": 1, "min_valid": "1h", "vaults": {"prod": {
			"address": "https://v", "auth_method": "ldap"}}}`, want: `unknown key "min_valid"`},
		{name: "no address", data: vault(`"auth_method": "ldap"`), want: `vault "prod": address is required`},
		{name: "address not a URL", data: vault(`"address": "vault.example.org", "auth_method": "ldap"`),
			want: `address "vault.example.org": want an http or https URL`},
		{name: "no auth method", data: vault(`"address": "https://v"`), want: "auth_method is required"},
		{name: "method, renamed auth_method", data: vault(`"address": "https://v", "method": "ldap"`),
			want: `unknown key "method"`},
		{name: "username, renamed auth_username", data: vault(`"address": "https://v", "auth_method": "ldap", "username": "jdoe"`),
			want: `unknown key "username"`},
		{name: "unknown method", data: vault(`"address": "https://v", "auth_method": "oidc"`), want: `method "oidc"`},
		{name: "jump key without a jump host", data: vault(`"address": "https://v", "auth_method": "ldap", "jump_key": "~/k"`),
			want: "jump_key needs jump"},
		{name: "vault name with a slash", data: `{"version": 1, "vaults": {"a/b": {"address": "https://v",
			"auth_method": "ldap"}}}`, want: `vault "a/b"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tc.data))
			// The message is the check: it names what in the config the user has to fix
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Parse() error = %v, want it to say %q", err, tc.want)
			}
		})
	}
}

// TestCheckNames checks that a vault given by flags is told about in flags,
// and one in the file in its keys.
func TestCheckNames(t *testing.T) {
	t.Parallel()
	v := Vault{Address: "https://v", AuthMethod: "ldap", JumpKey: "~/k"}
	// The message is the check: a flag and a config key are named differently
	if err := v.Check(Flag); err == nil || err.Error() != "--jump-key needs --jump" {
		t.Errorf("Check(Flag) = %v, want --jump-key needs --jump", err)
	}
	if err := v.Check(Key); err == nil || err.Error() != "jump_key needs jump" {
		t.Errorf("Check(Key) = %v, want jump_key needs jump", err)
	}
}

func TestCheckName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ok   bool
	}{
		{name: "prod", ok: true},
		{name: "prod-onsite_2", ok: true},
		{name: ""},
		{name: "-prod"},
		{name: "a b"},
		{name: "a/b"},
		{name: `a\b`},
		{name: "caf\u00e9"},
		{name: "tab\there"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := CheckName(tc.name); (err == nil) != tc.ok {
				t.Errorf("CheckName(%q) = %v, want ok %t", tc.name, err, tc.ok)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	if _, err := Load(Path(home)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load() with no file error = %v, want fs.ErrNotExist", err)
	}
	if err := os.MkdirAll(Dir(home), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(Path(home), []byte(`{"version": 3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(Path(home))
	// The message is the check: it names the file the user has to fix
	if err == nil || !strings.Contains(err.Error(), filepath.Join(".cash", "config.json")) {
		t.Errorf("Load() error = %v, want it to name the file", err)
	}
}

func TestSave(t *testing.T) {
	t.Parallel()
	c, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	c.Vaults["dev"] = Vault{Address: "https://dev.example.org", AuthMethod: MethodUserpass}
	path := Path(t.TempDir())
	if err := Save(path, c); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	again, err := Load(path)
	if err != nil {
		t.Fatalf("Load() after Save error = %v", err)
	}
	if again.KeyDir != "~/.ssh" {
		t.Errorf("key_dir after Save = %q, want it kept", again.KeyDir)
	}
	if want := []string{"dev", "prod", "prod-local", "prod-onsite"}; !slices.Equal(again.Names(), want) {
		t.Errorf("vaults after Save = %q, want %q", again.Names(), want)
	}
	if !reflect.DeepEqual(again.Vaults["prod"], c.Vaults["prod"]) {
		t.Errorf("prod after Save = %+v, want %+v", again.Vaults["prod"], c.Vaults["prod"])
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("config file mode = %v, want 0600", perm)
	}
}

func TestMatching(t *testing.T) {
	t.Parallel()
	c, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	onsite := Vault{Address: "https://vault.example.org", AuthMethod: MethodLDAP, AuthUsername: "jdoe"}
	tests := []struct {
		name  string
		v     Vault
		extra map[string]Vault
		want  []string
	}{
		{name: "same apart from role", v: onsite, want: []string{"prod-onsite"}},
		{name: "another route", v: Vault{Address: "https://vault.example.org", AuthMethod: MethodLDAP,
			AuthUsername: "jdoe", Jump: "bastion"}},
		{name: "no username", v: Vault{Address: "https://vault.example.org", AuthMethod: MethodLDAP}},
		{name: "two the same", v: onsite, extra: map[string]Vault{"again": onsite},
			want: []string{"again", "prod-onsite"}},
		{name: "same apart from known CAs", v: onsite,
			extra: map[string]Vault{"recorded": {Address: "https://vault.example.org", AuthMethod: MethodLDAP,
				AuthUsername: "jdoe", KnownCAs: map[string]string{"ssh_ca_management": "SHA256:x"}}},
			want: []string{"prod-onsite", "recorded"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cc := &Config{Vaults: map[string]Vault{}}
			for name, v := range c.Vaults {
				cc.Vaults[name] = v
			}
			for name, v := range tc.extra {
				cc.Vaults[name] = v
			}
			if got := cc.Matching(tc.v); !slices.Equal(got, tc.want) {
				t.Errorf("Matching(%+v) = %q, want %q", tc.v, got, tc.want)
			}
		})
	}
}

// TestSameSettingsEveryField checks sameSettings compares every string field
// of Vault but Role, so a field added later cannot be forgotten there.
func TestSameSettingsEveryField(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeFor[Vault]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.String {
			continue
		}
		var changed Vault
		reflect.ValueOf(&changed).Elem().Field(i).SetString("x")
		if got, want := changed.sameSettings(Vault{}), f.Name == "Role"; got != want {
			t.Errorf("sameSettings with only %s set = %t, want %t", f.Name, got, want)
		}
	}
}
