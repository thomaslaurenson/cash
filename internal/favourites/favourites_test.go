package favourites

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// write puts data in a favourites file under a new home and returns its path.
func write(t *testing.T, data string) string {
	t.Helper()
	path := Path(t.TempDir())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad(t *testing.T) {
	t.Parallel()
	path := write(t, `{"version": 1, "favourites": [
		{"name": "mgmt", "vault": "prod", "ca": "ssh_ca_management", "role": "r", "principal": "admin", "ttl": "8h"},
		{"name": "deploy", "vault": "prod", "ca": "ssh_ca_deploy"}]}`)
	f, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if want := []string{"mgmt", "deploy"}; !slices.Equal(f.Names(), want) {
		t.Errorf("Names() = %q, want %q in the order saved", f.Names(), want)
	}
	got, ok := f.Get("mgmt")
	want := Favourite{Name: "mgmt", Vault: "prod", CA: "ssh_ca_management", Role: "r", Principal: "admin", TTL: "8h"}
	if !ok || got != want {
		t.Errorf("Get(mgmt) = %+v, %t; want %+v", got, ok, want)
	}
	if _, ok := f.Get("nope"); ok {
		t.Error("Get(nope) ok = true, want false")
	}
}

func TestLoadNone(t *testing.T) {
	t.Parallel()
	f, err := Load(Path(t.TempDir()))
	if err != nil || len(f.Favourites) != 0 {
		t.Errorf("Load() with no file = %+v, %v; want no favourites", f, err)
	}
}

func TestLoadRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		data string
		want string
	}{
		{name: "unknown key", data: `{"version": 1, "favourites": [{"name": "a", "vault": "v", "ca": "c", "user": "x"}]}`,
			want: `unknown key "user"`},
		{name: "wrong version", data: `{"version": 2, "favourites": []}`, want: "version 2"},
		{name: "no vault", data: `{"version": 1, "favourites": [{"name": "a", "ca": "c"}]}`, want: "vault is required"},
		{name: "no CA", data: `{"version": 1, "favourites": [{"name": "a", "vault": "v"}]}`, want: "ca is required"},
		{name: "bad name", data: `{"version": 1, "favourites": [{"name": "a b", "vault": "v", "ca": "c"}]}`,
			want: `"a b"`},
		{name: "name twice", data: `{"version": 1, "favourites": [{"name": "a", "vault": "v", "ca": "c"},
			{"name": "a", "vault": "w", "ca": "d"}]}`, want: "saved twice"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Load(write(t, tc.data))
			// The message is the check: it names what in the file the user has to fix
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load() error = %v, want it to say %q", err, tc.want)
			}
		})
	}
}

func TestAddAndSave(t *testing.T) {
	t.Parallel()
	path := Path(t.TempDir())
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	reserved := []string{"version", "help"}
	fav := Favourite{Name: "mgmt", Vault: "prod", CA: "ssh_ca_management", Principal: "admin"}
	if err := f.Add(fav, reserved); err != nil {
		t.Fatalf("Add() error = %v", err)
	}
	if err := Save(path, f); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	again, err := Load(path)
	if err != nil {
		t.Fatalf("Load() after Save error = %v", err)
	}
	if got, ok := again.Get("mgmt"); !ok || got != fav {
		t.Errorf("Get(mgmt) after Save = %+v, %t; want %+v", got, ok, fav)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("favourites file mode = %v, want 0600", perm)
	}
}

func TestCheckNew(t *testing.T) {
	t.Parallel()
	f := &File{Version: Version, Favourites: []Favourite{{Name: "mgmt", Vault: "prod", CA: "c"}}}
	reserved := []string{"version", "help"}
	tests := []struct {
		name     string
		fav      string
		want     string
		wantErr  error
		wantNone bool
	}{
		{name: "new name", fav: "deploy", wantNone: true},
		{name: "taken", fav: "mgmt", wantErr: ErrExists},
		{name: "a command", fav: "version", want: "is a cash command"},
		{name: "unusable", fav: "-x", want: "flag"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := f.CheckNew(tc.fav, reserved)
			switch {
			case tc.wantNone:
				if err != nil {
					t.Errorf("CheckNew(%q) = %v, want nil", tc.fav, err)
				}
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("CheckNew(%q) = %v, want %v", tc.fav, err, tc.wantErr)
				}
			// The message is the check: it says why the name cannot be used
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Errorf("CheckNew(%q) = %v, want it to say %q", tc.fav, err, tc.want)
			}
		})
	}
}
