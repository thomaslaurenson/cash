package knowncas

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fp = "SHA256:Xq3ZdK0m9uYJ4bS8f1tWcA7nLr2pVe6hGiQo5MzTxNs"

func TestRecordSaveLoad(t *testing.T) {
	t.Parallel()
	path := Path(t.TempDir())
	f, err := Load(path)
	if err != nil {
		t.Fatalf("Load() with no file error = %v", err)
	}
	if _, ok := f.Get("prod", "ssh_ca_management"); ok {
		t.Error("Get() on an empty file ok = true, want false")
	}
	if !f.Record("prod", "ssh_ca_management", fp) {
		t.Error("Record() of a new CA = false, want true")
	}
	if f.Record("prod", "ssh_ca_management", fp) {
		t.Error("Record() of the same fingerprint = true, want false")
	}
	if err := Save(path, f); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	again, err := Load(path)
	if err != nil {
		t.Fatalf("Load() after Save error = %v", err)
	}
	if got, ok := again.Get("prod", "ssh_ca_management"); !ok || got != fp {
		t.Errorf("Get() after Save = %q, %t; want %q", got, ok, fp)
	}
	if _, ok := again.Get("dev", "ssh_ca_management"); ok {
		t.Error("Get() for another vault ok = true, want each vault kept apart")
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"prod/ssh_ca_management": "`+fp+`"`) {
		t.Errorf("file = %s, want the CA under vault/mount", data)
	}
}

func TestLoadRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		data string
		want string
	}{
		{name: "unknown key", data: `{"version": 1, "cas": {}, "keys": {}}`, want: `unknown key "keys"`},
		{name: "wrong version", data: `{"version": 2, "cas": {}}`, want: "version 2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := Path(t.TempDir())
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load() error = %v, want it to say %q", err, tc.want)
			}
		})
	}
}
