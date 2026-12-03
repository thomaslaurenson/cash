package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// newCert returns a user certificate for pub, signed by a new CA, in
// authorized_keys form.
func newCert(t *testing.T, pub ssh.PublicKey) []byte {
	t.Helper()
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatalf("make CA signer: %v", err)
	}
	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"admin"},
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatalf("sign certificate: %v", err)
	}
	return ssh.MarshalAuthorizedKey(cert)
}

func TestNewEd25519(t *testing.T) {
	t.Parallel()
	pair, err := NewEd25519("management")
	if err != nil {
		t.Fatalf("NewEd25519() error = %v", err)
	}

	priv, err := ssh.ParsePrivateKey(pair.Private)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey(pair.Public)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	if !bytes.Equal(priv.PublicKey().Marshal(), pub.Marshal()) {
		t.Error("public key does not match the private key")
	}
	if pub.Type() != ssh.KeyAlgoED25519 {
		t.Errorf("key type = %q, want %q", pub.Type(), ssh.KeyAlgoED25519)
	}
	if comment != "management" {
		t.Errorf("comment = %q, want management", comment)
	}
	if !bytes.HasSuffix(pair.Public, []byte("\n")) {
		t.Errorf("public key = %q, want it to end in a newline", pair.Public)
	}
}

func TestPaths(t *testing.T) {
	t.Parallel()
	key := filepath.Join("home", "jdoe", ".ssh", "management")
	if got, want := PublicPath(key), key+".pub"; got != want {
		t.Errorf("PublicPath() = %q, want %q", got, want)
	}
	if got, want := CertificatePath(key), key+"-cert.pub"; got != want {
		t.Errorf("CertificatePath() = %q, want %q", got, want)
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	pair, err := NewEd25519("")
	if err != nil {
		t.Fatalf("NewEd25519() error = %v", err)
	}
	pub, err := ParsePublicKey(pair.Public)
	if err != nil {
		t.Fatalf("ParsePublicKey() error = %v", err)
	}
	cert := newCert(t, pub)

	tests := []struct {
		name     string
		data     []byte
		wantKey  bool
		wantCert bool
	}{
		{name: "public key", data: pair.Public, wantKey: true},
		{name: "certificate", data: cert, wantCert: true},
		{name: "not a key", data: []byte("hello\n")},
		{name: "empty", data: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParsePublicKey(tc.data); (err == nil) != tc.wantKey {
				t.Errorf("ParsePublicKey() error = %v, want success %t", err, tc.wantKey)
			}
			c, err := ParseCertificate(tc.data)
			if (err == nil) != tc.wantCert {
				t.Fatalf("ParseCertificate() error = %v, want success %t", err, tc.wantCert)
			}
			if tc.wantCert && !bytes.Equal(c.Key.Marshal(), pub.Marshal()) {
				t.Error("certificate key does not match the key it was made for")
			}
		})
	}
}

func TestWriteFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := filepath.Join(dir, "management")
	cert := CertificatePath(key)
	if err := os.WriteFile(cert, []byte("old"), 0o644); err != nil {
		t.Fatalf("write old certificate: %v", err)
	}

	err := WriteFiles(File{Path: key, Data: []byte("key")}, File{Path: cert, Data: []byte("new")})
	if err != nil {
		t.Fatalf("WriteFiles() error = %v", err)
	}
	for path, want := range map[string]string{key: "key", cert: "new"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Errorf("read %s = %q, %v, want %q", filepath.Base(path), got, err, want)
		}
		if runtime.GOOS == "windows" {
			continue
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("mode of %s = %v, %v, want 0600", filepath.Base(path), fi.Mode().Perm(), err)
		}
	}
	assertOnly(t, dir, "management", "management-cert.pub")
}

// TestWriteFilesAllOrNothing checks that a file that cannot be written stops
// every other one from changing, and leaves no temporary files behind.
func TestWriteFilesAllOrNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := filepath.Join(dir, "management")
	if err := os.WriteFile(key, []byte("old"), 0o600); err != nil {
		t.Fatalf("write old key: %v", err)
	}

	err := WriteFiles(
		File{Path: key, Data: []byte("new")},
		File{Path: filepath.Join(dir, "missing", "management-cert.pub"), Data: []byte("cert")},
	)
	if err == nil {
		t.Fatal("WriteFiles() error = nil, want the missing directory reported")
	}
	if got, _ := os.ReadFile(key); string(got) != "old" {
		t.Errorf("key = %q, want it unchanged", got)
	}
	assertOnly(t, dir, "management")
}

// assertOnly checks that dir holds exactly names.
func assertOnly(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	slices.Sort(got)
	slices.Sort(names)
	if !slices.Equal(got, names) {
		t.Errorf("directory holds %q, want %q", got, names)
	}
}
