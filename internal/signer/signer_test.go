package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/thomaslaurenson/cash/internal/keys"
	"github.com/thomaslaurenson/cash/internal/vault"
)

var errRefused = errors.New("refused")

// fakeCA signs whatever it is sent with its own key, the way Vault's SSH
// engine does, or misbehaves in the way a test asks.
type fakeCA struct {
	signer ssh.Signer

	// other signs in place of signer, as a CA whose key changed would.
	other ssh.Signer

	certType uint32
	refuse   bool

	mount, role string
	req         vault.SignRequest
}

func newCA(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("make CA signer: %v", err)
	}
	return s
}

func (f *fakeCA) Sign(_ context.Context, mount, role string, r vault.SignRequest) (string, error) {
	f.mount, f.role, f.req = mount, role, r
	if f.refuse {
		return "", errRefused
	}
	pub, err := keys.ParsePublicKey([]byte(r.PublicKey))
	if err != nil {
		return "", err
	}
	certType := f.certType
	if certType == 0 {
		certType = ssh.UserCert
	}
	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        certType,
		ValidPrincipals: r.Principals,
		ValidBefore:     uint64(time.Now().Add(r.TTL).Unix()),
	}
	s := f.signer
	if f.other != nil {
		s = f.other
	}
	if err := cert.SignCert(rand.Reader, s); err != nil {
		return "", err
	}
	return string(ssh.MarshalAuthorizedKey(cert)), nil
}

func request(key string, ca *fakeCA) Request {
	return Request{
		Key:        key,
		Mount:      "ssh_ca_management",
		Role:       "ssh_ca_management_role",
		CAKey:      ca.signer.PublicKey(),
		Principals: []string{"admin"},
		TTL:        time.Hour,
	}
}

// TestSignNewKey checks that a missing key is made, and written with its
// certificate, in a key directory that did not exist yet.
func TestSignNewKey(t *testing.T) {
	t.Parallel()
	ca := &fakeCA{signer: newCA(t)}
	key := filepath.Join(t.TempDir(), "ssh", "management")

	res, err := Sign(t.Context(), ca, request(key, ca))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if !res.NewKey || res.Key != key || res.Certificate != key+"-cert.pub" {
		t.Errorf("Sign() = %+v, want a new key at %s", res, key)
	}
	if ca.mount != "ssh_ca_management" || ca.role != "ssh_ca_management_role" ||
		!slices.Equal(ca.req.Principals, []string{"admin"}) || ca.req.TTL != time.Hour {
		t.Errorf("CA asked for %s/%s %+v, want the request passed on", ca.mount, ca.role, ca.req)
	}

	priv, err := os.ReadFile(key)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	certData, err := os.ReadFile(res.Certificate)
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	cert, err := keys.ParseCertificate(certData)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if !bytes.Equal(cert.Key.Marshal(), signer.PublicKey().Marshal()) {
		t.Error("certificate on disk is not for the key on disk")
	}
	if _, err := os.Stat(key + ".pub"); err != nil {
		t.Errorf("public key: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Dir(key)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("key directory mode = %v, %v, want 0700", fi.Mode().Perm(), err)
		}
	}
}

// TestSignExistingKey checks that an existing key is signed as it is, through
// its .pub file alone.
func TestSignExistingKey(t *testing.T) {
	t.Parallel()
	ca := &fakeCA{signer: newCA(t)}
	key := filepath.Join(t.TempDir(), "management")
	pair, err := keys.NewEd25519("")
	if err != nil {
		t.Fatalf("NewEd25519() error = %v", err)
	}
	// The private key is not a key at all, which proves it is never read.
	writeFile(t, key, "not a key")
	writeFile(t, key+".pub", string(pair.Public))

	res, err := Sign(t.Context(), ca, request(key, ca))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if res.NewKey {
		t.Error("Sign().NewKey = true, want the existing key used")
	}
	if got, _ := os.ReadFile(key); string(got) != "not a key" {
		t.Errorf("key = %q, want it untouched", got)
	}
	pub, _ := keys.ParsePublicKey(pair.Public)
	if !bytes.Equal(res.Cert.Key.Marshal(), pub.Marshal()) {
		t.Error("certificate is not for the existing key")
	}
}

// TestSignFails checks that every failure leaves the key directory as it was.
func TestSignFails(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		ca       func(*testing.T, *fakeCA)
		existing bool
		noPub    bool
		wantErr  error
	}{
		{name: "refused", ca: func(_ *testing.T, f *fakeCA) { f.refuse = true }, wantErr: errRefused},
		{name: "refused for an existing key", ca: func(_ *testing.T, f *fakeCA) { f.refuse = true }, existing: true,
			wantErr: errRefused},
		{name: "signed by another CA", ca: func(t *testing.T, f *fakeCA) { f.other = newCA(t) }},
		{name: "host certificate", ca: func(_ *testing.T, f *fakeCA) { f.certType = ssh.HostCert }},
		{name: "key without its .pub", existing: true, noPub: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ca := &fakeCA{signer: newCA(t)}
			if tc.ca != nil {
				tc.ca(t, ca)
			}
			dir := t.TempDir()
			key := filepath.Join(dir, "management")
			want := map[string]string{}
			if tc.existing {
				pair, err := keys.NewEd25519("")
				if err != nil {
					t.Fatalf("NewEd25519() error = %v", err)
				}
				want[key] = string(pair.Private)
				if !tc.noPub {
					want[key+".pub"] = string(pair.Public)
				}
				want[key+"-cert.pub"] = "old certificate"
				for path, data := range want {
					writeFile(t, path, data)
				}
			}

			_, err := Sign(t.Context(), ca, request(key, ca))
			if err == nil {
				t.Fatal("Sign() error = nil, want a failure")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("Sign() error = %v, want %v", err, tc.wantErr)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != len(want) {
				t.Errorf("directory holds %d files, want %d", len(entries), len(want))
			}
			for path, data := range want {
				if got, _ := os.ReadFile(path); string(got) != data {
					t.Errorf("%s changed", filepath.Base(path))
				}
			}
		})
	}
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
