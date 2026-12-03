// Package signer signs one SSH key with a Vault SSH CA and writes the
// certificate beside it, making the key pair first when there is none.
package signer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/thomaslaurenson/cash/internal/keys"
	"github.com/thomaslaurenson/cash/internal/vault"
)

// CA signs user keys. A *vault.Client is one.
type CA interface {
	Sign(ctx context.Context, mount, role string, r vault.SignRequest) (string, error)
}

var _ CA = (*vault.Client)(nil)

// Request is one key to sign.
type Request struct {
	// Key is the private key's path. Its public key is read from beside it.
	// When there is no private key there, a new ed25519 pair is made for the
	// sign, and written there only once it is signed.
	Key string

	// Mount and Role name the SSH CA and the role it signs with.
	Mount string
	Role  string

	// CAKey is the CA's public key, which the certificate must be signed
	// with. Nil skips the check.
	CAKey ssh.PublicKey

	// Principals and TTL are what vault.SignRequest asks for.
	Principals []string
	TTL        time.Duration
}

// Result is a signed key.
type Result struct {
	// Key is the private key's path, and Certificate where its certificate
	// was written.
	Key         string
	Certificate string

	// Cert is the certificate itself.
	Cert *ssh.Certificate

	// NewKey reports whether the key pair was made for this sign.
	NewKey bool
}

// Sign signs the key r names and writes its certificate beside it.
//
// Nothing on disk changes unless the sign succeeds and the certificate is the
// one asked for, so a refused or failed sign leaves any earlier certificate in
// place, still valid. A new key pair is written along with its certificate,
// never on its own.
func Sign(ctx context.Context, ca CA, r Request) (*Result, error) {
	pub, pair, err := publicKey(r.Key)
	if err != nil {
		return nil, err
	}
	signed, err := ca.Sign(ctx, r.Mount, r.Role, vault.SignRequest{
		PublicKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Principals: r.Principals,
		TTL:        r.TTL,
	})
	if err != nil {
		return nil, err
	}
	cert, err := keys.ParseCertificate([]byte(signed))
	if err != nil {
		return nil, fmt.Errorf("read the certificate %q returned: %w", r.Mount, err)
	}
	if err := check(cert, pub, r.CAKey); err != nil {
		return nil, fmt.Errorf("certificate from %q: %w", r.Mount, err)
	}

	var files []keys.File
	if pair != nil {
		if err := os.MkdirAll(filepath.Dir(r.Key), 0o700); err != nil {
			return nil, fmt.Errorf("make the key directory: %w", err)
		}
		files = append(files,
			keys.File{Path: r.Key, Data: pair.Private},
			keys.File{Path: keys.PublicPath(r.Key), Data: pair.Public},
		)
	}
	certPath := keys.CertificatePath(r.Key)
	files = append(files, keys.File{Path: certPath, Data: []byte(strings.TrimSpace(signed) + "\n")})
	if err := keys.WriteFiles(files...); err != nil {
		return nil, err
	}
	return &Result{Key: r.Key, Certificate: certPath, Cert: cert, NewKey: pair != nil}, nil
}

// publicKey returns the public key to sign for the private key at key. When
// there is no private key, it makes a new pair and returns that too, for the
// caller to write once the sign succeeds.
//
// Only the .pub file is read, never the private key, so a key protected by a
// passphrase or held on a hardware token signs without being unlocked.
func publicKey(key string) (ssh.PublicKey, *keys.Pair, error) {
	_, err := os.Stat(key)
	if errors.Is(err, fs.ErrNotExist) {
		pair, err := keys.NewEd25519(filepath.Base(key))
		if err != nil {
			return nil, nil, err
		}
		pub, err := keys.ParsePublicKey(pair.Public)
		return pub, pair, err
	}
	if err != nil {
		return nil, nil, err
	}

	path := keys.PublicPath(key)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("key %q has no public key beside it at %q", key, path)
	}
	if err != nil {
		return nil, nil, err
	}
	pub, err := keys.ParsePublicKey(data)
	if err != nil {
		return nil, nil, fmt.Errorf("read %q: %w", path, err)
	}
	return pub, nil, nil
}

// check confirms that cert is a user certificate for pub, signed by caKey when
// that is known. Vault signs what it is sent, so a mismatch means the answer
// came from somewhere else, or the CA's key changed between being read and
// signing.
func check(cert *ssh.Certificate, pub, caKey ssh.PublicKey) error {
	if cert.CertType != ssh.UserCert {
		return errors.New("not a user certificate")
	}
	if !bytes.Equal(cert.Key.Marshal(), pub.Marshal()) {
		return errors.New("issued for a different key")
	}
	if caKey != nil && !bytes.Equal(cert.SignatureKey.Marshal(), caKey.Marshal()) {
		return fmt.Errorf("signed by %s, not the CA's key %s",
			ssh.FingerprintSHA256(cert.SignatureKey), ssh.FingerprintSHA256(caKey))
	}
	return nil
}
