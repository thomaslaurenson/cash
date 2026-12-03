// Package keys makes SSH key pairs, reads the public keys and certificates
// cash signs, and writes them so that only their owner can read them.
package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// Pair is a key pair, encoded the way ssh-keygen writes one.
type Pair struct {
	// Private is the private key in OpenSSH's PEM format, with no passphrase.
	Private []byte

	// Public is the public key as one authorized_keys line.
	Public []byte
}

// NewEd25519 generates an ed25519 key pair, with comment on both halves.
//
// It has no passphrase. The key is useless without a certificate that expires
// within hours, and a passphrase would only add a prompt to every connection.
func NewEd25519(comment string) (*Pair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate an ed25519 key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, fmt.Errorf("encode the private key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("encode the public key: %w", err)
	}
	line := bytes.TrimSuffix(ssh.MarshalAuthorizedKey(sshPub), []byte("\n"))
	if comment != "" {
		line = append(line, ' ')
		line = append(line, comment...)
	}
	return &Pair{
		Private: pem.EncodeToMemory(block),
		Public:  append(line, '\n'),
	}, nil
}

// PublicPath returns where the public key of the private key at key is kept.
func PublicPath(key string) string {
	return key + ".pub"
}

// CertificatePath returns where the certificate for the private key at key is
// kept, which is where OpenSSH looks for one beside every identity file.
func CertificatePath(key string) string {
	return key + "-cert.pub"
}

// ParsePublicKey reads a public key from the first line of an authorized_keys
// file or a .pub file. A certificate is refused: it is what signing produces,
// never what is signed.
func ParsePublicKey(data []byte) (ssh.PublicKey, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, err
	}
	if _, ok := pub.(*ssh.Certificate); ok {
		return nil, errors.New("is a certificate, not a public key")
	}
	return pub, nil
}

// ParseCertificate reads an OpenSSH certificate from a -cert.pub file or from
// what Vault returns when it signs.
func ParseCertificate(data []byte) (*ssh.Certificate, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, err
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("is a public key, not a certificate")
	}
	return cert, nil
}

// File is a file to write and what it holds.
type File struct {
	Path string
	Data []byte
}

// WriteFiles writes files so that only the current user can read them, and so
// that none of them changes unless all of them could be written: each goes to
// a temporary file beside its destination, and only once every one is written
// are they renamed into place, in the order given.
//
// A rename replaces a file whole, so a reader never sees half of one. Renaming
// is the only step that can still fail once every file is written, so a caller
// lists a key before its certificate: a failure partway through then never
// leaves a new certificate beside the old key.
func WriteFiles(files ...File) (err error) {
	temps := make([]string, 0, len(files))
	defer func() {
		if err != nil {
			for _, t := range temps {
				_ = os.Remove(t)
			}
		}
	}()
	for _, f := range files {
		t, err := writeTemp(f)
		if err != nil {
			return err
		}
		temps = append(temps, t)
	}
	for i, f := range files {
		if err := os.Rename(temps[i], f.Path); err != nil {
			return fmt.Errorf("replace %q: %w", f.Path, err)
		}
	}
	return nil
}

// writeTemp writes f's data to a new owner-only file in the directory f.Path
// is in, and returns its path. The permissions are set before anything is
// written, so the data is never readable by anyone else, even briefly.
func writeTemp(f File) (path string, err error) {
	dir, base := filepath.Split(f.Path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("create a file beside %q: %w", f.Path, err)
	}
	path = tmp.Name()
	defer func() {
		if cerr := tmp.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("write %q: %w", path, cerr)
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if err := restrict(path); err != nil {
		return "", fmt.Errorf("restrict %q to its owner: %w", path, err)
	}
	if _, err := tmp.Write(f.Data); err != nil {
		return "", fmt.Errorf("write %q: %w", path, err)
	}
	return path, nil
}
