package seal

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/manas-vamsi/Q-vault/internal/keyfile"
)

// ponytail: SLH-DSA-SHA2-128s keeps each proof ~17 KB; 256s is the
// conservative long-term choice (~45 KB/proof). Decide in an ADR.
const slhParam = slhdsa.SHA2_128s

const (
	privFormat  = "qvault-key/v1"
	pubFormat   = "qvault-pub/v1"
	PrivKeyFile = "qvault.key"
	PubKeyFile  = "qvault.pub"
)

// PrivateKey is the hybrid sealing key: ML-DSA-87 and SLH-DSA together.
type PrivateKey struct {
	mldsa *mldsa.PrivateKey
	slh   slhdsa.PrivateKey
}

// PublicKey verifies seals made by the matching PrivateKey.
type PublicKey struct {
	mldsa *mldsa.PublicKey
	slh   slhdsa.PublicKey
}

type keyFile struct {
	Format   string `json:"format"`
	MLDSA87  []byte `json:"mldsa87"`
	SLHParam string `json:"slhdsa_param"`
	SLHDSA   []byte `json:"slhdsa"`
}

// GenerateKey creates a fresh hybrid key pair.
func GenerateKey() (*PrivateKey, error) {
	m, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA key: %w", err)
	}
	_, s, err := slhdsa.GenerateKey(rand.Reader, slhParam)
	if err != nil {
		return nil, fmt.Errorf("generate SLH-DSA key: %w", err)
	}
	return &PrivateKey{mldsa: m, slh: s}, nil
}

// Public returns the matching public key.
func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{mldsa: k.mldsa.PublicKey(), slh: k.slh.PublicKey()}
}

// WriteKeyPair saves a new key pair into dir with an unprotected private
// key file. It never overwrites existing keys: losing a sealing key would
// orphan every proof made with it.
func WriteKeyPair(dir string, k *PrivateKey) error { return WriteKeyPairProtected(dir, k, nil) }

// WriteKeyPairProtected is WriteKeyPair with the private key file encrypted
// under pass (see package keyfile); a nil pass leaves it unprotected.
func WriteKeyPairProtected(dir string, k *PrivateKey, pass []byte) error {
	slhPriv, err := k.slh.MarshalBinary()
	if err != nil {
		return fmt.Errorf("encode SLH-DSA private key: %w", err)
	}
	pub := k.Public()
	slhPub, err := pub.slh.MarshalBinary()
	if err != nil {
		return fmt.Errorf("encode SLH-DSA public key: %w", err)
	}
	// Check both paths first so a failed run never leaves a half-written pair.
	for _, name := range []string{PrivKeyFile, PubKeyFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("%s already exists, refusing to overwrite", filepath.Join(dir, name))
		}
	}
	privJSON, err := json.MarshalIndent(keyFile{
		Format: privFormat, MLDSA87: k.mldsa.Bytes(), SLHParam: slhParam.String(), SLHDSA: slhPriv,
	}, "", "  ")
	if err != nil {
		return err
	}
	privBytes, err := keyfile.Protect(privJSON, pass)
	if err != nil {
		return err
	}
	if err := writeNewBytes(filepath.Join(dir, PrivKeyFile), 0o600, privBytes); err != nil {
		return err
	}
	err = writeNew(filepath.Join(dir, PubKeyFile), 0o644, keyFile{
		Format: pubFormat, MLDSA87: pub.mldsa.Bytes(), SLHParam: slhParam.String(), SLHDSA: slhPub,
	})
	if err != nil {
		// Don't leave a lone private key that blocks the next keygen. Nothing
		// was ever sealed with it, so removing it loses nothing.
		os.Remove(filepath.Join(dir, PrivKeyFile))
	}
	return err
}

// LoadPrivateKey reads an unprotected private key file. A protected one
// returns an error wrapping keyfile.ErrPassphraseNeeded.
func LoadPrivateKey(path string) (*PrivateKey, error) { return LoadPrivateKeyWithPassphrase(path, nil) }

// LoadPrivateKeyWithPassphrase reads a private key file, protected or not.
func LoadPrivateKeyWithPassphrase(path string, pass []byte) (*PrivateKey, error) {
	b, err := keyfile.ReadPrivate(path, pass)
	if err != nil {
		return nil, err
	}
	kf, id, err := parseKeyFile(b, privFormat)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", path, err)
	}
	m, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), kf.MLDSA87)
	if err != nil {
		return nil, fmt.Errorf("decode ML-DSA private key: %w", err)
	}
	s := slhdsa.PrivateKey{ID: id}
	if err := s.UnmarshalBinary(kf.SLHDSA); err != nil {
		return nil, fmt.Errorf("decode SLH-DSA private key: %w", err)
	}
	return &PrivateKey{mldsa: m, slh: s}, nil
}

// LoadPublicKey reads a public key written by WriteKeyPair.
func LoadPublicKey(path string) (*PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", path, err)
	}
	k, err := ParsePublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", path, err)
	}
	return k, nil
}

// ParsePublicKey decodes the contents of a qvault.pub file.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	kf, id, err := parseKeyFile(b, pubFormat)
	if err != nil {
		return nil, err
	}
	m, err := mldsa.NewPublicKey(mldsa.MLDSA87(), kf.MLDSA87)
	if err != nil {
		return nil, fmt.Errorf("decode ML-DSA public key: %w", err)
	}
	s := slhdsa.PublicKey{ID: id}
	if err := s.UnmarshalBinary(kf.SLHDSA); err != nil {
		return nil, fmt.Errorf("decode SLH-DSA public key: %w", err)
	}
	return &PublicKey{mldsa: m, slh: s}, nil
}

func parseKeyFile(b []byte, format string) (keyFile, slhdsa.ID, error) {
	var kf keyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return kf, 0, fmt.Errorf("not a Q-Vault key file: %w", err)
	}
	if kf.Format != format {
		return kf, 0, fmt.Errorf("key format %q, want %q", kf.Format, format)
	}
	id, err := slhdsa.IDByName(kf.SLHParam)
	if err != nil {
		return kf, 0, err
	}
	return kf, id, nil
}

// writeNew writes v as JSON to a file that must not exist yet.
func writeNew(path string, perm os.FileMode, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeNewBytes(path, perm, b)
}

// writeNewBytes writes b to a file that must not exist yet.
func writeNewBytes(path string, perm os.FileMode, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists, refusing to overwrite", path)
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(path) // don't leave a truncated file that blocks the next run
		return fmt.Errorf("write %s: %w", path, werr)
	}
	return nil
}
