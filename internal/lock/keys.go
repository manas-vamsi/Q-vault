package lock

import (
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	PrivKeyFile = "lock.key"
	PubKeyFile  = "lock.pub"
	privFormat  = "qvault-lock-key/v1"
	pubFormat   = "qvault-lock-pub/v1"
	kemName     = "MLKEM1024-P384"
)

type keyFile struct {
	Format string `json:"format"`
	KEM    string `json:"kem"`
	KeyID  string `json:"key_id"`
	Key    []byte `json:"key"`
}

// GenerateKey creates a new Lock key pair.
func GenerateKey() (hpke.PrivateKey, error) {
	return kem.GenerateKey()
}

// WriteKeyPair saves lock.key (secret) and lock.pub (share freely) in dir.
// It never overwrites existing keys: losing a Lock key loses every file
// locked only to it.
func WriteKeyPair(dir string, k hpke.PrivateKey) error {
	priv, pub := filepath.Join(dir, PrivKeyFile), filepath.Join(dir, PubKeyFile)
	for _, p := range []string{priv, pub} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%s already exists, refusing to overwrite", p)
		}
	}
	kb, err := k.Bytes()
	if err != nil {
		return fmt.Errorf("encode lock key: %w", err)
	}
	id := KeyID(k.PublicKey())
	// ponytail: private key stored unencrypted (0600, ignored on Windows); HSM/KMS before production.
	if err := writeNew(priv, 0o600, keyFile{Format: privFormat, KEM: kemName, KeyID: id, Key: kb}); err != nil {
		return err
	}
	if err := writeNew(pub, 0o644, keyFile{Format: pubFormat, KEM: kemName, KeyID: id, Key: k.PublicKey().Bytes()}); err != nil {
		os.Remove(priv) // never used, so removing it loses nothing
		return err
	}
	return nil
}

// LoadPrivateKey reads a lock.key file.
func LoadPrivateKey(path string) (hpke.PrivateKey, error) {
	kf, err := readKey(path, privFormat)
	if err != nil {
		return nil, err
	}
	k, err := kem.NewPrivateKey(kf.Key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// LoadPublicKey reads a lock.pub file.
func LoadPublicKey(path string) (hpke.PublicKey, error) {
	kf, err := readKey(path, pubFormat)
	if err != nil {
		return nil, err
	}
	k, err := kem.NewPublicKey(kf.Key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if KeyID(k) != kf.KeyID {
		return nil, fmt.Errorf("%s: key ID does not match the key", path)
	}
	return k, nil
}

func readKey(path, format string) (keyFile, error) {
	var kf keyFile
	b, err := os.ReadFile(path)
	if err != nil {
		return kf, fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &kf); err != nil {
		return kf, fmt.Errorf("%s: not a Q-Vault Lock key: %w", path, err)
	}
	if kf.Format != format || kf.KEM != kemName {
		return kf, fmt.Errorf("%s: format %q/%q, want %q/%q", path, kf.Format, kf.KEM, format, kemName)
	}
	return kf, nil
}

func writeNew(path string, perm os.FileMode, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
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
		os.Remove(path)
		return fmt.Errorf("write %s: %w", path, werr)
	}
	return nil
}
