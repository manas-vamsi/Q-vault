package lock

import (
	"bytes"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/manas-vamsi/Q-vault/internal/keyfile"
)

const (
	PrivKeyFile = "lock.key"
	PubKeyFile  = "lock.pub"
	privFormat  = "qvault-lock-key/v1"
	pubFormat   = "qvault-lock-pub/v1"
	kemName     = "MLKEM1024-P384"

	// RemotePrivFormat marks a lock.key whose private halves live in a
	// KMS or HSM: the file says where they are and holds no secret.
	RemotePrivFormat = "qvault-lock-remote-key/v1"
)

// RemoteKey says where a Lock key's two private halves live, with their
// public halves, so files can be opened without looking keys up again.
type RemoteKey struct {
	Provider string `json:"provider"`
	MLKEMKey string `json:"mlkem_key"` // the ML-KEM-1024 half
	ECDHKey  string `json:"ecdh_key"`  // the P-384 half
	MLKEMPub []byte `json:"mlkem_pub"`
	ECDHPub  []byte `json:"ecdh_pub"`
}

type remoteFile struct {
	Format string    `json:"format"`
	KEM    string    `json:"kem"`
	KeyID  string    `json:"key_id"`
	Remote RemoteKey `json:"remote"`
}

// Connector opens a remote key's private halves (in a KMS or HSM).
type Connector func(RemoteKey) (hpke.PrivateKey, error)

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

// WriteKeyPair saves lock.key (secret, unprotected) and lock.pub (share
// freely) in dir. It never overwrites existing keys: losing a Lock key loses
// every file locked only to it.
func WriteKeyPair(dir string, k hpke.PrivateKey) error { return WriteKeyPairProtected(dir, k, nil) }

// WriteKeyPairProtected is WriteKeyPair with lock.key encrypted under pass
// (see package keyfile); a nil pass leaves it unprotected.
func WriteKeyPairProtected(dir string, k hpke.PrivateKey, pass []byte) error {
	kb, err := k.Bytes()
	if err != nil {
		return fmt.Errorf("encode lock key: %w", err)
	}
	id := KeyID(k.PublicKey())
	privJSON, err := json.MarshalIndent(keyFile{Format: privFormat, KEM: kemName, KeyID: id, Key: kb}, "", "  ")
	if err != nil {
		return err
	}
	privBytes, err := keyfile.Protect(privJSON, pass)
	if err != nil {
		return err
	}
	return writePair(dir, privBytes, k.PublicKey())
}

// WriteRemoteKeyPair saves lock.key, which names the KMS or HSM keys that
// hold k's private halves, and lock.pub. k must be the key r opens to.
func WriteRemoteKeyPair(dir string, k hpke.PrivateKey, r RemoteKey) error {
	id := KeyID(k.PublicKey())
	if want := append(append([]byte{}, r.MLKEMPub...), r.ECDHPub...); !bytes.Equal(want, k.PublicKey().Bytes()) {
		return fmt.Errorf("internal error: remote key halves do not match the key")
	}
	privJSON, err := json.MarshalIndent(remoteFile{Format: RemotePrivFormat, KEM: kemName, KeyID: id, Remote: r}, "", "  ")
	if err != nil {
		return err
	}
	return writePair(dir, privJSON, k.PublicKey())
}

// writePair writes lock.key and lock.pub, never overwriting either.
func writePair(dir string, privBytes []byte, pk hpke.PublicKey) error {
	priv, pub := filepath.Join(dir, PrivKeyFile), filepath.Join(dir, PubKeyFile)
	for _, p := range []string{priv, pub} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%s already exists, refusing to overwrite", p)
		}
	}
	if err := writeNewBytes(priv, 0o600, privBytes); err != nil {
		return err
	}
	if err := writeNew(pub, 0o644, keyFile{Format: pubFormat, KEM: kemName, KeyID: KeyID(pk), Key: pk.Bytes()}); err != nil {
		os.Remove(priv) // never used, so removing it loses nothing
		return err
	}
	return nil
}

// LoadPrivateKeyWith reads a lock.key of either kind: a local key
// (protected with pass, or not) or one whose halves live in a KMS or HSM,
// opened with connect. The opened key must match the file's key ID.
func LoadPrivateKeyWith(path string, pass []byte, connect Connector) (hpke.PrivateKey, error) {
	b, err := keyfile.ReadPrivate(path, pass)
	if err != nil {
		return nil, err
	}
	var head struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(b, &head) != nil || head.Format != RemotePrivFormat {
		return LoadPrivateKeyWithPassphrase(path, pass)
	}
	var rf remoteFile
	if err := json.Unmarshal(b, &rf); err != nil || rf.KEM != kemName {
		return nil, fmt.Errorf("%s: not a Q-Vault remote Lock key", path)
	}
	if connect == nil {
		return nil, fmt.Errorf("%s: key lives in %q, which this program cannot reach", path, rf.Remote.Provider)
	}
	k, err := connect(rf.Remote)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if KeyID(k.PublicKey()) != rf.KeyID {
		return nil, fmt.Errorf("%s: the %s keys do not match this file's key ID", path, rf.Remote.Provider)
	}
	return k, nil
}

// IsRemoteKeyFile reports whether b is a lock.key that holds no secret.
func IsRemoteKeyFile(b []byte) bool {
	var head struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(b, &head) == nil && head.Format == RemotePrivFormat
}

// LoadPrivateKey reads an unprotected lock.key file. A protected one
// returns an error wrapping keyfile.ErrPassphraseNeeded.
func LoadPrivateKey(path string) (hpke.PrivateKey, error) {
	return LoadPrivateKeyWithPassphrase(path, nil)
}

// LoadPrivateKeyWithPassphrase reads a lock.key file, protected or not.
func LoadPrivateKeyWithPassphrase(path string, pass []byte) (hpke.PrivateKey, error) {
	b, err := keyfile.ReadPrivate(path, pass)
	if err != nil {
		return nil, err
	}
	kf, err := parseKey(b, path, privFormat)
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
	b, err := os.ReadFile(path)
	if err != nil {
		return keyFile{}, fmt.Errorf("read %s: %w", path, err)
	}
	return parseKey(b, path, format)
}

func parseKey(b []byte, path, format string) (keyFile, error) {
	var kf keyFile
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
	return writeNewBytes(path, perm, b)
}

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
		os.Remove(path)
		return fmt.Errorf("write %s: %w", path, werr)
	}
	return nil
}

// SelfTest locks a short message to k's public key and opens it with k,
// proving that k (for example a key in a KMS) can open files locked to it.
func SelfTest(k hpke.PrivateKey) error {
	msg := []byte("qvault lock self-test")
	var locked, out bytes.Buffer
	if err := Encrypt(&locked, bytes.NewReader(msg), []hpke.PublicKey{k.PublicKey()}, "self-test", nil); err != nil {
		return err
	}
	if _, err := Decrypt(&out, &locked, k, nil); err != nil {
		return err
	}
	if !bytes.Equal(out.Bytes(), msg) {
		return fmt.Errorf("self-test message came back different")
	}
	return nil
}
