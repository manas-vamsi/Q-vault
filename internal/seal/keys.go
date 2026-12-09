package seal

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
	privFormat = "qvault-key/v1"
	// RemotePrivFormat marks a private key file whose ML-DSA-87 half is in
	// a KMS or HSM.
	RemotePrivFormat = "qvault-kms-key/v1"
	pubFormat        = "qvault-pub/v1"
	PrivKeyFile      = "qvault.key"
	PubKeyFile       = "qvault.pub"
)

// PrivateKey is the hybrid sealing key: ML-DSA-87 and SLH-DSA together.
// Each half is either local (mldsa, slh) or held in a KMS or HSM (remote
// named by ref, slhRemote named by slhRef); mldsaPub and slhPub are the
// public halves in every case.
type PrivateKey struct {
	mldsa     *mldsa.PrivateKey
	mldsaPub  *mldsa.PublicKey
	remote    Remote // a MuSigner or ContextSigner
	ref       RemoteKey
	slh       slhdsa.PrivateKey
	slhPub    slhdsa.PublicKey
	slhRemote MessageSigner
	slhRef    RemoteKey
}

// SLHDSARemote reports where the SLH-DSA half lives, if not in the key file.
func (k *PrivateKey) SLHDSARemote() (RemoteKey, bool) { return k.slhRef, k.slhRemote != nil }

// Remote reports where the ML-DSA-87 half lives, if not in the key file.
func (k *PrivateKey) Remote() (RemoteKey, bool) { return k.ref, k.remote != nil }

// PublicKey verifies seals made by the matching PrivateKey.
type PublicKey struct {
	mldsa *mldsa.PublicKey
	slh   slhdsa.PublicKey
}

// KeyID names a whole sealing key for people to compare by phone or in
// person: 16 bytes of SHA-256 over a label and BOTH public halves, so a
// qvault.pub with either half swapped shows a different ID. (AuthorID
// covers only the ML-DSA-87 half and stays inside locked files.)
func (k *PublicKey) KeyID() string {
	slh, err := k.slh.MarshalBinary()
	if err != nil {
		panic("seal: SLH-DSA public key does not encode: " + err.Error()) // keys built by this package always encode
	}
	h := sha256.New()
	for _, part := range [][]byte{[]byte("qvault-key-id/v1"), k.mldsa.Bytes(), []byte(k.slh.ID.String()), slh} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

type keyFile struct {
	Format   string `json:"format"`
	MLDSA87  []byte `json:"mldsa87"`
	SLHParam string `json:"slhdsa_param"`
	SLHDSA   []byte `json:"slhdsa"`
}

// remoteKeyFile is the private key file of a key whose ML-DSA-87 half is in
// a KMS or HSM: a reference to it, its pinned public key, and the local
// SLH-DSA private key.
//
// When the SLH-DSA half is in a KMS too, SLHDSARemote names it and
// SLHDSAPub pins its public key; SLHDSA is then empty.
type remoteKeyFile struct {
	Format string `json:"format"`
	RemoteKey
	MLDSA87Pub   []byte     `json:"mldsa87_pub"`
	SLHParam     string     `json:"slhdsa_param"`
	SLHDSA       []byte     `json:"slhdsa,omitempty"`
	SLHDSARemote *RemoteKey `json:"slhdsa_remote,omitempty"`
	SLHDSAPub    []byte     `json:"slhdsa_pub,omitempty"`
}

// HoldsNoSecret reports whether b is a private key file whose two halves
// both live in a KMS or HSM: it only names them, so it needs no passphrase.
func HoldsNoSecret(b []byte) bool {
	var kf remoteKeyFile
	return json.Unmarshal(b, &kf) == nil && kf.Format == RemotePrivFormat && kf.SLHDSARemote != nil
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
	return &PrivateKey{mldsa: m, mldsaPub: m.PublicKey(), slh: s, slhPub: s.PublicKey()}, nil
}

// Public returns the matching public key.
func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{mldsa: k.mldsaPub, slh: k.slhPub}
}

// WriteKeyPair saves a new key pair into dir with an unprotected private
// key file. It never overwrites existing keys: losing a sealing key would
// orphan every proof made with it.
func WriteKeyPair(dir string, k *PrivateKey) error { return WriteKeyPairProtected(dir, k, nil) }

// WriteKeyPairProtected is WriteKeyPair with the private key file encrypted
// under pass (see package keyfile); a nil pass leaves it unprotected.
func WriteKeyPairProtected(dir string, k *PrivateKey, pass []byte) error {
	var slhPriv []byte
	if k.slhRemote == nil {
		var err error
		if slhPriv, err = k.slh.MarshalBinary(); err != nil {
			return fmt.Errorf("encode SLH-DSA private key: %w", err)
		}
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
	var priv any
	switch {
	case k.slhRemote != nil:
		ref := k.slhRef
		priv = remoteKeyFile{Format: RemotePrivFormat, RemoteKey: k.ref, MLDSA87Pub: k.mldsaPub.Bytes(), SLHParam: k.slhPub.ID.String(), SLHDSARemote: &ref, SLHDSAPub: slhPub}
	case k.remote != nil:
		priv = remoteKeyFile{Format: RemotePrivFormat, RemoteKey: k.ref, MLDSA87Pub: k.mldsaPub.Bytes(), SLHParam: k.slhPub.ID.String(), SLHDSA: slhPriv}
	default:
		priv = keyFile{Format: privFormat, MLDSA87: k.mldsa.Bytes(), SLHParam: k.slhPub.ID.String(), SLHDSA: slhPriv}
	}
	privJSON, err := json.MarshalIndent(priv, "", "  ")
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
// A key whose ML-DSA-87 half is in a KMS or HSM needs LoadPrivateKeyWith.
func LoadPrivateKeyWithPassphrase(path string, pass []byte) (*PrivateKey, error) {
	return LoadPrivateKeyWith(context.Background(), path, pass, nil)
}

// LoadPrivateKeyWith reads a private key file, protected or not. If the
// key's ML-DSA-87 half is held in a KMS or HSM, connect opens it, and one
// check signature proves it is still the key this file was made for.
func LoadPrivateKeyWith(ctx context.Context, path string, pass []byte, connect Connector) (*PrivateKey, error) {
	b, err := keyfile.ReadPrivate(path, pass)
	if err != nil {
		return nil, err
	}
	var head struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(b, &head) == nil && head.Format == RemotePrivFormat {
		k, err := loadRemoteKey(ctx, b, connect)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", path, err)
		}
		return k, nil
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
	return &PrivateKey{mldsa: m, mldsaPub: m.PublicKey(), slh: s, slhPub: s.PublicKey()}, nil
}

func loadRemoteKey(ctx context.Context, b []byte, connect Connector) (*PrivateKey, error) {
	var kf remoteKeyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return nil, fmt.Errorf("not a Q-Vault key file: %w", err)
	}
	if connect == nil {
		return nil, fmt.Errorf("its ML-DSA-87 half is held by %s (%s), which this command can't reach", kf.Provider, kf.KeyID)
	}
	signer, err := connect(ctx, kf.RemoteKey)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", kf.Provider, err)
	}
	if kf.SLHDSARemote != nil {
		slhSigner, err := connect(ctx, *kf.SLHDSARemote)
		if err != nil {
			return nil, fmt.Errorf("connect to %s: %w", kf.SLHDSARemote.Provider, err)
		}
		ms, ok := slhSigner.(MessageSigner)
		if !ok {
			return nil, fmt.Errorf("key provider %s cannot hold SLH-DSA keys", kf.SLHDSARemote.Provider)
		}
		return NewRemoteKeySLHDSA(ctx, kf.RemoteKey, kf.MLDSA87Pub, signer, *kf.SLHDSARemote, kf.SLHDSAPub, ms)
	}
	id, err := slhdsa.IDByName(kf.SLHParam)
	if err != nil {
		return nil, err
	}
	s := slhdsa.PrivateKey{ID: id}
	if err := s.UnmarshalBinary(kf.SLHDSA); err != nil {
		return nil, fmt.Errorf("decode SLH-DSA private key: %w", err)
	}
	k, err := remoteKey(ctx, kf.RemoteKey, kf.MLDSA87Pub, signer)
	if err != nil {
		return nil, err
	}
	k.slh, k.slhPub = s, s.PublicKey()
	return k, nil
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
