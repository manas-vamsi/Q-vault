package seal

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// Algorithm names recorded in evidence. Both signatures must verify (hybrid AND).
const (
	AlgMLDSA  = "ML-DSA-87"
	AlgSLHDSA = "SLH-DSA-SHA2-256s"
)

// ponytail: one fixed parameter set for the MVP; the names are written into
// every statement, so adding a configurable set later doesn't break old evidence.
var slhID = slhdsa.SHA2_256s

// Keys holds the hybrid signing key pair. Private halves are nil for verify-only use.
type Keys struct {
	MLDSAPub   *mldsa87.PublicKey
	MLDSAPriv  *mldsa87.PrivateKey
	SLHDSAPub  slhdsa.PublicKey
	SLHDSAPriv *slhdsa.PrivateKey
}

type pubFile struct {
	MLDSA  []byte `json:"ml_dsa_87"`
	SLHDSA []byte `json:"slh_dsa_sha2_256s"`
}

type privFile struct {
	MLDSASeed []byte `json:"ml_dsa_87_seed"`
	SLHDSA    []byte `json:"slh_dsa_sha2_256s"`
}

// GenerateKeys creates a fresh hybrid key pair.
func GenerateKeys() (*Keys, error) {
	mPub, mPriv, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA keygen: %w", err)
	}
	sPub, sPriv, err := slhdsa.GenerateKey(rand.Reader, slhID)
	if err != nil {
		return nil, fmt.Errorf("SLH-DSA keygen: %w", err)
	}
	return &Keys{MLDSAPub: mPub, MLDSAPriv: mPriv, SLHDSAPub: sPub, SLHDSAPriv: &sPriv}, nil
}

func (k *Keys) pubBytes() (pubFile, error) {
	m, err := k.MLDSAPub.MarshalBinary()
	if err != nil {
		return pubFile{}, err
	}
	s, err := k.SLHDSAPub.MarshalBinary()
	if err != nil {
		return pubFile{}, err
	}
	return pubFile{MLDSA: m, SLHDSA: s}, nil
}

// KeyID is a short fingerprint of both public keys, shown to users and
// written into every statement so evidence names the key that sealed it.
func (k *Keys) KeyID() (string, error) {
	p, err := k.pubBytes()
	if err != nil {
		return "", err
	}
	h := sha512.New384()
	h.Write(p.MLDSA)
	h.Write(p.SLHDSA)
	return hex.EncodeToString(h.Sum(nil)[:16]), nil
}

// Save writes the public key (shareable) and private key (owner-only) files.
func (k *Keys) Save(pubPath, privPath string) error {
	p, err := k.pubBytes()
	if err != nil {
		return err
	}
	s, err := k.SLHDSAPriv.MarshalBinary()
	if err != nil {
		return err
	}
	// Check both paths first so a refusal never leaves a half-written pair.
	for _, path := range []string{pubPath, privPath} {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite a key", path)
		}
	}
	if err := writeJSON(privPath, privFile{MLDSASeed: k.MLDSAPriv.Seed(), SLHDSA: s}, 0o600); err != nil {
		return err
	}
	if err := writeJSON(pubPath, p, 0o644); err != nil {
		os.Remove(privPath)
		return err
	}
	return nil
}

func writeJSON(path string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	// O_EXCL: never overwrite an existing key file. Replacing a sealing key
	// must be a deliberate step, not a side effect of re-running keygen.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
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

// LoadPublic reads a public key file for verification.
func LoadPublic(path string) (*Keys, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParsePublic(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// ParsePublic parses public key file contents (used by the browser verifier).
func ParsePublic(b []byte) (*Keys, error) {
	var p pubFile
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("not a Q-Vault public key: %w", err)
	}
	k := &Keys{MLDSAPub: new(mldsa87.PublicKey), SLHDSAPub: slhdsa.PublicKey{ID: slhID}}
	if err := k.MLDSAPub.UnmarshalBinary(p.MLDSA); err != nil {
		return nil, fmt.Errorf("bad ML-DSA public key: %w", err)
	}
	if err := k.SLHDSAPub.UnmarshalBinary(p.SLHDSA); err != nil {
		return nil, fmt.Errorf("bad SLH-DSA public key: %w", err)
	}
	return k, nil
}

// LoadPrivate reads a private key file for sealing.
func LoadPrivate(path string) (*Keys, error) {
	var p privFile
	if err := readJSON(path, &p); err != nil {
		return nil, err
	}
	if len(p.MLDSASeed) != mldsa87.SeedSize {
		return nil, fmt.Errorf("%s: bad ML-DSA seed length %d", path, len(p.MLDSASeed))
	}
	var seed [mldsa87.SeedSize]byte
	copy(seed[:], p.MLDSASeed)
	mPub, mPriv := mldsa87.NewKeyFromSeed(&seed)
	sPriv := slhdsa.PrivateKey{ID: slhID}
	if err := sPriv.UnmarshalBinary(p.SLHDSA); err != nil {
		return nil, fmt.Errorf("%s: bad SLH-DSA private key: %w", path, err)
	}
	return &Keys{MLDSAPub: mPub, MLDSAPriv: mPriv, SLHDSAPub: sPriv.PublicKey(), SLHDSAPriv: &sPriv}, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
