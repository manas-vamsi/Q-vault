// Package seal fingerprints files, batches them into a Merkle tree, signs the
// root with ML-DSA-87 + SLH-DSA, and writes one self-contained proof per file.
package seal

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/manas-vamsi/Q-vault/internal/merkle"
)

const (
	// Context is bound into both signatures so they can't be reused elsewhere.
	Context     = "qvault-seal/v1"
	proofFormat = "qvault-proof/v1"
	ProofExt    = ".qvproof"
)

// Seal is the signed statement over one batch.
// ponytail: SealedAt is the sealer's own clock; RFC 3161 TSA comes later.
type Seal struct {
	Root      []byte `json:"root"`
	Leaves    int    `json:"leaves"`
	SealedAt  string `json:"sealed_at"`
	SLHParam  string `json:"slhdsa_param"`
	MLDSA87   []byte `json:"mldsa87_sig"`
	SLHDSASig []byte `json:"slhdsa_sig"`
}

// Proof lets anyone check one file against a seal, offline.
// ponytail: JSON for the MVP; RFC 4998 (ASN.1) encoding is a later step.
type Proof struct {
	Format string        `json:"format"`
	File   string        `json:"file"`
	SHA384 []byte        `json:"sha384"`
	Path   []merkle.Step `json:"path"`
	Seal   Seal          `json:"seal"`
}

func (s *Seal) statement() []byte {
	return []byte(fmt.Sprintf("%s\n%x\n%d\n%s\n", Context, s.Root, s.Leaves, s.SealedAt))
}

// SealDigests builds the tree over digests and signs its root.
func SealDigests(k *PrivateKey, digests [][]byte, now time.Time) (Seal, [][]merkle.Step, error) {
	root, paths, err := merkle.Build(digests)
	if err != nil {
		return Seal{}, nil, err
	}
	s := Seal{Root: root, Leaves: len(digests), SealedAt: now.UTC().Format(time.RFC3339), SLHParam: k.slh.ID.String()}
	msg := s.statement()
	if s.MLDSA87, err = k.mldsa.Sign(rand.Reader, msg, &mldsa.Options{Context: Context}); err != nil {
		return Seal{}, nil, fmt.Errorf("ML-DSA sign: %w", err)
	}
	if s.SLHDSASig, err = slhdsa.SignRandomized(&k.slh, rand.Reader, slhdsa.NewMessage(msg), []byte(Context)); err != nil {
		return Seal{}, nil, fmt.Errorf("SLH-DSA sign: %w", err)
	}
	return s, paths, nil
}

// SealDir seals every regular file under dir (skipping outDir) and writes
// proofs to outDir/<relative path>.<root prefix>.qvproof. Returns the count.
func SealDir(k *PrivateKey, dir, outDir string) (int, error) {
	files, err := listFiles(dir, outDir)
	if err != nil {
		return 0, err
	}
	if len(files) == 0 {
		return 0, fmt.Errorf("no files to seal in %s", dir)
	}
	digests := make([][]byte, len(files))
	for i, rel := range files {
		if digests[i], err = hashFile(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			return 0, err
		}
	}
	s, paths, err := SealDigests(k, digests, time.Now())
	if err != nil {
		return 0, err
	}
	// Batch id covers root and time, so re-sealing an unchanged folder later
	// writes new proofs instead of colliding with the old ones.
	stmt := sha512.Sum384(s.statement())
	batch := hex.EncodeToString(stmt[:])[:16]
	for i, rel := range files {
		p := Proof{Format: proofFormat, File: rel, SHA384: digests[i], Path: paths[i], Seal: s}
		out := filepath.Join(outDir, filepath.FromSlash(rel)+"."+batch+ProofExt)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return i, fmt.Errorf("create proof dir: %w", err)
		}
		if err := writeNew(out, 0o644, p); err != nil {
			return i, err
		}
	}
	return len(files), nil
}

// VerifyFile checks a file against its proof and the sealer's public key.
// It returns the seal only if the file is unchanged and both signatures hold.
func VerifyFile(pub *PublicKey, filePath, proofPath string) (*Seal, error) {
	b, err := os.ReadFile(proofPath)
	if err != nil {
		return nil, fmt.Errorf("read proof: %w", err)
	}
	var p Proof
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("parse proof: %w", err)
	}
	if p.Format != proofFormat {
		return nil, fmt.Errorf("unknown proof format %q", p.Format)
	}
	d, err := hashFile(filePath)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(d, p.SHA384) {
		return nil, errors.New("file has changed since it was sealed")
	}
	if !bytes.Equal(merkle.RootFromProof(d, p.Path), p.Seal.Root) {
		return nil, errors.New("proof path does not lead to the sealed root")
	}
	if err := verifySeal(pub, &p.Seal); err != nil {
		return nil, err
	}
	return &p.Seal, nil
}

func verifySeal(pub *PublicKey, s *Seal) error {
	if s.SLHParam != pub.slh.ID.String() {
		return fmt.Errorf("seal uses %s, public key is %s", s.SLHParam, pub.slh.ID)
	}
	msg := s.statement()
	if err := mldsa.Verify(pub.mldsa, msg, s.MLDSA87, &mldsa.Options{Context: Context}); err != nil {
		return fmt.Errorf("ML-DSA signature invalid: %w", err)
	}
	if !slhdsa.Verify(&pub.slh, slhdsa.NewMessage(msg), s.SLHDSASig, []byte(Context)) {
		return errors.New("SLH-DSA signature invalid")
	}
	return nil
}

// listFiles returns regular files under dir (sorted, slash-separated),
// skipping outDir. os.SameFile keeps the check correct on case-insensitive
// file systems.
func listFiles(dir, outDir string) ([]string, error) {
	outInfo, err := os.Stat(outDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("check %s: %w", outDir, err)
	}
	if outInfo != nil {
		if dirInfo, err := os.Stat(dir); err == nil && os.SameFile(dirInfo, outInfo) {
			return nil, errors.New("proof folder must be different from the folder being sealed")
		}
	}
	var files []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if outInfo == nil {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if os.SameFile(info, outInfo) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", dir, err)
	}
	sort.Strings(files)
	return files, nil
}

func hashFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	h := sha512.New384()
	if _, err := io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("hash %s: %w", path, err)
	}
	return h.Sum(nil), nil
}
