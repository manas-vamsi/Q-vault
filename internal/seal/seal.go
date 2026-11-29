// Package seal fingerprints files, batches them into a Merkle tree, signs the
// root with ML-DSA-87 + SLH-DSA, and writes one self-contained proof per file.
package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/manas-vamsi/Q-vault/internal/merkle"
	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
)

const (
	// Context is bound into both signatures so they can't be reused elsewhere.
	Context     = "qvault-seal/v3"
	proofFormat = "qvault-proof/v4"
	leafDomain  = "qvault-leaf/v3\n"
	ProofExt    = ".qvproof"
)

// Seal is the signed statement over one batch. SealedAt is the sealer's own
// clock; TSAToken (optional) is an RFC 3161 timestamp over SHA-384(Root) from
// an outside Time-Stamp Authority, and its hash is covered by both signatures.
// Seq and Prev chain each batch to the one before it (Prev = previous Hash),
// so a past seal can't be removed or rewritten without breaking the chain.
type Seal struct {
	Seq       uint64 `json:"seq"`
	Prev      []byte `json:"prev,omitempty"`
	Root      []byte `json:"root"`
	Leaves    int    `json:"leaves"`
	SealedAt  string `json:"sealed_at"`
	TSAToken  []byte `json:"rfc3161_token,omitempty"`
	SLHParam  string `json:"slhdsa_param"`
	MLDSA87   []byte `json:"mldsa87_sig"`
	SLHDSASig []byte `json:"slhdsa_sig"`
}

// Stamper gets an RFC 3161 timestamp token over SHA-384(data).
type Stamper interface {
	Stamp(ctx context.Context, data []byte) ([]byte, error)
}

// Options controls optional steps of SealDir. Nil fields are skipped.
type Options struct {
	PDF PDFChecker // check existing PDF signatures first
	TSA Stamper    // add a trusted timestamp
	// ChainFile is the append-only log that links each batch to the previous
	// one. Empty means an unchained seal (Seq 0, no Prev).
	ChainFile string
}

// Proof lets anyone check one file against a seal, offline. Validation (the
// PDF signature check done at sealing time) is bound into the Merkle leaf, so
// it can't be edited afterwards.
// ponytail: JSON for the MVP; RFC 4998 (ASN.1) encoding is a later step.
type Proof struct {
	Format     string           `json:"format"`
	File       string           `json:"file"`
	SHA384     []byte           `json:"sha384"`
	Validation *pdfcheck.Result `json:"validation,omitempty"`
	Path       []merkle.Step    `json:"path"`
	Seal       Seal             `json:"seal"`
}

// PDFChecker validates existing PDF signatures before sealing.
type PDFChecker interface {
	Check(ctx context.Context, paths []string) (map[string]*pdfcheck.Result, error)
}

// Sealed reports one sealed file and its PDF signature evidence (nil if none).
type Sealed struct {
	File       string
	Validation *pdfcheck.Result
}

func (s *Seal) statement() []byte {
	token := "none"
	if len(s.TSAToken) > 0 {
		token = fmt.Sprintf("%x", sha512.Sum384(s.TSAToken))
	}
	prev := "none"
	if len(s.Prev) > 0 {
		prev = fmt.Sprintf("%x", s.Prev)
	}
	return []byte(fmt.Sprintf("%s\n%d\n%s\n%x\n%d\n%s\n%s\n",
		Context, s.Seq, prev, s.Root, s.Leaves, s.SealedAt, token))
}

// Hash identifies a seal; the next seal in the chain stores it as Prev.
func (s *Seal) Hash() []byte {
	h := sha512.Sum384(s.statement())
	return h[:]
}

// leafDigest binds a file's name, hash and validation evidence into one leaf.
// The name is length-prefixed so it can't run into the next field.
func leafDigest(name string, fileSHA []byte, v *pdfcheck.Result) ([]byte, error) {
	vb, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode validation: %w", err)
	}
	h := sha512.New384()
	h.Write([]byte(leafDomain))
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(name))))
	h.Write([]byte(name))
	h.Write(fileSHA)
	h.Write(vb)
	return h.Sum(nil), nil
}

// SealDigests builds the tree over leaf digests, timestamps the root if
// stamper is set, and signs the result as chain entry seq (after prev).
func SealDigests(ctx context.Context, k *PrivateKey, digests [][]byte, now time.Time, stamper Stamper, seq uint64, prev []byte) (Seal, [][]merkle.Step, error) {
	root, paths, err := merkle.Build(digests)
	if err != nil {
		return Seal{}, nil, err
	}
	s := Seal{Seq: seq, Prev: prev, Root: root, Leaves: len(digests), SealedAt: now.UTC().Format(time.RFC3339), SLHParam: k.slh.ID.String()}
	if stamper != nil {
		if s.TSAToken, err = stamper.Stamp(ctx, root); err != nil {
			return Seal{}, nil, fmt.Errorf("trusted timestamp: %w", err)
		}
	}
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
// proofs to outDir/<relative path>.<batch id>.qvproof.
func SealDir(ctx context.Context, k *PrivateKey, dir, outDir string, opts Options) ([]Sealed, error) {
	files, err := listFiles(dir, outDir)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no files to seal in %s", dir)
	}
	checks, err := checkPDFs(ctx, opts.PDF, dir, files)
	if err != nil {
		return nil, err
	}
	// ponytail: a file edited between the PDF check and hashing is not detected; lock or copy files if that matters.
	fileSHA := make([][]byte, len(files))
	leaves := make([][]byte, len(files))
	for i, rel := range files {
		if fileSHA[i], err = hashFile(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			return nil, err
		}
		if leaves[i], err = leafDigest(rel, fileSHA[i], checks[rel]); err != nil {
			return nil, err
		}
	}
	if opts.ChainFile == "" {
		s, paths, err := SealDigests(ctx, k, leaves, time.Now(), opts.TSA, 0, nil)
		if err != nil {
			return nil, err
		}
		return writeProofs(s, paths, files, fileSHA, checks, outDir)
	}
	ch, err := openChain(opts.ChainFile)
	if err != nil {
		return nil, err
	}
	defer ch.close()
	// Never extend a head we didn't sign: a tampered chain file would
	// otherwise silently become the base for new seals.
	if ch.last != nil {
		if err := verifySeal(k.Public(), ch.last); err != nil {
			return nil, fmt.Errorf("chain head (batch #%d) is not a valid seal from this key: %w", ch.last.Seq, err)
		}
	}
	seq, prev := ch.next()
	s, paths, err := SealDigests(ctx, k, leaves, time.Now(), opts.TSA, seq, prev)
	if err != nil {
		return nil, err
	}
	// Record the seal in the chain first: if writing proofs fails later, the
	// chain stays intact and the next batch doesn't reuse this seq.
	if err := ch.append(s); err != nil {
		return nil, err
	}
	return writeProofs(s, paths, files, fileSHA, checks, outDir)
}

func writeProofs(s Seal, paths [][]merkle.Step, files []string, fileSHA [][]byte, checks map[string]*pdfcheck.Result, outDir string) ([]Sealed, error) {
	// Batch id comes from the seal hash, so re-sealing an unchanged folder
	// later writes new proofs instead of colliding with the old ones.
	batch := hex.EncodeToString(s.Hash())[:16]
	sealed := make([]Sealed, len(files))
	for i, rel := range files {
		p := Proof{Format: proofFormat, File: rel, SHA384: fileSHA[i], Validation: checks[rel], Path: paths[i], Seal: s}
		out := filepath.Join(outDir, filepath.FromSlash(rel)+"."+batch+ProofExt)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return nil, fmt.Errorf("create proof dir: %w", err)
		}
		if err := writeNew(out, 0o644, p); err != nil {
			return nil, err
		}
		sealed[i] = Sealed{File: rel, Validation: checks[rel]}
	}
	return sealed, nil
}

// checkPDFs runs the PDF checker on every .pdf file, keyed by relative path.
func checkPDFs(ctx context.Context, pdf PDFChecker, dir string, files []string) (map[string]*pdfcheck.Result, error) {
	if pdf == nil {
		return nil, nil
	}
	relByPath := map[string]string{}
	var paths []string
	for _, rel := range files {
		if strings.EqualFold(path.Ext(rel), ".pdf") {
			p := filepath.Join(dir, filepath.FromSlash(rel))
			relByPath[p] = rel
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}
	res, err := pdf.Check(ctx, paths)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*pdfcheck.Result, len(res))
	for p, rel := range relByPath {
		out[rel] = res[p]
	}
	return out, nil
}

// VerifyFile checks a file against its proof and the sealer's public key.
// It returns the proof only if the file is unchanged and both signatures hold.
// If the seal has a trusted timestamp, it must verify against tsaRoots, and
// its details are returned (nil when the seal has no timestamp).
func VerifyFile(pub *PublicKey, filePath, proofPath string, tsaRoots *x509.CertPool) (*Proof, *tsa.Info, error) {
	p, err := verifyFile(pub, filePath, proofPath)
	if err != nil {
		return nil, nil, err
	}
	info, err := checkTimestamp(&p.Seal, tsaRoots)
	if err != nil {
		return nil, nil, err
	}
	return p, info, nil
}

// checkTimestamp verifies a seal's RFC 3161 token, if it has one.
func checkTimestamp(s *Seal, roots *x509.CertPool) (*tsa.Info, error) {
	if len(s.TSAToken) == 0 {
		return nil, nil
	}
	info, err := tsa.Verify(s.TSAToken, s.Root, roots)
	if err != nil {
		return nil, err
	}
	return &info, nil
}

func verifyFile(pub *PublicKey, filePath, proofPath string) (*Proof, error) {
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
	leaf, err := leafDigest(p.File, d, p.Validation)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(merkle.RootFromProof(leaf, p.Path), p.Seal.Root) {
		return nil, errors.New("proof does not match the sealed root (proof or its PDF check was altered)")
	}
	if err := verifySeal(pub, &p.Seal); err != nil {
		return nil, err
	}
	return &p, nil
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
