// Package seal fingerprints files, batches them into an RFC 4998 hash tree,
// timestamps the root (RFC 3161), signs it with ML-DSA-87 + SLH-DSA, and
// writes one RFC 4998 Evidence Record (.ers) per file.
package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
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
	"github.com/manas-vamsi/Q-vault/internal/ers"
	"github.com/manas-vamsi/Q-vault/internal/merkle"
	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
)

const (
	// Context is bound into both signatures so they can't be reused elsewhere.
	Context = "qvault-seal/v4"
	// ProofExt is the extension of proof files: DER RFC 4998 Evidence Records.
	ProofExt      = ".ers"
	payloadFormat = "qvault-ers/v1"
)

// Seal is the signed statement over one batch. Root is the RFC 4998 hash
// tree root; TSAToken is an RFC 3161 timestamp whose imprint is Root, from an
// outside Time-Stamp Authority. SealedAt is the sealer's own clock. Seq and
// Prev chain each batch to the one before it (Prev = previous Hash).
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

// Stamper gets an RFC 3161 timestamp token whose imprint is digest.
type Stamper interface {
	Stamp(ctx context.Context, digest []byte) ([]byte, error)
}

// Options controls SealDir.
type Options struct {
	PDF PDFChecker // check existing PDF signatures first (nil skips)
	TSA Stamper    // required: RFC 4998 proofs need a trusted timestamp
	// ChainFile is the append-only log that links each batch to the previous
	// one. Empty means an unchained seal (Seq 0, no Prev).
	ChainFile string
}

// Meta is sealed next to each document as a second data object of its
// RFC 4998 group: the file's name and the PDF check made at sealing time.
type Meta struct {
	File       string           `json:"file"`
	Validation *pdfcheck.Result `json:"validation,omitempty"`
}

// Proof is the content of a verified evidence record.
type Proof struct {
	Meta
	Seal Seal
}

// payload is stored in the evidence record's Q-Vault attribute. Meta is kept
// as raw JSON so its hash is computed over exactly the stored bytes. The
// seal's TSA token is not repeated: it is the record's timeStamp field.
type payload struct {
	Format string          `json:"format"`
	Meta   json.RawMessage `json:"meta"`
	Seal   Seal            `json:"seal"`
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

// SealDigests builds the RFC 4998 tree over data object groups, timestamps
// its root, and signs the result as chain entry seq (after prev).
func SealDigests(ctx context.Context, k *PrivateKey, groups [][][]byte, now time.Time, stamper Stamper, seq uint64, prev []byte) (Seal, [][][][]byte, error) {
	if stamper == nil {
		return Seal{}, nil, errors.New("a trusted timestamp authority is required")
	}
	root, rhts, err := merkle.Build(groups)
	if err != nil {
		return Seal{}, nil, err
	}
	s := Seal{Seq: seq, Prev: prev, Root: root, Leaves: len(groups), SealedAt: now.UTC().Format(time.RFC3339), SLHParam: k.slh.ID.String()}
	if s.TSAToken, err = stamper.Stamp(ctx, root); err != nil {
		return Seal{}, nil, fmt.Errorf("trusted timestamp: %w", err)
	}
	msg := s.statement()
	if s.MLDSA87, err = k.mldsa.Sign(rand.Reader, msg, &mldsa.Options{Context: Context}); err != nil {
		return Seal{}, nil, fmt.Errorf("ML-DSA sign: %w", err)
	}
	if s.SLHDSASig, err = slhdsa.SignRandomized(&k.slh, rand.Reader, slhdsa.NewMessage(msg), []byte(Context)); err != nil {
		return Seal{}, nil, fmt.Errorf("SLH-DSA sign: %w", err)
	}
	return s, rhts, nil
}

// SealDir seals every regular file under dir (skipping outDir) and writes
// proofs to outDir/<relative path>.<batch id>.ers.
func SealDir(ctx context.Context, k *PrivateKey, dir, outDir string, opts Options) ([]Sealed, error) {
	files, err := ListFiles(dir, outDir)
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
	metas := make([][]byte, len(files))
	groups := make([][][]byte, len(files))
	for i, rel := range files {
		d, err := hashFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		if metas[i], err = json.Marshal(Meta{File: rel, Validation: checks[rel]}); err != nil {
			return nil, fmt.Errorf("encode metadata: %w", err)
		}
		groups[i] = [][]byte{d, merkle.Sum(metas[i])}
	}
	if opts.ChainFile == "" {
		s, rhts, err := SealDigests(ctx, k, groups, time.Now(), opts.TSA, 0, nil)
		if err != nil {
			return nil, err
		}
		return writeProofs(s, rhts, files, metas, checks, outDir)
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
	s, rhts, err := SealDigests(ctx, k, groups, time.Now(), opts.TSA, seq, prev)
	if err != nil {
		return nil, err
	}
	// Record the seal in the chain first: if writing proofs fails later, the
	// chain stays intact and the next batch doesn't reuse this seq.
	if err := ch.append(s); err != nil {
		return nil, err
	}
	return writeProofs(s, rhts, files, metas, checks, outDir)
}

func writeProofs(s Seal, rhts [][][][]byte, files []string, metas [][]byte, checks map[string]*pdfcheck.Result, outDir string) ([]Sealed, error) {
	// Batch id comes from the seal hash, so re-sealing an unchanged folder
	// later writes new proofs instead of colliding with the old ones.
	batch := hex.EncodeToString(s.Hash())[:16]
	attrSeal := s
	attrSeal.TSAToken = nil
	sealed := make([]Sealed, len(files))
	for i, rel := range files {
		pl, err := json.Marshal(payload{Format: payloadFormat, Meta: metas[i], Seal: attrSeal})
		if err != nil {
			return nil, fmt.Errorf("encode seal attribute: %w", err)
		}
		der, err := ers.Marshal(ers.Record{ReducedHashtree: rhts[i], TimeStamp: s.TSAToken, Seal: pl})
		if err != nil {
			return nil, fmt.Errorf("encode evidence record: %w", err)
		}
		out := filepath.Join(outDir, filepath.FromSlash(rel)+"."+batch+ProofExt)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return nil, fmt.Errorf("create proof dir: %w", err)
		}
		if err := writeNewBytes(out, 0o644, der); err != nil {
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

// VerifyFile checks a file against its RFC 4998 evidence record: the file is
// in the record's hash tree, the timestamp covers the root and verifies
// against tsaRoots, the metadata is the one sealed with the file, and the
// Q-Vault seal over the root holds under pub (both signatures).
func VerifyFile(pub *PublicKey, filePath, proofPath string, tsaRoots *x509.CertPool) (*Proof, *tsa.Info, error) {
	der, err := os.ReadFile(proofPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read proof: %w", err)
	}
	d, err := hashFile(filePath)
	if err != nil {
		return nil, nil, err
	}
	return VerifyEvidence(pub, d, der, tsaRoots)
}

// VerifyEvidence is VerifyFile for a document's SHA-384 (d) and the proof's
// bytes, for callers without a file system (e.g. the browser verifier).
func VerifyEvidence(pub *PublicKey, d, der []byte, tsaRoots *x509.CertPool) (*Proof, *tsa.Info, error) {
	rec, err := ers.Unmarshal(der)
	if err != nil {
		return nil, nil, err
	}
	if rec.Seal == nil {
		return nil, nil, errors.New("evidence record has no Q-Vault seal (its standard part can be checked with any RFC 4998 tool)")
	}
	var pl payload
	if err := json.Unmarshal(rec.Seal, &pl); err != nil || pl.Format != payloadFormat {
		return nil, nil, errors.New("Q-Vault seal attribute is unreadable")
	}
	root, err := merkle.Root(d, rec.ReducedHashtree)
	if err != nil {
		return nil, nil, errors.New("file has changed since it was sealed, or the proof is for another file")
	}
	if first := rec.ReducedHashtree[0]; len(first) != 2 || !containsHash(first, merkle.Sum(pl.Meta)) {
		return nil, nil, errors.New("sealed file name or PDF check was altered")
	}
	var meta Meta
	if err := json.Unmarshal(pl.Meta, &meta); err != nil {
		return nil, nil, fmt.Errorf("sealed metadata unreadable: %w", err)
	}
	s := pl.Seal
	s.TSAToken = rec.TimeStamp
	if !bytes.Equal(s.Root, root) {
		return nil, nil, errors.New("proof does not match the sealed root")
	}
	if err := verifySeal(pub, &s); err != nil {
		return nil, nil, err
	}
	info, err := checkTimestamp(&s, tsaRoots)
	if err != nil {
		return nil, nil, err
	}
	return &Proof{Meta: meta, Seal: s}, info, nil
}

func containsHash(list [][]byte, h []byte) bool {
	for _, x := range list {
		if bytes.Equal(x, h) {
			return true
		}
	}
	return false
}

// checkTimestamp verifies a seal's RFC 3161 token, which every seal must have.
func checkTimestamp(s *Seal, roots *x509.CertPool) (*tsa.Info, error) {
	if len(s.TSAToken) == 0 {
		return nil, errors.New("seal has no trusted timestamp")
	}
	info, err := tsa.Verify(s.TSAToken, s.Root, roots)
	if err != nil {
		return nil, err
	}
	return &info, nil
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

// ListFiles returns regular files under dir (sorted, slash-separated),
// skipping outDir. os.SameFile keeps the check correct on case-insensitive
// file systems.
func ListFiles(dir, outDir string) ([]string, error) {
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
