package seal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// EvidenceFormat identifies this JSON layout. It mirrors RFC 4998 (hash tree
// path + signed root) but is not yet DER-encoded ERS.
// ponytail: JSON until the timestamp-authority ADR settles the ERS/RFC 3161 encoding.
const EvidenceFormat = "qvault-evidence/v0"

// sigContext is the FIPS 204/205 context string; it stops a Q-Vault seal
// signature from being reused as a signature for anything else.
var sigContext = []byte("qvault-seal-v0")

// Statement is what the hybrid signatures cover: one root for a whole batch.
type Statement struct {
	Format   string   `json:"format"`
	HashAlg  string   `json:"hash_alg"`
	Root     string   `json:"root"`
	SealedAt string   `json:"sealed_at"` // ponytail: sealer's own clock until a trusted timestamp is added
	KeyID    string   `json:"key_id"`
	SigAlgs  []string `json:"sig_algs"`
}

// Evidence is the per-document proof file.
type Evidence struct {
	Format       string            `json:"format"`
	Document     string            `json:"document"`
	DocumentHash string            `json:"document_hash"`
	Path         []string          `json:"path"`
	Statement    []byte            `json:"statement"` // exact signed bytes; parsed only after signatures verify
	Signatures   map[string][]byte `json:"signatures"`
}

// HashFile returns the SHA-384 of a file, streamed so large files are fine.
func HashFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha512.New384()
	if _, err := io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("hash %s: %w", path, err)
	}
	return h.Sum(nil), nil
}

// Seal signs one root over all hashes and returns one Evidence per document,
// in the same order as names/hashes.
func Seal(k *Keys, names []string, hashes [][]byte, now time.Time) ([]Evidence, error) {
	if len(names) != len(hashes) || len(hashes) == 0 {
		return nil, errors.New("seal: need the same, non-zero number of names and hashes")
	}
	keyID, err := k.KeyID()
	if err != nil {
		return nil, err
	}
	root, proofs := BuildTree(hashes)
	stmt, err := json.Marshal(Statement{
		Format:   EvidenceFormat,
		HashAlg:  "SHA-384",
		Root:     hex.EncodeToString(root),
		SealedAt: now.UTC().Format(time.RFC3339),
		KeyID:    keyID,
		SigAlgs:  []string{AlgMLDSA, AlgSLHDSA},
	})
	if err != nil {
		return nil, err
	}
	sigs, err := sign(k, stmt)
	if err != nil {
		return nil, err
	}
	out := make([]Evidence, len(names))
	for i := range names {
		path := make([]string, len(proofs[i]))
		for j, p := range proofs[i] {
			path[j] = hex.EncodeToString(p)
		}
		out[i] = Evidence{
			Format:       EvidenceFormat,
			Document:     names[i],
			DocumentHash: hex.EncodeToString(hashes[i]),
			Path:         path,
			Statement:    stmt,
			Signatures:   sigs,
		}
	}
	return out, nil
}

func sign(k *Keys, msg []byte) (map[string][]byte, error) {
	m := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(k.MLDSAPriv, msg, sigContext, true, m); err != nil {
		return nil, fmt.Errorf("ML-DSA sign: %w", err)
	}
	s, err := slhdsa.SignRandomized(k.SLHDSAPriv, rand.Reader, slhdsa.NewMessage(msg), sigContext)
	if err != nil {
		return nil, fmt.Errorf("SLH-DSA sign: %w", err)
	}
	return map[string][]byte{AlgMLDSA: m, AlgSLHDSA: s}, nil
}

// Verify checks that docHash is covered by ev and that ev was sealed by k.
// It returns the signed statement on success.
func Verify(k *Keys, docHash []byte, ev *Evidence) (*Statement, error) {
	if ev.Format != EvidenceFormat {
		return nil, fmt.Errorf("unknown evidence format %q", ev.Format)
	}
	// Hybrid AND: both signatures must hold, so the seal survives a break of either scheme.
	if !mldsa87.Verify(k.MLDSAPub, ev.Statement, sigContext, ev.Signatures[AlgMLDSA]) {
		return nil, errors.New("ML-DSA signature invalid (wrong key or tampered statement)")
	}
	if !slhdsa.Verify(&k.SLHDSAPub, slhdsa.NewMessage(ev.Statement), ev.Signatures[AlgSLHDSA], sigContext) {
		return nil, errors.New("SLH-DSA signature invalid (wrong key or tampered statement)")
	}
	var st Statement
	if err := json.Unmarshal(ev.Statement, &st); err != nil {
		return nil, fmt.Errorf("signed statement unreadable: %w", err)
	}
	if st.Format != EvidenceFormat || st.HashAlg != "SHA-384" {
		return nil, fmt.Errorf("unsupported statement format %q / hash %q", st.Format, st.HashAlg)
	}
	if id, err := k.KeyID(); err != nil || id != st.KeyID {
		return nil, fmt.Errorf("statement names key %s, not the trusted key", st.KeyID)
	}
	path := make([][]byte, len(ev.Path))
	for i, p := range ev.Path {
		b, err := hex.DecodeString(p)
		if err != nil {
			return nil, fmt.Errorf("bad path entry %d: %w", i, err)
		}
		path[i] = b
	}
	root, err := hex.DecodeString(st.Root)
	if err != nil {
		return nil, fmt.Errorf("bad root: %w", err)
	}
	// The file's own hash is what counts; ev.DocumentHash is informational.
	if !bytes.Equal(RootFromProof(docHash, path), root) {
		return nil, errors.New("document does not match the sealed root (changed, or wrong evidence file)")
	}
	return &st, nil
}
