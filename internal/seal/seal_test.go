package seal

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// testRoots trusts the fake TSA started in setup.
var testRoots *x509.CertPool

// verifyT verifies against the fake TSA and requires a timestamp.
func verifyT(pub *PublicKey, file, proof string) (*Proof, error) {
	p, info, err := VerifyFile(pub, file, proof, testRoots)
	if err == nil && info == nil {
		return nil, errors.New("seal has no trusted timestamp")
	}
	return p, err
}

// fakeChecker reports every PDF as having one intact but untrusted signature.
type fakeChecker struct{}

func (fakeChecker) Check(_ context.Context, paths []string) (map[string]*pdfcheck.Result, error) {
	out := map[string]*pdfcheck.Result{}
	for _, p := range paths {
		out[p] = &pdfcheck.Result{Tool: "fake", Signatures: []pdfcheck.Signature{{Field: "Sig1", Intact: true, Valid: true}}}
	}
	return out, nil
}

// setup creates keys and a small folder, seals it, and returns paths.
func setup(t *testing.T) (pub *PublicKey, docs, proofs, keyDir string) {
	t.Helper()
	base := t.TempDir()
	keyDir = filepath.Join(base, "keys")
	docs = filepath.Join(base, "docs")
	proofs = filepath.Join(docs, "proofs") // inside docs: must be skipped
	for _, d := range []string{keyDir, filepath.Join(docs, "hr")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyPair(keyDir, k); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"deed.pdf": "land deed", "hr/offer.pdf": "offer letter", "hr/nda.pdf": "nda",
	} {
		if err := os.WriteFile(filepath.Join(docs, filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	srv := tsatest.New(t)
	testRoots = srv.Roots
	sk, err := LoadPrivateKey(filepath.Join(keyDir, PrivKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	res, err := SealDir(context.Background(), sk, docs, proofs, Options{PDF: fakeChecker{}, TSA: tsa.Client{URL: srv.URL, Roots: srv.Roots}})
	if err != nil || len(res) != 3 || res[0].Validation == nil {
		t.Fatalf("SealDir = %+v, %v; want 3 checked files", res, err)
	}
	if pub, err = LoadPublicKey(filepath.Join(keyDir, PubKeyFile)); err != nil {
		t.Fatal(err)
	}
	return pub, docs, proofs, keyDir
}

func proofFor(t *testing.T, proofs, rel string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(proofs, filepath.FromSlash(rel)) + ".*" + ProofExt)
	if len(m) != 1 {
		t.Fatalf("want 1 proof for %s, got %v", rel, m)
	}
	return m[0]
}

func TestSealAndVerify(t *testing.T) {
	pub, docs, proofs, keyDir := setup(t)

	for _, rel := range []string{"deed.pdf", "hr/offer.pdf", "hr/nda.pdf"} {
		if _, err := verifyT(pub, filepath.Join(docs, filepath.FromSlash(rel)), proofFor(t, proofs, rel)); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
	}

	t.Run("changed file fails", func(t *testing.T) {
		f := filepath.Join(docs, "deed.pdf")
		os.WriteFile(f, []byte("forged deed"), 0o644)
		if _, err := verifyT(pub, f, proofFor(t, proofs, "deed.pdf")); err == nil {
			t.Fatal("forged file verified")
		}
	})

	t.Run("wrong file for proof fails", func(t *testing.T) {
		_, err := verifyT(pub, filepath.Join(docs, "hr", "nda.pdf"), proofFor(t, proofs, "hr/offer.pdf"))
		if err == nil {
			t.Fatal("nda verified against offer proof")
		}
	})

	t.Run("tampered seal fails", func(t *testing.T) {
		pf := proofFor(t, proofs, "hr/nda.pdf")
		var p Proof
		b, _ := os.ReadFile(pf)
		json.Unmarshal(b, &p)
		p.Seal.SealedAt = "2001-01-01T00:00:00Z" // backdate attempt
		bad := filepath.Join(t.TempDir(), "bad"+ProofExt)
		b, _ = json.Marshal(p)
		os.WriteFile(bad, b, 0o644)
		_, err := verifyT(pub, filepath.Join(docs, "hr", "nda.pdf"), bad)
		if err == nil || !strings.Contains(err.Error(), "signature invalid") {
			t.Fatalf("backdated seal: got %v", err)
		}
	})

	t.Run("edited PDF check fails", func(t *testing.T) {
		pf := proofFor(t, proofs, "hr/nda.pdf")
		var p Proof
		b, _ := os.ReadFile(pf)
		json.Unmarshal(b, &p)
		p.Validation.Signatures[0].Trusted = true // pretend the signer was trusted
		bad := filepath.Join(t.TempDir(), "bad"+ProofExt)
		b, _ = json.Marshal(p)
		os.WriteFile(bad, b, 0o644)
		if _, err := verifyT(pub, filepath.Join(docs, "hr", "nda.pdf"), bad); err == nil {
			t.Fatal("edited PDF check still verified")
		}
	})

	t.Run("swapped or removed timestamp fails", func(t *testing.T) {
		pf := proofFor(t, proofs, "hr/nda.pdf")
		for name, token := range map[string][]byte{"removed": nil, "other": []byte("not the sealed token")} {
			var p Proof
			b, _ := os.ReadFile(pf)
			json.Unmarshal(b, &p)
			p.Seal.TSAToken = token
			bad := filepath.Join(t.TempDir(), "bad"+ProofExt)
			b, _ = json.Marshal(p)
			os.WriteFile(bad, b, 0o644)
			if _, _, err := VerifyFile(pub, filepath.Join(docs, "hr", "nda.pdf"), bad, testRoots); err == nil {
				t.Fatalf("%s timestamp still verified", name)
			}
		}
	})

	t.Run("untrusted timestamp authority fails", func(t *testing.T) {
		_, _, err := VerifyFile(pub, filepath.Join(docs, "hr", "nda.pdf"), proofFor(t, proofs, "hr/nda.pdf"), x509.NewCertPool())
		if err == nil {
			t.Fatal("verified with a TSA nobody trusts")
		}
	})

	t.Run("other key fails", func(t *testing.T) {
		other, _ := GenerateKey()
		_, err := verifyT(other.Public(), filepath.Join(docs, "hr", "nda.pdf"), proofFor(t, proofs, "hr/nda.pdf"))
		if err == nil {
			t.Fatal("verified with someone else's key")
		}
	})

	t.Run("keys never overwritten", func(t *testing.T) {
		k, _ := GenerateKey()
		if err := WriteKeyPair(keyDir, k); err == nil {
			t.Fatal("existing key was overwritten")
		}
	})
}

func TestSealDirEdgeCases(t *testing.T) {
	k, _ := GenerateKey()
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "notes.qvproof"), []byte("user file, not a proof"), 0o644)
	out := filepath.Join(t.TempDir(), "proofs")

	if res, err := SealDir(context.Background(), k, docs, out, Options{}); err != nil || len(res) != 1 {
		t.Fatalf("user .qvproof file not sealed: %v err=%v", res, err)
	}
	if _, err := SealDir(context.Background(), k, docs, docs, Options{}); err == nil {
		t.Fatal("sealing into the same folder should fail")
	}
	time.Sleep(1100 * time.Millisecond) // new second -> new batch id
	if _, err := SealDir(context.Background(), k, docs, out, Options{}); err != nil {
		t.Fatalf("re-sealing unchanged folder failed: %v", err)
	}
}

func TestRenamedProofFails(t *testing.T) {
	pub, docs, proofs, _ := setup(t)
	pf := proofFor(t, proofs, "hr/nda.pdf")
	var p Proof
	b, _ := os.ReadFile(pf)
	json.Unmarshal(b, &p)
	p.File = "hr/someone-elses-deed.pdf" // claim the proof is for another document
	bad := filepath.Join(t.TempDir(), "bad"+ProofExt)
	b, _ = json.Marshal(p)
	os.WriteFile(bad, b, 0o644)
	if _, err := verifyT(pub, filepath.Join(docs, "hr", "nda.pdf"), bad); err == nil {
		t.Fatal("proof with edited file name verified")
	}
}
