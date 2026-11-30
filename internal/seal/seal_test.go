package seal

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/ers"
	"github.com/manas-vamsi/Q-vault/internal/merkle"
	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// testRoots trusts the fake TSA started in setup.
var testRoots *x509.CertPool

func verifyT(pub *PublicKey, file, proof string) (*Proof, error) {
	p, _, err := VerifyFile(pub, file, proof, testRoots)
	return p, err
}

// newTSA starts a fake TSA and returns a client for it plus its roots.
func newTSA(t *testing.T) (tsa.Client, *x509.CertPool) {
	srv := tsatest.New(t)
	return tsa.Client{URL: srv.URL, Roots: srv.Roots}, srv.Roots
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
	client, roots := newTSA(t)
	testRoots = roots
	sk, err := LoadPrivateKey(filepath.Join(keyDir, PrivKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	res, err := SealDir(context.Background(), sk, docs, proofs, Options{PDF: fakeChecker{}, TSA: client})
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

// tamper decodes a proof, lets edit change its initial archive timestamp,
// and writes the result to a new file, so tests can simulate an attacker
// editing an evidence record.
func tamper(t *testing.T, proof string, edit func(st *ers.Stamp, pl *payload)) string {
	return tamperStamp(t, proof, 0, edit)
}

// tamperStamp is tamper for archive timestamp i (0 = initial seal).
func tamperStamp(t *testing.T, proof string, i int, edit func(st *ers.Stamp, pl *payload)) string {
	t.Helper()
	der, _ := os.ReadFile(proof)
	rec, err := ers.Unmarshal(der)
	if err != nil {
		t.Fatal(err)
	}
	var pl payload
	if err := json.Unmarshal(rec.Stamps[i].Seal, &pl); err != nil {
		t.Fatal(err)
	}
	edit(&rec.Stamps[i], &pl)
	rec.Stamps[i].Seal, _ = json.Marshal(pl)
	out, err := ers.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad"+ProofExt)
	os.WriteFile(bad, out, 0o644)
	return bad
}

func editMeta(pl *payload, f func(m *Meta)) {
	var m Meta
	json.Unmarshal(pl.Meta, &m)
	f(&m)
	pl.Meta, _ = json.Marshal(m)
}

func TestSealAndVerify(t *testing.T) {
	pub, docs, proofs, keyDir := setup(t)
	nda := filepath.Join(docs, "hr", "nda.pdf")

	for _, rel := range []string{"deed.pdf", "hr/offer.pdf", "hr/nda.pdf"} {
		p, err := verifyT(pub, filepath.Join(docs, filepath.FromSlash(rel)), proofFor(t, proofs, rel))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if p.File != rel || p.Validation == nil {
			t.Fatalf("%s: sealed metadata not returned: %+v", rel, p.Meta)
		}
	}

	t.Run("standard RFC 4998 part verifies on its own", func(t *testing.T) {
		// What any RFC 4998 verifier does: document -> root -> timestamp.
		der, _ := os.ReadFile(proofFor(t, proofs, "hr/nda.pdf"))
		rec, _ := ers.Unmarshal(der)
		doc, _ := os.ReadFile(nda)
		root, err := merkle.Root(merkle.Sum(doc), rec.Stamps[0].ReducedHashtree)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tsa.Verify(rec.Stamps[0].TimeStamp, root, testRoots); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("changed file fails", func(t *testing.T) {
		f := filepath.Join(docs, "deed.pdf")
		os.WriteFile(f, []byte("forged deed"), 0o644)
		if _, err := verifyT(pub, f, proofFor(t, proofs, "deed.pdf")); err == nil {
			t.Fatal("forged file verified")
		}
	})

	t.Run("wrong file for proof fails", func(t *testing.T) {
		if _, err := verifyT(pub, nda, proofFor(t, proofs, "hr/offer.pdf")); err == nil {
			t.Fatal("nda verified against offer proof")
		}
	})

	tests := []struct {
		name string
		edit func(st *ers.Stamp, pl *payload)
	}{
		{"backdated seal", func(_ *ers.Stamp, pl *payload) { pl.Seal.SealedAt = "2001-01-01T00:00:00Z" }},
		{"edited PDF check", func(_ *ers.Stamp, pl *payload) {
			editMeta(pl, func(m *Meta) { m.Validation.Signatures[0].Trusted = true })
		}},
		{"renamed document", func(_ *ers.Stamp, pl *payload) {
			editMeta(pl, func(m *Meta) { m.File = "hr/someone-elses-deed.pdf" })
		}},
		{"swapped timestamp", func(st *ers.Stamp, _ *payload) {
			other, _ := newTSA(t)
			st.TimeStamp, _ = other.Stamp(context.Background(), merkle.Sum([]byte("other")))
		}},
		{"extra hash in first list", func(st *ers.Stamp, _ *payload) {
			st.ReducedHashtree[0] = append(st.ReducedHashtree[0], merkle.Sum([]byte("x")))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name+" fails", func(t *testing.T) {
			bad := tamper(t, proofFor(t, proofs, "hr/nda.pdf"), tc.edit)
			if _, err := verifyT(pub, nda, bad); err == nil {
				t.Fatal("tampered proof verified")
			}
		})
	}

	t.Run("untrusted timestamp authority fails", func(t *testing.T) {
		if _, _, err := VerifyFile(pub, nda, proofFor(t, proofs, "hr/nda.pdf"), x509.NewCertPool()); err == nil {
			t.Fatal("verified with a TSA nobody trusts")
		}
	})

	t.Run("other key fails", func(t *testing.T) {
		other, _ := GenerateKey()
		if _, err := verifyT(other.Public(), nda, proofFor(t, proofs, "hr/nda.pdf")); err == nil {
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
	client, _ := newTSA(t)
	opts := Options{TSA: client}
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "notes"+ProofExt), []byte("user file, not a proof"), 0o644)
	out := filepath.Join(t.TempDir(), "proofs")

	if res, err := SealDir(context.Background(), k, docs, out, opts); err != nil || len(res) != 1 {
		t.Fatalf("user %s file not sealed: %v err=%v", ProofExt, res, err)
	}
	if _, err := SealDir(context.Background(), k, docs, docs, opts); err == nil {
		t.Fatal("sealing into the same folder should fail")
	}
	if _, err := SealDir(context.Background(), k, docs, out, Options{}); err == nil || !strings.Contains(err.Error(), "timestamp authority is required") {
		t.Fatalf("sealing without a TSA: got %v", err)
	}
	time.Sleep(1100 * time.Millisecond) // new second -> new batch id
	if _, err := SealDir(context.Background(), k, docs, out, opts); err != nil {
		t.Fatalf("re-sealing unchanged folder failed: %v", err)
	}
}

func TestProofIsDER(t *testing.T) {
	_, _, proofs, _ := setup(t)
	der, _ := os.ReadFile(proofFor(t, proofs, "deed.pdf"))
	if len(der) == 0 || der[0] != 0x30 || bytes.HasPrefix(der, []byte("{")) {
		t.Fatal("proof is not a DER SEQUENCE")
	}
}

// TestIndependentRFC4998Check reads our proofs with asn1crypto (Python),
// which shares no code with Q-Vault, and redoes the RFC 4998 checks.
func TestIndependentRFC4998Check(t *testing.T) {
	py := filepath.Join("..", "..", ".venv", "Scripts", "python.exe")
	if runtime.GOOS != "windows" {
		py = filepath.Join("..", "..", ".venv", "bin", "python")
	}
	if v := os.Getenv("QVAULT_PYTHON"); v != "" {
		py = v
	}
	if exec.Command(py, "-c", "import asn1crypto").Run() != nil {
		t.Skip("no Python with asn1crypto")
	}
	_, docs, proofs, _ := setup(t)
	for _, rel := range []string{"deed.pdf", "hr/offer.pdf", "hr/nda.pdf"} {
		out, err := exec.Command(py, filepath.Join("testdata", "check_ers.py"),
			proofFor(t, proofs, rel), filepath.Join(docs, filepath.FromSlash(rel))).CombinedOutput()
		if err != nil || !strings.HasPrefix(string(out), "OK 2.25.112949393375094175248656587334124752697") {
			t.Fatalf("%s: %v\n%s", rel, err, out)
		}
	}
	out, err := exec.Command(py, filepath.Join("testdata", "check_ers.py"),
		proofFor(t, proofs, "deed.pdf"), filepath.Join(docs, "hr", "nda.pdf")).CombinedOutput()
	if err == nil {
		t.Fatalf("independent checker accepted the wrong document: %s", out)
	}
}
