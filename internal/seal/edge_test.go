package seal

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
)

// sealFolder seals dir with a fake TSA and returns the public key and the
// proof folder. Files are created from the map (relative path -> content).
func sealFolder(t *testing.T, files map[string][]byte) (pub *PublicKey, docs, proofs string, res []Sealed, err error) {
	t.Helper()
	k, _ := GenerateKey()
	client, roots := newTSA(t)
	testRoots = roots
	docs = t.TempDir()
	for rel, b := range files {
		p := filepath.Join(docs, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	proofs = filepath.Join(t.TempDir(), "proofs")
	res, err = SealDir(context.Background(), k, docs, proofs, Options{TSA: client})
	return k.Public(), docs, proofs, res, err
}

func TestSealEdgeCases(t *testing.T) {
	t.Run("empty folder is refused", func(t *testing.T) {
		_, _, _, _, err := sealFolder(t, nil)
		if err == nil || !strings.Contains(err.Error(), "no files") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("missing folder is refused", func(t *testing.T) {
		k, _ := GenerateKey()
		client, _ := newTSA(t)
		_, err := SealDir(context.Background(), k, filepath.Join(t.TempDir(), "nope"), t.TempDir(), Options{TSA: client})
		if err == nil {
			t.Fatal("expected error")
		}
	})

	names := map[string][]byte{
		"empty.txt":                   {},
		"with space/offer letter.pdf": []byte("offer"),
		"हिंदी/भूमि रिकॉर्ड.pdf": []byte("land record in Hindi"),
		"తెలుగు.txt":             []byte("Telugu name"),
		".hidden":                []byte("dot file"),
		"copy-a.txt":             []byte("identical content"),
		"copy-b.txt":             []byte("identical content"),
	}
	pub, docs, proofs, res, err := sealFolder(t, names)
	if err != nil || len(res) != len(names) {
		t.Fatalf("sealed %d of %d: %v", len(res), len(names), err)
	}
	for rel := range names {
		t.Run("verifies "+rel, func(t *testing.T) {
			p, err := verifyT(pub, filepath.Join(docs, filepath.FromSlash(rel)), proofFor(t, proofs, rel))
			if err != nil {
				t.Fatal(err)
			}
			if p.File != rel {
				t.Fatalf("sealed name %q, want %q", p.File, rel)
			}
		})
	}

	t.Run("identical content: each proof names its own file", func(t *testing.T) {
		p, err := verifyT(pub, filepath.Join(docs, "copy-a.txt"), proofFor(t, proofs, "copy-b.txt"))
		if err != nil {
			t.Fatal(err) // same bytes, so the content proof holds...
		}
		if p.File != "copy-b.txt" {
			t.Fatalf("...but it must report the sealed name, got %q", p.File)
		}
	})

	t.Run("empty file edited to non-empty fails", func(t *testing.T) {
		f := filepath.Join(docs, "empty.txt")
		os.WriteFile(f, []byte(" "), 0o644)
		if _, err := verifyT(pub, f, proofFor(t, proofs, "empty.txt")); err == nil {
			t.Fatal("edited empty file verified")
		}
	})
}

func TestSealManyFiles(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 257; i++ { // odd count, several tree levels
		files[fmt.Sprintf("batch/doc-%03d.txt", i)] = []byte(fmt.Sprintf("document %d", i))
	}
	pub, docs, proofs, res, err := sealFolder(t, files)
	if err != nil || len(res) != 257 {
		t.Fatalf("sealed %d: %v", len(res), err)
	}
	for _, i := range []int{0, 1, 128, 255, 256} {
		rel := fmt.Sprintf("batch/doc-%03d.txt", i)
		if _, err := verifyT(pub, filepath.Join(docs, filepath.FromSlash(rel)), proofFor(t, proofs, rel)); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
	}
}

func TestSealLargeFile(t *testing.T) {
	big := make([]byte, 12<<20) // 12 MiB, streamed when hashing
	rand.Read(big)
	pub, docs, proofs, _, err := sealFolder(t, map[string][]byte{"scan.pdf": big})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyT(pub, filepath.Join(docs, "scan.pdf"), proofFor(t, proofs, "scan.pdf")); err != nil {
		t.Fatal(err)
	}
	big[len(big)-1] ^= 1 // flip the very last byte
	os.WriteFile(filepath.Join(docs, "scan.pdf"), big, 0o644)
	if _, err := verifyT(pub, filepath.Join(docs, "scan.pdf"), proofFor(t, proofs, "scan.pdf")); err == nil {
		t.Fatal("last-byte change not detected")
	}
}

func TestBrokenProofFiles(t *testing.T) {
	pub, docs, proofs, _ := setup(t)
	good, _ := os.ReadFile(proofFor(t, proofs, "deed.pdf"))
	doc := filepath.Join(docs, "deed.pdf")
	tests := map[string][]byte{
		"empty file":        {},
		"random bytes":      []byte("\x30\x82\xff\xffgarbage"),
		"cut in half":       good[:len(good)/2],
		"one byte short":    good[:len(good)-1],
		"extra byte":        append(append([]byte{}, good...), 0),
		"JSON instead":      []byte(`{"format":"qvault-proof/v3"}`),
		"just a DER header": {0x30, 0x00},
	}
	for name, b := range tests {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bad.ers")
			os.WriteFile(p, b, 0o644)
			if _, err := verifyT(pub, doc, p); err == nil {
				t.Fatal("broken proof accepted")
			}
		})
	}
	t.Run("missing proof file", func(t *testing.T) {
		if _, err := verifyT(pub, doc, filepath.Join(t.TempDir(), "none.ers")); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("missing document", func(t *testing.T) {
		if _, err := verifyT(pub, filepath.Join(docs, "gone.pdf"), proofFor(t, proofs, "deed.pdf")); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestBrokenKeyFiles(t *testing.T) {
	dir := t.TempDir()
	k, _ := GenerateKey()
	if err := WriteKeyPair(dir, k); err != nil {
		t.Fatal(err)
	}
	priv, _ := os.ReadFile(filepath.Join(dir, PrivKeyFile))
	tests := map[string][]byte{
		"empty":             {},
		"not JSON":          []byte("hello"),
		"public as private": mustRead(t, filepath.Join(dir, PubKeyFile)),
		"truncated":         priv[:len(priv)/2],
		"unknown SLH-DSA":   []byte(strings.Replace(string(priv), "SLH-DSA-SHA2-128s", "SLH-DSA-NOPE", 1)),
	}
	for name, b := range tests {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bad.key")
			os.WriteFile(p, b, 0o600)
			if _, err := LoadPrivateKey(p); err == nil {
				t.Fatal("broken private key accepted")
			}
		})
	}
	if _, err := LoadPublicKey(filepath.Join(dir, PrivKeyFile)); err == nil {
		t.Fatal("private key file accepted as public key")
	}
	if _, err := LoadPrivateKey(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("missing key accepted")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vanishingChecker deletes a file while the PDF check runs, like a user or
// sync tool removing it mid-seal.
type vanishingChecker struct{ victim string }

func (v vanishingChecker) Check(ctx context.Context, paths []string) (map[string]*pdfcheck.Result, error) {
	os.Remove(v.victim)
	return fakeChecker{}.Check(ctx, paths)
}

func TestFileVanishesDuringSeal(t *testing.T) {
	k, _ := GenerateKey()
	client, _ := newTSA(t)
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "a.pdf"), []byte("a"), 0o644)
	os.WriteFile(filepath.Join(docs, "b.txt"), []byte("b"), 0o644)
	chain := filepath.Join(t.TempDir(), "qvault.chain")
	proofs := filepath.Join(t.TempDir(), "proofs")
	_, err := SealDir(context.Background(), k, docs, proofs,
		Options{PDF: vanishingChecker{victim: filepath.Join(docs, "b.txt")}, TSA: client, ChainFile: chain})
	if err == nil {
		t.Fatal("sealing succeeded although a file vanished")
	}
	if _, err := os.Stat(chain); err == nil {
		t.Fatal("a failed seal was added to the chain")
	}
	if n, _ := filepath.Glob(filepath.Join(proofs, "*")); len(n) != 0 {
		t.Fatalf("a failed seal left proofs: %v", n)
	}
}

// recordingChecker remembers which files were sent for a PDF check.
type recordingChecker struct{ seen *[]string }

func (r recordingChecker) Check(ctx context.Context, paths []string) (map[string]*pdfcheck.Result, error) {
	for _, p := range paths {
		*r.seen = append(*r.seen, filepath.Base(p))
	}
	return fakeChecker{}.Check(ctx, paths)
}

func TestPDFExtensionAnyCase(t *testing.T) {
	k, _ := GenerateKey()
	client, _ := newTSA(t)
	docs := t.TempDir()
	for _, n := range []string{"SCAN.PDF", "deed.Pdf", "notes.txt", "pdf", "report.pdf.txt"} {
		os.WriteFile(filepath.Join(docs, n), []byte(n), 0o644)
	}
	var seen []string
	res, err := SealDir(context.Background(), k, docs, filepath.Join(t.TempDir(), "p"),
		Options{PDF: recordingChecker{&seen}, TSA: client})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen, ",") != "SCAN.PDF,deed.Pdf" && strings.Join(seen, ",") != "deed.Pdf,SCAN.PDF" {
		t.Fatalf("PDF check got %v, want SCAN.PDF and deed.Pdf only", seen)
	}
	for _, r := range res {
		isPDF := strings.EqualFold(filepath.Ext(r.File), ".pdf")
		if isPDF != (r.Validation != nil) {
			t.Fatalf("%s: validation=%v", r.File, r.Validation)
		}
	}
}
