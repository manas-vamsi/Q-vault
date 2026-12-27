package seal

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

// FuzzVerifyEvidence feeds mangled proofs to the verifier. It must never
// crash, and never say VALID: the seed is a genuine proof, but its timestamp
// comes from a test TSA that is not trusted here, so no input can pass
// honestly. Checking without the document (nil) goes deepest: signatures,
// renewal links and timestamps are all reached.
func FuzzVerifyEvidence(f *testing.F) {
	pub, _, proofs, res, err := sealFolder(f, map[string][]byte{"a.txt": []byte("alpha"), "b.txt": []byte("beta")})
	if err != nil || len(res) == 0 {
		f.Fatalf("seal: %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(proofs, "*.ers"))
	for _, m := range matches {
		b, err := os.ReadFile(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		none := x509.NewCertPool() // trust nothing, and never go online (nil = system store)
		if _, _, err := VerifyEvidence(pub, nil, der, none); err == nil {
			t.Fatal("a proof with an untrusted timestamp was accepted")
		}
		if _, _, err := VerifyEvidence(pub, []byte("alpha"), der, none); err == nil {
			t.Fatal("a proof with an untrusted timestamp was accepted for a document")
		}
	})
}

// FuzzParsePublicKey: a hostile qvault.pub must be refused cleanly.
func FuzzParsePublicKey(f *testing.F) {
	k, err := GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	dir := f.TempDir()
	if err := WriteKeyPair(dir, k); err != nil {
		f.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "qvault.pub"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		ParsePublicKey(b) //nolint:errcheck // only "no crash" matters
	})
}
