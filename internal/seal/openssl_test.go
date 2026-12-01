package seal

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestOpenSSLSignsOurMu uses OpenSSL as a stand-in for a KMS or HSM. It is an
// independent ML-DSA implementation with the same "external mu" operation
// that AWS KMS offers. OpenSSL holds the key and signs the μ that Q-Vault
// computes; the result must be an ordinary signature of the message under
// our context, for Go's verifier AND for OpenSSL's own verifier.
// Skipped where OpenSSL 3.5+ is not installed.
func TestOpenSSLSignsOurMu(t *testing.T) {
	ossl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) (string, error) {
		cmd := exec.Command(ossl, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("genpkey", "-algorithm", "ML-DSA-87", "-out", "sk.pem"); err != nil {
		t.Skipf("this openssl has no ML-DSA-87 (need 3.5+): %s", out)
	}
	for _, args := range [][]string{
		{"pkey", "-in", "sk.pem", "-pubout", "-out", "pk.pem"},
		{"pkey", "-in", "sk.pem", "-pubout", "-outform", "DER", "-out", "pk.der"},
	} {
		if out, err := run(args...); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}
	der, _ := os.ReadFile(filepath.Join(dir, "pk.der"))
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	pub := parsed.(*mldsa.PublicKey)

	msg := []byte("qvault-seal statement: seq 7, root 0xabc..., 2026-12-01T10:00:00Z")
	os.WriteFile(filepath.Join(dir, "msg.bin"), msg, 0o644)
	for _, sigContext := range []string{Context, authorContext, keyCheckContext, ""} {
		t.Run("context "+sigContext, func(t *testing.T) {
			mu, err := externalMu(pub.Bytes(), sigContext, msg)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(dir, "mu.bin"), mu, 0o644)
			if out, err := run("pkeyutl", "-sign", "-inkey", "sk.pem", "-in", "mu.bin", "-out", "sig.bin", "-pkeyopt", "mu:1"); err != nil {
				t.Skipf("this openssl can't sign an external mu: %s", out)
			}
			sig, _ := os.ReadFile(filepath.Join(dir, "sig.bin"))

			if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: sigContext}); err != nil {
				t.Fatalf("Go rejects OpenSSL's signature over our μ: %v", err)
			}
			verify := func(ctx string) (string, error) {
				args := []string{"pkeyutl", "-verify", "-pubin", "-inkey", "pk.pem", "-in", "msg.bin", "-sigfile", "sig.bin"}
				if ctx != "" {
					args = append(args, "-pkeyopt", "hexcontext-string:"+hex.EncodeToString([]byte(ctx)))
				}
				return run(args...)
			}
			if out, err := verify(sigContext); err != nil || !strings.Contains(out, "Verified Successfully") {
				t.Fatalf("OpenSSL rejects its own signature for our message and context: %v\n%s", err, out)
			}
			if out, err := verify(sigContext + "-other"); err == nil && strings.Contains(out, "Verified Successfully") {
				t.Fatal("OpenSSL accepted the signature under a different context")
			}
		})
	}
}
