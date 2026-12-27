package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// venvPython returns QVAULT_PYTHON or the repo's .venv Python, skipping the
// test if that Python lacks any of the given modules.
func venvPython(t *testing.T, modules ...string) string {
	t.Helper()
	py := os.Getenv("QVAULT_PYTHON")
	if py == "" {
		py = filepath.Join("..", "..", ".venv", "bin", "python")
		if runtime.GOOS == "windows" {
			py = filepath.Join("..", "..", ".venv", "Scripts", "python.exe")
		}
		py, _ = filepath.Abs(py) // scripts run in temp dirs
	}
	if exec.Command(py, "-c", "import "+strings.Join(modules, ", ")).Run() != nil {
		t.Skipf("no Python with %s (set QVAULT_PYTHON or create .venv)", strings.Join(modules, ", "))
	}
	return py
}

// TestIndependentVerifier checks Q-Vault proofs with tools/independent_verify.py:
// a second implementation written from RFC 4998/3161 and FIPS 204/205, using
// asn1crypto and the OpenSSL command line instead of Q-Vault's Go code. It
// must accept genuine proofs (also after a renewal) and reject a changed
// file, a forged signature and the wrong key.
//
// Skipped where OpenSSL lacks ML-DSA (before 3.5), unless
// QVAULT_REQUIRE_INDEPENDENT=1 (set in CI so the check can't silently vanish).
func TestIndependentVerifier(t *testing.T) {
	py := venvPython(t, "asn1crypto")
	ossl := envOr("QVAULT_OPENSSL", "openssl")
	probe := exec.Command(ossl, "list", "-signature-algorithms")
	probe.Env = append(os.Environ(), "OPENSSL_CONF="+os.DevNull)
	if out, err := probe.CombinedOutput(); err != nil || !bytes.Contains(bytes.ToUpper(out), []byte("ML-DSA-87")) ||
		!bytes.Contains(bytes.ToUpper(out), []byte("SLH-DSA")) {
		if os.Getenv("QVAULT_REQUIRE_INDEPENDENT") == "1" {
			t.Fatalf("OpenSSL with ML-DSA and SLH-DSA (3.5+) is required: %v\n%s", err, out)
		}
		t.Skip("OpenSSL 3.5+ with ML-DSA/SLH-DSA not found (set QVAULT_OPENSSL)")
	}
	script, _ := filepath.Abs(filepath.Join("..", "..", "tools", "independent_verify.py"))

	dir := t.TempDir()
	srv := tsatest.New(t)
	roots := filepath.Join(dir, "tsa-roots", "root.pem")
	write(t, roots, string(srv.RootPEM))
	write(t, filepath.Join(dir, "docs", "offer.txt"), "offer letter, CTC Rs 18,00,000")
	write(t, filepath.Join(dir, "docs", "deed.txt"), "sale deed, plot 42")
	mustRun(t, dir, "keygen", "-no-passphrase", "-dir", mkdir(t, dir, "keys"))
	mustRun(t, dir, "keygen", "-no-passphrase", "-dir", mkdir(t, dir, "other"))
	tsaArgs := []string{"-tsa", srv.URL, "-tsa-roots", filepath.Dir(roots)}
	mustRun(t, dir, append(append([]string{"seal", "-key", filepath.Join("keys", "qvault.key"), "-no-pdf-check"}, tsaArgs...), "-out", "proofs", "docs")...)
	proofs, _ := filepath.Glob(filepath.Join(dir, "proofs", "offer.txt.*.ers"))
	if len(proofs) != 1 {
		t.Fatalf("want one offer proof, got %v", proofs)
	}
	proof := proofs[0]

	check := func(file, proof, pub, want string) {
		t.Helper()
		cmd := exec.Command(py, "-I", script, file, proof, pub, roots)
		cmd.Env = append(os.Environ(), "QVAULT_OPENSSL="+ossl)
		out, _ := cmd.CombinedOutput()
		if !strings.HasPrefix(string(out), want) {
			t.Fatalf("independent check of %s: want %q, got:\n%s", filepath.Base(file), want, out)
		}
	}
	offer, pub := filepath.Join(dir, "docs", "offer.txt"), filepath.Join(dir, "keys", "qvault.pub")
	check(offer, proof, pub, "VALID")
	check(filepath.Join(dir, "docs", "deed.txt"), proof, pub, "INVALID: file has changed")
	check(offer, proof, filepath.Join(dir, "other", "qvault.pub"), "INVALID: ML-DSA-87 (0) signature rejected")

	// Forge the ML-DSA signature: change one base64 character inside the seal
	// attribute (same length, so the DER stays well-formed).
	der, err := os.ReadFile(proof)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(der, []byte(`"mldsa87_sig":"`))
	if i < 0 {
		t.Fatal("no ML-DSA signature in the proof")
	}
	forged := bytes.Clone(der)
	at := i + len(`"mldsa87_sig":"`) + 100
	forged[at] = 'A' // another valid base64 character
	if der[at] == 'A' {
		forged[at] = 'B'
	}
	write(t, filepath.Join(dir, "forged.ers"), string(forged))
	check(offer, filepath.Join(dir, "forged.ers"), pub, "INVALID: ML-DSA-87 (0) signature rejected")

	// After a renewal the proof has two archive timestamps; both must check out.
	mustRun(t, dir, append(append([]string{"renew", "-key", filepath.Join("keys", "qvault.key")}, tsaArgs...), "proofs")...)
	check(offer, proof, pub, "VALID: hash tree, 2 timestamp(s)")
}

func mustRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, code := run(t, dir, args...); code != 0 {
		t.Fatalf("qvault %v: exit %d\n%s", args, code, out)
	}
}
