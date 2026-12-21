package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// TestForgedDeedDemo runs demo/forged_deed_demo.py end to end (with a fake
// timestamp service instead of DigiCert), so the sales demo can't silently
// break. The script itself checks that today's PDF check accepts both deeds
// and that Q-Vault accepts only the genuine one.
func TestForgedDeedDemo(t *testing.T) {
	py := os.Getenv("QVAULT_PYTHON")
	if py == "" {
		py = filepath.Join("..", "..", ".venv", "bin", "python")
		if runtime.GOOS == "windows" {
			py = filepath.Join("..", "..", ".venv", "Scripts", "python.exe")
		}
		py, _ = filepath.Abs(py) // the demo runs in a temp dir
	}
	if exec.Command(py, "-c", "import pyhanko").Run() != nil {
		t.Skip("no Python with pyHanko (set QVAULT_PYTHON or create .venv)")
	}
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	script, _ := filepath.Abs(filepath.Join("..", "..", "demo", "forged_deed_demo.py"))

	cmd := exec.Command(py, script, "--qvault", bin, "--tsa", srv.URL,
		"--tsa-roots", filepath.Join(dir, "tsa-roots"), "--out", filepath.Join(dir, "run"))
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("demo failed: %v\n%s", err, out)
	}
	for _, want := range []string{"Forged deed : signature VALID and TRUSTED", "INVALID: file has changed"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("demo output lacks %q:\n%s", want, out)
		}
	}
}

// TestHRDemo runs demo/hr_records_demo.py (scan, lock, seal, a disputed
// offer letter, HR unlock) against a local timestamp service.
func TestHRDemo(t *testing.T) {
	py := os.Getenv("QVAULT_PYTHON")
	if py == "" {
		py = filepath.Join("..", "..", ".venv", "bin", "python")
		if runtime.GOOS == "windows" {
			py = filepath.Join("..", "..", ".venv", "Scripts", "python.exe")
		}
		py, _ = filepath.Abs(py)
	}
	if exec.Command(py, "-c", "import pyhanko, pypdf").Run() != nil {
		t.Skip("no Python with pyHanko and pypdf (set QVAULT_PYTHON or create .venv)")
	}
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	script, _ := filepath.Abs(filepath.Join("..", "..", "demo", "hr_records_demo.py"))
	cmd := exec.Command(py, script, "--qvault", bin, "--tsa", srv.URL,
		"--tsa-roots", filepath.Join(dir, "tsa-roots"), "--out", filepath.Join(dir, "run"))
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("demo failed: %v\n%s", err, out)
	}
	for _, want := range []string{"4 sensitive (lock), 1 to seal only", "Aadhaar x1", "INVALID: file has changed", "Opened 4 files"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("demo output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "4987 1234 5679") {
		t.Fatal("demo printed an unmasked Aadhaar number")
	}
}
