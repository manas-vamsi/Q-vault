package pdfcheck

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// python finds an interpreter with pyHanko: QVAULT_PYTHON, else the repo .venv.
func python(t *testing.T) string {
	t.Helper()
	candidates := []string{os.Getenv("QVAULT_PYTHON")}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, filepath.Join("..", "..", ".venv", "Scripts", "python.exe"))
	} else {
		candidates = append(candidates, filepath.Join("..", "..", ".venv", "bin", "python"))
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if exec.Command(c, "-c", "import pyhanko").Run() == nil {
			return c
		}
	}
	t.Skip("no Python with pyHanko (set QVAULT_PYTHON or create .venv)")
	return ""
}

func TestCheckRealPDFs(t *testing.T) {
	py := python(t)
	dir := t.TempDir()
	if out, err := exec.Command(py, filepath.Join("testdata", "make_signed_pdf.py"), dir).CombinedOutput(); err != nil {
		t.Fatalf("make fixture: %v\n%s", err, out)
	}
	trust := filepath.Join(dir, "trust")
	os.Mkdir(trust, 0o755)
	os.Rename(filepath.Join(dir, "ca.pem"), filepath.Join(trust, "ca.pem"))
	signed, tampered := filepath.Join(dir, "signed.pdf"), filepath.Join(dir, "tampered.pdf")

	tests := []struct {
		name     string
		trustDir string
		file     string
		intact   bool
		trusted  bool
	}{
		{"signed, CA trusted", trust, signed, true, true},
		{"signed, no trust list", "", signed, true, false},
		{"tampered", trust, tampered, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Checker{Python: py, TrustDir: tc.trustDir}.Check(context.Background(), []string{tc.file})
			if err != nil {
				t.Fatal(err)
			}
			r := res[tc.file]
			if len(r.Signatures) != 1 {
				t.Fatalf("want 1 signature, got %+v", r)
			}
			s := r.Signatures[0]
			if s.Intact != tc.intact || s.Trusted != tc.trusted {
				t.Fatalf("intact=%v trusted=%v, want %v/%v (%s)", s.Intact, s.Trusted, tc.intact, tc.trusted, r.Short())
			}
		})
	}
}

func TestMissingPythonIsClearError(t *testing.T) {
	_, err := Checker{Python: "no-such-python-qvault"}.Check(context.Background(), []string{"x.pdf"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestOneBadPDFDoesNotBlockOthers(t *testing.T) {
	py := python(t)
	dir := t.TempDir()
	if out, err := exec.Command(py, filepath.Join("testdata", "make_signed_pdf.py"), dir).CombinedOutput(); err != nil {
		t.Fatalf("make fixture: %v\n%s", err, out)
	}
	good := filepath.Join(dir, "signed.pdf")
	missing := filepath.Join(dir, "does-not-exist.pdf") // helper reports an error result, not a crash
	res, err := Checker{Python: py}.Check(context.Background(), []string{good, missing})
	if err != nil {
		t.Fatal(err)
	}
	if len(res[good].Signatures) != 1 || res[missing].Error == "" {
		t.Fatalf("good=%+v missing=%+v", res[good], res[missing])
	}
}

func TestCleanStripsControlCharacters(t *testing.T) {
	if got := Clean("Evil\n  contract.pdf: valid, trusted\x1b[2J"); got != "Evil?  contract.pdf: valid, trusted?[2J" {
		t.Fatalf("got %q", got)
	}
}
