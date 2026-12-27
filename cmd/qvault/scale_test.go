package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// TestScale times the real program on many files: seal, verify one proof,
// lock and unlock. It prints a table (also to the GitHub job summary) and
// fails if a step blows far past its budget, so a big slowdown can't slip in.
//
//	QVAULT_SCALE_FILES=1000000 QVAULT_SCALE_KB=50 go test ./cmd/qvault -run Scale -v -timeout 6h
//
// Defaults (2,000 files of 20 KB) keep CI fast; budgets scale with the count.
func TestScale(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	files, kb := envInt("QVAULT_SCALE_FILES", 2000), envInt("QVAULT_SCALE_KB", 20)
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	body := make([]byte, kb<<10)
	for i := range files {
		copy(body, fmt.Sprintf("document %d ", i)) // every file different
		p := filepath.Join(dir, "docs", fmt.Sprintf("d%04d", i/1000), fmt.Sprintf("f%07d.txt", i))
		if i%1000 == 0 {
			os.MkdirAll(filepath.Dir(p), 0o755)
		}
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustRun(t, dir, "keygen", "-no-passphrase", "-dir", mkdir(t, dir, "keys"))
	mustRun(t, dir, "lock-keygen", "-no-passphrase", "-dir", "keys")

	// Budgets: generous per-file allowances (slow CI disks, antivirus) plus a fixed start-up cost.
	perFile := func(ms float64) time.Duration {
		return time.Duration(float64(files)*ms*float64(time.Millisecond)) + 20*time.Second
	}
	type step struct {
		name   string
		args   []string
		budget time.Duration
	}
	first := filepath.Join("docs", "d0000", "f0000000.txt")
	steps := []step{
		{"seal", []string{"seal", "-key", filepath.Join("keys", "qvault.key"), "-no-pdf-check", "-tsa", srv.URL, "-tsa-roots", "tsa-roots", "-out", "proofs", "docs"}, perFile(15)},
		{"verify one proof", nil, 10 * time.Second},
		{"lock", []string{"lock", "-to", filepath.Join("keys", "lock.pub"), "-out", "locked", "docs"}, perFile(40)},
		{"unlock", []string{"unlock", "-key", filepath.Join("keys", "lock.key"), "-out", "opened", "locked"}, perFile(40)},
	}
	summary := fmt.Sprintf("### Scale test: %d files x %d KB (%s/%s, %d CPUs)\n\n| step | time | per 1,000 files | peak memory |\n|---|---|---|---|\n",
		files, kb, runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	for _, s := range steps {
		if s.args == nil { // the proof name holds the batch id, so find it now
			proofs, _ := filepath.Glob(filepath.Join(dir, "proofs", "d0000", "f0000000.txt.*.ers"))
			if len(proofs) != 1 {
				t.Fatalf("proof for %s not found", first)
			}
			s.args = []string{"verify", "-pub", filepath.Join("keys", "qvault.pub"), "-tsa-roots", "tsa-roots", first, proofs[0]}
		}
		cmd := exec.Command(bin, s.args...)
		cmd.Dir = dir
		start := time.Now()
		out, err := cmd.CombinedOutput()
		took := time.Since(start)
		if err != nil {
			t.Fatalf("%s failed: %v\n%s", s.name, err, out)
		}
		mem := peakMemory(cmd.ProcessState)
		per := "-"
		if s.name != "verify one proof" {
			per = (took * 1000 / time.Duration(files)).Round(time.Millisecond).String()
		}
		summary += fmt.Sprintf("| %s | %s | %s | %s |\n", s.name, took.Round(10*time.Millisecond), per, mem)
		if took > s.budget {
			t.Errorf("%s took %v, budget %v: a big slowdown", s.name, took, s.budget)
		}
	}
	t.Log("\n" + summary)
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			f.WriteString(summary + "\n")
			f.Close()
		}
	}
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}
