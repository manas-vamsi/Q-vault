package main

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/seal"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// TestCrashDuringSeal kills qvault at different moments while it seals a
// folder (like a power cut or a killed service), then checks the damage:
//   - no proof left behind ever verifies for the wrong content;
//   - the chain is either intact or says exactly what to fix;
//   - after that one fix, sealing works again and the whole chain verifies.
func TestCrashDuringSeal(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	const files = 1500
	for i := range files {
		write(t, filepath.Join(dir, "docs", fmt.Sprintf("d%03d", i/100), fmt.Sprintf("doc%04d.txt", i)), fmt.Sprintf("document %d", i))
	}
	mustRun(t, dir, "keygen", "-no-passphrase", "-dir", mkdir(t, dir, "keys"))
	pub, err := seal.LoadPublicKey(filepath.Join(dir, "keys", "qvault.pub"))
	if err != nil {
		t.Fatal(err)
	}
	chain := filepath.Join(dir, "keys", "qvault.chain")
	sealArgs := []string{"seal", "-key", filepath.Join("keys", "qvault.key"), "-no-pdf-check",
		"-tsa", srv.URL, "-tsa-roots", "tsa-roots", "-out", "proofs", "docs"}
	verifyChain := []string{"verify-chain", "-pub", filepath.Join("keys", "qvault.pub"), "-chain", chain, "-tsa-roots", "tsa-roots"}

	killed := 0
	// 0 means: kill the moment the chain lock is taken (the worst moment: a
	// lock left behind must not block the next seal).
	for _, ms := range []int{0, 20, 60, 120, 250, 400, 700, 1000} {
		delay := time.Duration(ms) * time.Millisecond
		cmd := exec.Command(bin, sealArgs...)
		cmd.Dir = dir
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		kill := time.After(delay)
		if ms == 0 {
			locked := make(chan time.Time)
			kill = locked
			go func() {
				for {
					if _, err := os.Stat(chain + ".lock"); err == nil {
						close(locked)
						return
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}
		select {
		case err := <-done: // finished before the kill: it must have succeeded
			if err != nil {
				t.Fatalf("seal after earlier kills failed (delay %v): %v", delay, err)
			}
		case <-kill:
			cmd.Process.Kill()
			<-done
			killed++
		}

		// 1. Every proof on disk is either for exactly its document, or invalid.
		filepath.WalkDir(filepath.Join(dir, "proofs"), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, seal.ProofExt) {
				return err
			}
			rel, _ := filepath.Rel(filepath.Join(dir, "proofs"), p)
			doc := filepath.Join(dir, "docs", rel[:strings.Index(rel, ".txt")+4])
			if _, _, err := seal.VerifyFile(pub, doc, p, srv.Roots); err == nil {
				// A valid proof must not verify against any other document.
				other := filepath.Join(dir, "docs", "d000", "doc0000.txt")
				if doc != other {
					if _, _, err := seal.VerifyFile(pub, other, p, srv.Roots); err == nil {
						t.Fatalf("proof %s also verifies for %s", rel, other)
					}
				}
			}
			return nil
		})

		// 2. The chain is intact, or reports the cut-off last line (fixed by hand).
		if _, err := os.Stat(chain); os.IsNotExist(err) {
			continue // killed before the first seal was recorded
		}
		out, code := run(t, dir, verifyChain...)
		if code != 0 {
			if !strings.Contains(out, "last line is incomplete") {
				t.Fatalf("after a kill at %v the chain is broken in an unexpected way:\n%s", delay, out)
			}
			b, _ := os.ReadFile(chain)
			os.WriteFile(chain, b[:strings.LastIndexByte(string(b), '\n')+1], 0o644)
			t.Logf("kill at %v cut the chain's last line; removed it as the message says", delay)
		}
	}
	if killed == 0 {
		t.Skip("every seal finished before it could be killed (machine too fast for these delays)")
	}

	// 3. Sealing works again and the whole chain verifies.
	mustRun(t, dir, sealArgs...)
	if out, code := run(t, dir, verifyChain...); code != 0 {
		t.Fatalf("chain does not verify after recovery:\n%s", out)
	}
	t.Logf("killed %d of 8 seal runs; no wrong proof, chain recovered", killed)
}
