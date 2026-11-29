package seal

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/tsa"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// sealedChain seals the same folder three times into one chain.
func sealedChain(t *testing.T) (pub *PublicKey, chain string, roots *tsatest.Server) {
	t.Helper()
	k, _ := GenerateKey()
	srv := tsatest.New(t)
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "a.txt"), []byte("a"), 0o644)
	chain = filepath.Join(t.TempDir(), "qvault.chain")
	opts := Options{TSA: tsa.Client{URL: srv.URL}, ChainFile: chain}
	for i := 0; i < 3; i++ {
		if _, err := SealDir(context.Background(), k, docs, filepath.Join(t.TempDir(), "p"), opts); err != nil {
			t.Fatal(err)
		}
	}
	return k.Public(), chain, srv
}

func TestChainVerifies(t *testing.T) {
	pub, chain, srv := sealedChain(t)
	rep, err := VerifyChain(pub, chain, srv.Roots)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Seals != 3 || rep.Timestamps != 3 || len(rep.Head) == 0 {
		t.Fatalf("unexpected report %+v", rep)
	}
}

func TestChainTamperingFails(t *testing.T) {
	pub, chain, srv := sealedChain(t)
	orig, _ := os.ReadFile(chain)
	lines := bytes.Split(bytes.TrimSpace(orig), []byte("\n"))

	tests := []struct {
		name  string
		lines [][]byte
		want  string
	}{
		{"middle seal removed", [][]byte{lines[0], lines[2]}, "missing or out of order"},
		{"seals reordered", [][]byte{lines[0], lines[2], lines[1]}, "missing or out of order"},
		{"first seal dropped", [][]byte{lines[1], lines[2]}, "missing or out of order"},
		{"root rewritten", [][]byte{lines[0], bytes.Replace(lines[1], []byte(`"root":"`), []byte(`"root":"AAAA`), 1), lines[2]}, "seal #1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bad := filepath.Join(t.TempDir(), "bad.chain")
			os.WriteFile(bad, append(bytes.Join(tc.lines, []byte("\n")), '\n'), 0o644)
			_, err := VerifyChain(pub, bad, srv.Roots)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestChainLockBlocksSecondSealer(t *testing.T) {
	k, _ := GenerateKey()
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "a.txt"), []byte("a"), 0o644)
	chain := filepath.Join(t.TempDir(), "qvault.chain")
	os.WriteFile(chain+".lock", nil, 0o600)
	_, err := SealDir(context.Background(), k, docs, filepath.Join(t.TempDir(), "p"), Options{ChainFile: chain})
	if err == nil || !strings.Contains(err.Error(), "another seal is running") {
		t.Fatalf("got %v", err)
	}
}
