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
	opts := Options{TSA: tsa.Client{URL: srv.URL, Roots: srv.Roots}, ChainFile: chain}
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
	running, err := openChain(chain) // a seal in progress
	if err != nil {
		t.Fatal(err)
	}
	_, err = SealDir(context.Background(), k, docs, filepath.Join(t.TempDir(), "p"), Options{ChainFile: chain})
	if err == nil || !strings.Contains(err.Error(), "another seal is running") {
		t.Fatalf("got %v", err)
	}
	// Once it ends (or dies: the OS drops the lock), the leftover lock file
	// must not block the next seal.
	running.close()
	client, _ := newTSA(t)
	if _, err := SealDir(context.Background(), k, docs, filepath.Join(t.TempDir(), "p"), Options{TSA: client, ChainFile: chain}); err != nil {
		t.Fatalf("seal after the lock was released: %v", err)
	}
}

func TestChainRobustness(t *testing.T) {
	client, roots := newTSA(t)
	k, _ := GenerateKey()
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "a.txt"), []byte("a"), 0o644)
	chain := filepath.Join(t.TempDir(), "qvault.chain")
	sealOnce := func() error {
		_, err := SealDir(context.Background(), k, docs, filepath.Join(t.TempDir(), "p"), Options{TSA: client, ChainFile: chain})
		return err
	}
	if err := sealOnce(); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(chain)

	t.Run("torn last line is reported, not glued onto", func(t *testing.T) {
		os.WriteFile(chain, append(append([]byte{}, good...), []byte(`{"seq":1,"pre`)...), 0o644)
		if err := sealOnce(); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Fatalf("got %v", err)
		}
		os.WriteFile(chain, good, 0o644)
	})

	t.Run("blank lines are ignored", func(t *testing.T) {
		os.WriteFile(chain, append(append([]byte{}, good...), '\n'), 0o644)
		if _, err := VerifyChain(k.Public(), chain, roots); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(chain, good, 0o644)
	})

	t.Run("head from another key is not extended", func(t *testing.T) {
		other, _ := GenerateKey()
		_, err := SealDir(context.Background(), other, docs, filepath.Join(t.TempDir(), "p"), Options{TSA: client, ChainFile: chain})
		if err == nil || !strings.Contains(err.Error(), "not a valid seal from this key") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("ChainHas", func(t *testing.T) {
		seals, _ := readChain(chain)
		if err := ChainHas(chain, &seals[0]); err != nil {
			t.Fatal(err)
		}
		forged := seals[0]
		forged.Leaves++
		if err := ChainHas(chain, &forged); err == nil {
			t.Fatal("forged seal reported as in chain")
		}
	})
}

func TestChainAndAnchorErrors(t *testing.T) {
	k, _ := GenerateKey()
	dir := t.TempDir()
	missing := filepath.Join(dir, "none.chain")
	empty := filepath.Join(dir, "empty.chain")
	os.WriteFile(empty, nil, 0o644)
	garbage := filepath.Join(dir, "garbage.chain")
	os.WriteFile(garbage, []byte("not json\n"), 0o644)

	for name, chain := range map[string]string{"missing": missing, "empty": empty, "garbage": garbage} {
		t.Run("VerifyChain "+name, func(t *testing.T) {
			if _, err := VerifyChain(k.Public(), chain, nil); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if _, err := PublishHead(context.Background(), empty, filepath.Join(dir, "a.anchors"), "x", nil); err == nil {
		t.Fatal("published the head of an empty chain")
	}
	if err := ChainHas(empty, &Seal{Seq: 3}); err == nil {
		t.Fatal("seal reported in an empty chain")
	}
	emptyAnchors := filepath.Join(dir, "empty.anchors")
	os.WriteFile(emptyAnchors, nil, 0o644)
	for name, anchors := range map[string]string{"missing": filepath.Join(dir, "none.anchors"), "empty": emptyAnchors, "garbage": garbage} {
		t.Run("VerifyAnchors "+name, func(t *testing.T) {
			if _, err := VerifyAnchors(empty, anchors, nil); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}
