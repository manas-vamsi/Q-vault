package seal

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/rekor"
	"github.com/manas-vamsi/Q-vault/internal/rekor/rekortest"
)

func TestAnchorsDetectRewrittenHistory(t *testing.T) {
	client, roots := newTSA(t)
	k, _ := GenerateKey()
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "a.txt"), []byte("a"), 0o644)
	dir := t.TempDir()
	chain, anchors := filepath.Join(dir, "qvault.chain"), filepath.Join(dir, "qvault.anchors")
	log := rekortest.New(t)
	pubLog := rekor.Client{URL: log.URL, Key: log.Key}

	seal := func() {
		t.Helper()
		if _, err := SealDir(context.Background(), k, docs, t.TempDir(), Options{TSA: client, ChainFile: chain}); err != nil {
			t.Fatal(err)
		}
	}
	seal()
	seal()
	if _, err := PublishHead(context.Background(), chain, anchors, "fake", pubLog); err != nil {
		t.Fatal(err)
	}
	seal()
	if _, err := PublishHead(context.Background(), chain, anchors, "fake", pubLog); err != nil {
		t.Fatal(err)
	}

	rep, err := VerifyAnchors(chain, anchors, log.Key)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Anchors != 2 || rep.LastSeq != 2 {
		t.Fatalf("unexpected report %+v", rep)
	}

	orig, _ := os.ReadFile(chain)
	lines := bytes.Split(bytes.TrimSpace(orig), []byte("\n"))

	t.Run("chain cut after publishing", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "cut.chain")
		os.WriteFile(bad, append(bytes.Join(lines[:2], []byte("\n")), '\n'), 0o644)
		_, err := VerifyAnchors(bad, anchors, log.Key)
		if err == nil || !strings.Contains(err.Error(), "chain was cut") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("history rebuilt with the stolen key", func(t *testing.T) {
		// A thief with the key builds a brand-new, internally valid chain.
		fake := filepath.Join(t.TempDir(), "fake.chain")
		os.WriteFile(filepath.Join(docs, "a.txt"), []byte("backdated document"), 0o644)
		for i := 0; i < 3; i++ {
			if _, err := SealDir(context.Background(), k, docs, t.TempDir(), Options{TSA: client, ChainFile: fake}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := VerifyChain(k.Public(), fake, roots); err != nil {
			t.Fatalf("fake chain should look valid on its own: %v", err)
		}
		_, err := VerifyAnchors(fake, anchors, log.Key)
		if err == nil || !strings.Contains(err.Error(), "rewritten") {
			t.Fatalf("got %v", err)
		}
	})
}
