package seal

// Bounded exhaustive verification of the seal chain and public-log anchors.
//
// Universe of seals, all validly signed with the SAME key (a thief holds it):
//   H0..H3  the genuine chain
//   A0..A2  a chain the thief built from scratch
//   F2, F3  a fork the thief grew from the genuine H1
// An anchors file (kept off the machine) holds a public-log receipt for H2.
//
// Properties, checked for EVERY sequence of 1 to 4 seals from the 9-seal
// universe (7,380 sequences), on the real VerifyChain and VerifyAnchors.
// Takes about 5 minutes, so it runs only with QVAULT_VERIFY=1:
//   P1  VerifyChain accepts  =>  the sequence is a well-formed chain
//       (#0..#k, each linked to the one before).
//   P2  VerifyChain and VerifyAnchors both accept  =>  the sequence begins
//       H0, H1, H2: the publicly anchored history can't be dropped, cut or
//       replaced, even by someone with the key.
// Assumptions (not checked here): the signatures, SHA-384 and the public log
// are secure, and the anchors file is kept where the thief can't change it.
// The checker is shown to be able to fail against a verifier that checks
// signatures only.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/rekor"
	"github.com/manas-vamsi/Q-vault/internal/rekor/rekortest"
)

type namedSeal struct {
	name string
	s    Seal
}

// chainUniverse builds the genuine chain, the thief's chain and fork, and an
// anchors file for H2.
func chainUniverse(t *testing.T) (pub *PublicKey, roots *x509.CertPool, universe []namedSeal, anchors string, logKey *rekortestKey) {
	t.Helper()
	k, _ := GenerateKey()
	client, roots := newTSA(t)
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "deed.txt"), []byte("deed"), 0o644)
	dir := t.TempDir()
	sealInto := func(chain string, times int) {
		for i := 0; i < times; i++ {
			if _, err := SealDir(context.Background(), k, docs, t.TempDir(), Options{TSA: client, ChainFile: chain}); err != nil {
				t.Fatal(err)
			}
		}
	}
	read := func(chain string) []Seal {
		s, err := readChain(chain)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	genuine := filepath.Join(dir, "genuine.chain")
	sealInto(genuine, 3)
	log := rekortest.New(t)
	anchors = filepath.Join(dir, "genuine.anchors")
	if _, err := PublishHead(context.Background(), genuine, anchors, "fake", rekor.Client{URL: log.URL, Key: log.Key}); err != nil {
		t.Fatal(err)
	}
	sealInto(genuine, 1)
	H := read(genuine)

	thief := filepath.Join(dir, "thief.chain")
	os.WriteFile(filepath.Join(docs, "deed.txt"), []byte("backdated deed"), 0o644)
	sealInto(thief, 3)
	A := read(thief)

	fork := filepath.Join(dir, "fork.chain")
	writeChain(t, fork, H[:2])
	sealInto(fork, 2)
	F := read(fork)[2:]

	for i, s := range H {
		universe = append(universe, namedSeal{fmt.Sprintf("H%d", i), s})
	}
	for i, s := range A {
		universe = append(universe, namedSeal{fmt.Sprintf("A%d", i), s})
	}
	for i, s := range F {
		universe = append(universe, namedSeal{fmt.Sprintf("F%d", i+2), s})
	}
	return k.Public(), roots, universe, anchors, &rekortestKey{log}
}

type rekortestKey struct{ log *rekortest.Server }

func writeChain(t *testing.T, path string, seals []Seal) {
	t.Helper()
	var b bytes.Buffer
	for _, s := range seals {
		line, _ := json.Marshal(s)
		b.Write(append(line, '\n'))
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

type chainVerifier func(pub *PublicKey, path string, roots *x509.CertPool) (ChainReport, error)

// findChainViolation checks P1 and P2 for every sequence of 1..maxLen seals.
func findChainViolation(t *testing.T, verify chainVerifier, maxLen int) (bad string, checked int) {
	pub, roots, universe, anchors, lk := chainUniverse(t)
	path := filepath.Join(t.TempDir(), "candidate.chain")
	var seq []int
	var walk func()
	walk = func() {
		if bad != "" {
			return
		}
		if len(seq) > 0 {
			checked++
			seals := make([]Seal, len(seq))
			names := make([]string, len(seq))
			for i, j := range seq {
				seals[i], names[i] = universe[j].s, universe[j].name
			}
			writeChain(t, path, seals)
			if _, err := verify(pub, path, roots); err == nil {
				if !wellFormed(seals) {
					bad = fmt.Sprintf("P1: chain check accepted %v", names)
					return
				}
				if _, err := VerifyAnchors(path, anchors, lk.log.Key); err == nil && !startsWithAnchored(names) {
					bad = fmt.Sprintf("P2: chain and public-log checks accepted %v", names)
					return
				}
			}
		}
		if len(seq) == maxLen {
			return
		}
		for i := range universe {
			seq = append(seq, i)
			walk()
			seq = seq[:len(seq)-1]
		}
	}
	walk()
	return bad, checked
}

func wellFormed(seals []Seal) bool {
	var prev []byte
	for i, s := range seals {
		if s.Seq != uint64(i) || !bytes.Equal(s.Prev, prev) {
			return false
		}
		prev = s.Hash()
	}
	return true
}

func startsWithAnchored(names []string) bool {
	return len(names) >= 3 && names[0] == "H0" && names[1] == "H1" && names[2] == "H2"
}

// requireFullVerification skips the slow exhaustive checks unless asked for.
func requireFullVerification(t *testing.T) {
	if os.Getenv("QVAULT_VERIFY") == "" {
		t.Skip("exhaustive chain verification (~5 min): run with QVAULT_VERIFY=1")
	}
}

func TestVerifyChainExhaustive(t *testing.T) {
	requireFullVerification(t)
	bad, n := findChainViolation(t, VerifyChain, 4)
	if bad != "" {
		t.Fatalf("COUNTEREXAMPLE: %s", bad)
	}
	t.Logf("checked %d chains built from genuine, thief and fork seals: P1 and P2 hold for all", n)
}

// TestChainVerifierCanFail: a verifier that only checks signatures must be
// caught, or the exhaustive check proves nothing.
func TestChainVerifierCanFail(t *testing.T) {
	requireFullVerification(t)
	signaturesOnly := func(pub *PublicKey, path string, _ *x509.CertPool) (ChainReport, error) {
		seals, err := readChain(path)
		if err != nil {
			return ChainReport{}, err
		}
		for i := range seals {
			if err := verifySeal(pub, &seals[i]); err != nil {
				return ChainReport{}, err
			}
		}
		return ChainReport{Seals: len(seals)}, nil
	}
	bad, _ := findChainViolation(t, signaturesOnly, 2)
	if bad == "" {
		t.Fatal("the checker missed a verifier that ignores the chain links")
	}
	t.Logf("checker caught the planted bug: %s", bad)
}
