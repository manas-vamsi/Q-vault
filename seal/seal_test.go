package seal

import (
	"bytes"
	"crypto/sha512"
	"fmt"
	"strings"
	"testing"
	"time"
)

func leaves(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		h := sha512.Sum384([]byte(fmt.Sprintf("doc-%d", i)))
		out[i] = h[:]
	}
	return out
}

func TestEveryLeafProofRebuildsRoot(t *testing.T) {
	for n := 1; n <= 17; n++ {
		ls := leaves(n)
		root, proofs := BuildTree(ls)
		for i, l := range ls {
			if !bytes.Equal(RootFromProof(l, proofs[i]), root) {
				t.Fatalf("n=%d leaf %d: proof does not rebuild root", n, i)
			}
			other := sha512.Sum384([]byte("tampered"))
			if bytes.Equal(RootFromProof(other[:], proofs[i]), root) {
				t.Fatalf("n=%d leaf %d: tampered leaf accepted", n, i)
			}
		}
	}
}

// A 96-byte "document" built from a leaf and its sibling must not verify
// with the shortened path (leaf/node confusion, found in review).
func TestNodeAsDocumentForgeryRejected(t *testing.T) {
	ls := leaves(4)
	root, proofs := BuildTree(ls)
	a, b := leafHash(ls[0]), proofs[0][0]
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	forged := sha512.Sum384(append(append([]byte{}, a...), b...))
	if bytes.Equal(RootFromProof(forged[:], proofs[0][1:]), root) {
		t.Fatal("forged node-preimage document verified")
	}
	withPrefix := sha512.Sum384(append(append([]byte{nodePrefix}, a...), b...))
	if bytes.Equal(RootFromProof(withPrefix[:], proofs[0][1:]), root) {
		t.Fatal("forged prefixed node-preimage document verified")
	}
}

func TestKeysSaveLoadRoundTrip(t *testing.T) {
	k, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pub, priv := dir+"/q.pub", dir+"/q.key"
	if err := k.Save(pub, priv); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(pub, priv); err == nil {
		t.Fatal("second Save overwrote existing keys")
	}
	sk, err := LoadPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := LoadPublic(pub)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := Seal(sk, []string{"x"}, leaves(1), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(pk, leaves(1)[0], &evs[0]); err != nil {
		t.Fatalf("reloaded keys don't round-trip: %v", err)
	}
}

func TestSealThenVerify(t *testing.T) {
	k, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	ls := leaves(5)
	names := []string{"a.pdf", "b.pdf", "c.pdf", "d.pdf", "e.pdf"}
	evs, err := Seal(k, names, ls, time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}

	pubOnly := &Keys{MLDSAPub: k.MLDSAPub, SLHDSAPub: k.SLHDSAPub}
	for i := range evs {
		st, err := Verify(pubOnly, ls[i], &evs[i])
		if err != nil {
			t.Fatalf("%s: %v", names[i], err)
		}
		if st.SealedAt != "2026-11-29T00:00:00Z" {
			t.Fatalf("sealed_at = %s", st.SealedAt)
		}
	}

	tests := []struct {
		name string
		keys *Keys
		hash []byte
		ev   func() *Evidence
		want string
	}{
		{"changed document", pubOnly, leaves(6)[5], func() *Evidence { return &evs[0] }, "does not match"},
		{"evidence for another document", pubOnly, ls[0], func() *Evidence { return &evs[1] }, "does not match"},
		{"tampered statement", pubOnly, ls[0], func() *Evidence {
			e := evs[0]
			e.Statement = bytes.Replace(e.Statement, []byte("2026"), []byte("2020"), 1)
			return &e
		}, "ML-DSA signature invalid"},
		{"missing SLH-DSA signature", pubOnly, ls[0], func() *Evidence {
			e := evs[0]
			e.Signatures = map[string][]byte{AlgMLDSA: e.Signatures[AlgMLDSA]}
			return &e
		}, "SLH-DSA signature invalid"},
		{"wrong sealer key", otherKeys(t), ls[0], func() *Evidence { return &evs[0] }, "signature invalid"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(tc.keys, tc.hash, tc.ev())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func otherKeys(t *testing.T) *Keys {
	k, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
