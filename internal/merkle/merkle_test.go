package merkle

import (
	"bytes"
	"crypto/sha512"
	"fmt"
	"testing"
)

func digests(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		d := sha512.Sum384([]byte(fmt.Sprintf("doc-%d", i)))
		out[i] = d[:]
	}
	return out
}

func TestEveryProofReachesRoot(t *testing.T) {
	for n := 1; n <= 17; n++ {
		ds := digests(n)
		root, proofs, err := Build(ds)
		if err != nil {
			t.Fatal(err)
		}
		for i, d := range ds {
			if got := RootFromProof(d, proofs[i]); !bytes.Equal(got, root) {
				t.Fatalf("n=%d leaf %d: proof does not reach root", n, i)
			}
		}
	}
}

func TestTamperedDigestFails(t *testing.T) {
	ds := digests(5)
	root, proofs, _ := Build(ds)
	bad := append([]byte{}, ds[2]...)
	bad[0] ^= 1
	if bytes.Equal(RootFromProof(bad, proofs[2]), root) {
		t.Fatal("tampered digest still matched root")
	}
}

func TestEmptyIsError(t *testing.T) {
	if _, _, err := Build(nil); err == nil {
		t.Fatal("expected error for no leaves")
	}
}
