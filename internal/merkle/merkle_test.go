package merkle

import (
	"bytes"
	"fmt"
	"testing"
)

func groups(n int) [][][]byte {
	out := make([][][]byte, n)
	for i := range out {
		out[i] = [][]byte{Sum([]byte(fmt.Sprintf("doc-%d", i))), Sum([]byte(fmt.Sprintf("meta-%d", i)))}
	}
	return out
}

func TestEveryMemberReachesRoot(t *testing.T) {
	for n := 1; n <= 17; n++ {
		gs := groups(n)
		root, rhts, err := Build(gs)
		if err != nil {
			t.Fatal(err)
		}
		for i, g := range gs {
			for _, h := range g {
				got, err := Root(h, rhts[i])
				if err != nil || !bytes.Equal(got, root) {
					t.Fatalf("n=%d group %d: %v", n, i, err)
				}
			}
			for _, list := range rhts[i] {
				if len(list) == 0 {
					t.Fatalf("n=%d group %d: empty partial hash tree", n, i)
				}
			}
		}
	}
}

// TestRFC4998Figure1 rebuilds the RFC's example by hand: the root of groups
// {h1-group} and {h2-group} must be H(sorted(leaf1, leaf2)).
func TestRFC4998Figure1Shape(t *testing.T) {
	gs := groups(2)
	root, _, _ := Build(gs)
	l1, l2 := hashSorted(gs[0]), hashSorted(gs[1])
	if !bytes.Equal(root, hashSorted([][]byte{l2, l1})) {
		t.Fatal("root is not H(sorted concat of the two leaves)")
	}
}

func TestTamperedHashFails(t *testing.T) {
	gs := groups(5)
	_, rhts, _ := Build(gs)
	bad := bytes.Clone(gs[2][0])
	bad[0] ^= 1
	if _, err := Root(bad, rhts[2]); err == nil {
		t.Fatal("tampered hash accepted")
	}
}

func TestBadInput(t *testing.T) {
	if _, _, err := Build(nil); err == nil {
		t.Fatal("expected error for no groups")
	}
	if _, _, err := Build([][][]byte{{Sum([]byte("x"))}}); err == nil {
		t.Fatal("expected error for a one-member group")
	}
	if r, err := Root([]byte("h"), nil); err != nil || string(r) != "h" {
		t.Fatal("empty reduced hash tree must return h itself")
	}
}
