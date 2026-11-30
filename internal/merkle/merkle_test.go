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

func TestTreeEdgeCases(t *testing.T) {
	t.Run("group with two identical hashes", func(t *testing.T) {
		h := Sum([]byte("same"))
		root, rhts, err := Build([][][]byte{{h, h}})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Root(h, rhts[0]); err != nil || !bytes.Equal(got, root) {
			t.Fatal("identical hashes in a group broke the proof")
		}
	})
	t.Run("identical groups", func(t *testing.T) {
		g := [][]byte{Sum([]byte("doc")), Sum([]byte("meta"))}
		root, rhts, _ := Build([][][]byte{g, g, g})
		for i := range rhts {
			if got, err := Root(g[0], rhts[i]); err != nil || !bytes.Equal(got, root) {
				t.Fatalf("group %d: %v", i, err)
			}
		}
	})
	t.Run("1000 groups: every proof reaches the root, proofs stay short", func(t *testing.T) {
		gs := groups(1000)
		root, rhts, _ := Build(gs)
		for i, g := range gs {
			got, err := Root(g[1], rhts[i])
			if err != nil || !bytes.Equal(got, root) {
				t.Fatalf("group %d: %v", i, err)
			}
			if len(rhts[i]) > 12 { // 1 group list + about log2(1000) levels
				t.Fatalf("group %d: proof has %d lists", i, len(rhts[i]))
			}
		}
	})
	t.Run("proof for one tree does not fit another", func(t *testing.T) {
		a, ra, _ := Build(groups(5))
		b, _, _ := Build(groups(6))
		got, _ := Root(groups(5)[2][0], ra[2])
		if !bytes.Equal(got, a) || bytes.Equal(got, b) {
			t.Fatal("proof matched the wrong tree")
		}
	})
}
