// Package merkle builds and checks SHA-384 hash trees exactly as RFC 4998
// (Evidence Record Syntax) section 4 defines them: at every node the child
// hashes are sorted in binary ascending order, concatenated and hashed, and a
// proof is a "reduced hash tree", a list of partial hash trees.
package merkle

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"slices"
)

// Build hashes data object groups into a tree. groups[i] holds the hashes of
// the data objects in group i (Q-Vault uses two: document and metadata).
// It returns the root and, per group, its reduced hash tree: the first list
// is the group's own hashes, each later list the sibling hashes one level up.
// An odd node at the end of a level joins the previous pair (a group of
// three), which RFC 4998 allows, so every list has at least one entry.
func Build(groups [][][]byte) (root []byte, rhts [][][][]byte, err error) {
	if len(groups) == 0 {
		return nil, nil, errors.New("merkle: no data")
	}
	level := make([][]byte, len(groups))
	pos := make([]int, len(groups))
	rhts = make([][][][]byte, len(groups))
	for i, g := range groups {
		// ponytail: groups of one would need RFC 4998's special first list; Q-Vault never makes them.
		if len(g) < 2 {
			return nil, nil, errors.New("merkle: each group needs at least two hashes")
		}
		first := sortedCopy(g)
		level[i] = hashSorted(first)
		rhts[i] = [][][]byte{first}
		pos[i] = i
	}
	for len(level) > 1 {
		parts := partition(len(level))
		next := make([][]byte, len(parts))
		parent := make([]int, len(level))
		for p, r := range parts {
			next[p] = hashSorted(level[r[0]:r[1]])
			for k := r[0]; k < r[1]; k++ {
				parent[k] = p
			}
		}
		for i, k := range pos {
			r := parts[parent[k]]
			var sib [][]byte
			for j := r[0]; j < r[1]; j++ {
				if j != k {
					sib = append(sib, level[j])
				}
			}
			rhts[i] = append(rhts[i], sortedCopy(sib))
			pos[i] = parent[k]
		}
		level = next
	}
	return level[0], rhts, nil
}

// partition splits n nodes into pairs, with a final group of three if n is odd.
func partition(n int) [][2]int {
	var parts [][2]int
	for j := 0; j < n; j += 2 {
		if n-j == 3 {
			return append(parts, [2]int{j, n})
		}
		parts = append(parts, [2]int{j, j + 2})
	}
	return parts
}

// Root follows RFC 4998 section 4.3: h must be in the first list; each list
// (plus the hash computed so far) is sorted, concatenated and hashed.
// An empty reduced hash tree means the timestamp covers h directly.
func Root(h []byte, rht [][][]byte) ([]byte, error) {
	if len(rht) == 0 {
		return h, nil
	}
	if !slices.ContainsFunc(rht[0], func(x []byte) bool { return bytes.Equal(x, h) }) {
		return nil, errors.New("hash is not in the first list of the reduced hash tree")
	}
	cur := hashSorted(rht[0])
	for _, list := range rht[1:] {
		cur = hashSorted(append(slices.Clone(list), cur))
	}
	return cur, nil
}

// Sum is the tree's hash function H.
func Sum(b []byte) []byte {
	h := sha512.Sum384(b)
	return h[:]
}

func hashSorted(hs [][]byte) []byte {
	h := sha512.New384()
	for _, x := range sortedCopy(hs) {
		h.Write(x)
	}
	return h.Sum(nil)
}

func sortedCopy(hs [][]byte) [][]byte {
	out := slices.Clone(hs)
	slices.SortFunc(out, bytes.Compare)
	return out
}
