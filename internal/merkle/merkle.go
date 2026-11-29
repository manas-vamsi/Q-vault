// Package merkle builds SHA-384 Merkle trees with inclusion proofs.
// Leaves and inner nodes use different prefixes (as in RFC 6962), so an
// inner node can never be passed off as a leaf.
package merkle

import (
	"crypto/sha512"
	"errors"
)

const (
	leafPrefix = 0x00
	nodePrefix = 0x01
)

// Step is one sibling hash on the path from a leaf to the root.
// Left reports whether the sibling sits on the left side.
type Step struct {
	Hash []byte `json:"hash"`
	Left bool   `json:"left"`
}

// LeafHash turns a document digest into a tree leaf.
func LeafHash(digest []byte) []byte {
	return sum(leafPrefix, digest)
}

func nodeHash(left, right []byte) []byte {
	return sum(nodePrefix, left, right)
}

func sum(prefix byte, parts ...[]byte) []byte {
	h := sha512.New384()
	h.Write([]byte{prefix})
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// Build returns the root over the given document digests and one inclusion
// proof per digest (same order). An odd node at the end of a level is carried
// up unchanged.
func Build(digests [][]byte) (root []byte, proofs [][]Step, err error) {
	if len(digests) == 0 {
		return nil, nil, errors.New("merkle: no leaves")
	}
	level := make([][]byte, len(digests))
	pos := make([]int, len(digests))
	for i, d := range digests {
		level[i] = LeafHash(d)
		pos[i] = i
	}
	proofs = make([][]Step, len(digests))

	for len(level) > 1 {
		for i, p := range pos {
			switch {
			case p%2 == 1:
				proofs[i] = append(proofs[i], Step{Hash: level[p-1], Left: true})
			case p+1 < len(level):
				proofs[i] = append(proofs[i], Step{Hash: level[p+1], Left: false})
			}
			pos[i] = p / 2
		}
		next := make([][]byte, 0, (len(level)+1)/2)
		for j := 0; j < len(level); j += 2 {
			if j+1 < len(level) {
				next = append(next, nodeHash(level[j], level[j+1]))
			} else {
				next = append(next, level[j])
			}
		}
		level = next
	}
	return level[0], proofs, nil
}

// RootFromProof recomputes the root from a document digest and its proof.
func RootFromProof(digest []byte, proof []Step) []byte {
	h := LeafHash(digest)
	for _, s := range proof {
		if s.Left {
			h = nodeHash(s.Hash, h)
		} else {
			h = nodeHash(h, s.Hash)
		}
	}
	return h
}
