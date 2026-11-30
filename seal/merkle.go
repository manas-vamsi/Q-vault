// Package seal builds hash trees over documents, signs the root with hybrid
// post-quantum signatures, and verifies per-document evidence.
package seal

import (
	"bytes"
	"crypto/sha512"
)

// Domain-separation prefixes (as in RFC 9162). Without them a 96-byte file
// made of two sibling hashes would hash to their parent node and "verify"
// with a shortened path. This deliberately departs from plain RFC 4998
// hashing; how we encode it in real ERS is part of the format ADR.
const (
	leafPrefix = 0x00
	nodePrefix = 0x01
)

// leafHash turns a document's SHA-384 into a tree leaf.
func leafHash(docHash []byte) []byte {
	h := sha512.New384()
	h.Write([]byte{leafPrefix})
	h.Write(docHash)
	return h.Sum(nil)
}

// nodeHash combines two children. They are sorted in binary ascending order
// first (as RFC 4998 §4.2 does), so a proof needs no left/right flags.
func nodeHash(a, b []byte) []byte {
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	h := sha512.New384()
	h.Write([]byte{nodePrefix})
	h.Write(a)
	h.Write(b)
	return h.Sum(nil)
}

// BuildTree returns the root over the document hashes and, for each one, the
// sibling hashes needed to recompute that root. An odd node at any level is
// carried up unchanged, so its proof simply has no entry for that level.
func BuildTree(docHashes [][]byte) (root []byte, proofs [][][]byte) {
	if len(docHashes) == 0 {
		return nil, nil
	}
	proofs = make([][][]byte, len(docHashes))
	// owners[i] lists the original leaf indexes under node i of the current level.
	level := make([][]byte, len(docHashes))
	owners := make([][]int, len(docHashes))
	for i, d := range docHashes {
		level[i] = leafHash(d)
		owners[i] = []int{i}
	}
	for len(level) > 1 {
		var next [][]byte
		var nextOwners [][]int
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				nextOwners = append(nextOwners, owners[i])
				continue
			}
			for _, leaf := range owners[i] {
				proofs[leaf] = append(proofs[leaf], level[i+1])
			}
			for _, leaf := range owners[i+1] {
				proofs[leaf] = append(proofs[leaf], level[i])
			}
			next = append(next, nodeHash(level[i], level[i+1]))
			nextOwners = append(nextOwners, append(append([]int{}, owners[i]...), owners[i+1]...))
		}
		level, owners = next, nextOwners
	}
	return level[0], proofs
}

// RootFromProof recomputes the root from a document hash and its sibling path.
func RootFromProof(docHash []byte, path [][]byte) []byte {
	cur := leafHash(docHash)
	for _, sib := range path {
		cur = nodeHash(cur, sib)
	}
	return cur
}
