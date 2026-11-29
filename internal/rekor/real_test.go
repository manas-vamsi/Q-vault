package rekor

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestRealRekorReceipt checks our SET, inclusion-proof and checkpoint code
// against a genuine receipt from rekor.sigstore.dev (testdata, fetched once),
// using the pinned key. It runs offline.
func TestRealRekorReceipt(t *testing.T) {
	b, err := os.ReadFile("testdata/real_entry.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]Entry
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var e Entry
	for _, v := range m {
		e = v
	}
	key := PublicKey()
	if err := checkSET(&e, key); err != nil {
		t.Fatal(err)
	}
	ip := e.Verification.InclusionProof
	body, _ := base64.StdEncoding.DecodeString(e.Body)
	leaf := sha256.Sum256(append([]byte{0}, body...))
	root, _ := hex.DecodeString(ip.RootHash)
	proof := make([][]byte, len(ip.Hashes))
	for i, h := range ip.Hashes {
		proof[i], _ = hex.DecodeString(h)
	}
	if !inclusionOK(leaf[:], ip.LogIndex, ip.TreeSize, proof, root) {
		t.Fatal("real inclusion proof rejected")
	}
	id, _ := hex.DecodeString(e.LogID)
	if err := checkCheckpoint(ip.Checkpoint, ip.TreeSize, root, id[:4], key); err != nil {
		t.Fatal(err)
	}
}
