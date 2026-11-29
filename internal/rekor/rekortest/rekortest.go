// Package rekortest runs a minimal fake Rekor log for tests: it accepts
// hashedrekord entries and returns receipts with real inclusion proofs,
// checkpoints and signed entry timestamps.
package rekortest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Server is a fake log. Key verifies its receipts.
type Server struct {
	URL string
	Key *ecdsa.PublicKey
}

// New starts a fake log pre-filled with a few unrelated entries.
func New(t *testing.T) *Server {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	id := sha256.Sum256(der)
	logID := hex.EncodeToString(id[:])

	var mu sync.Mutex
	var leaves [][]byte
	for i := 0; i < 4; i++ {
		l := sha256.Sum256([]byte(fmt.Sprintf("\x00other entry %d", i)))
		leaves = append(leaves, l[:])
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		if json.Unmarshal(body, &req) != nil || req["kind"] != "hashedrekord" {
			http.Error(w, "bad entry", http.StatusBadRequest)
			return
		}
		canon, _ := json.Marshal(req)
		mu.Lock()
		leaf := sha256.Sum256(append([]byte{0}, canon...))
		leaves = append(leaves, leaf[:])
		idx, size := len(leaves)-1, len(leaves)
		root := mth(leaves)
		proof := path(idx, leaves)
		mu.Unlock()

		cpText := fmt.Sprintf("fake.log - 1\n%d\n%s\n", size, base64.StdEncoding.EncodeToString(root))
		d := sha256.Sum256([]byte(cpText))
		cpSig, _ := ecdsa.SignASN1(rand.Reader, key, d[:])
		cp := cpText + "\n— fake.log " + base64.StdEncoding.EncodeToString(append(id[:4], cpSig...)) + "\n"

		e := map[string]any{
			"body": base64.StdEncoding.EncodeToString(canon), "integratedTime": time.Now().Unix(),
			"logID": logID, "logIndex": idx,
		}
		set, _ := json.Marshal(struct {
			Body           string `json:"body"`
			IntegratedTime int64  `json:"integratedTime"`
			LogID          string `json:"logID"`
			LogIndex       int64  `json:"logIndex"`
		}{e["body"].(string), e["integratedTime"].(int64), logID, int64(idx)})
		sd := sha256.Sum256(set)
		setSig, _ := ecdsa.SignASN1(rand.Reader, key, sd[:])
		hashes := make([]string, len(proof))
		for i, p := range proof {
			hashes[i] = hex.EncodeToString(p)
		}
		e["verification"] = map[string]any{
			"inclusionProof": map[string]any{
				"checkpoint": cp, "hashes": hashes, "logIndex": idx,
				"rootHash": hex.EncodeToString(root), "treeSize": size,
			},
			"signedEntryTimestamp": base64.StdEncoding.EncodeToString(setSig),
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{fmt.Sprintf("uuid%d", idx): e})
	}))
	t.Cleanup(srv.Close)
	return &Server{URL: srv.URL, Key: &key.PublicKey}
}

// mth and path follow RFC 6962 section 2.1.
func mth(d [][]byte) []byte {
	if len(d) == 1 {
		return d[0]
	}
	k := split(len(d))
	return node(mth(d[:k]), mth(d[k:]))
}

func path(m int, d [][]byte) [][]byte {
	if len(d) <= 1 {
		return nil
	}
	k := split(len(d))
	if m < k {
		return append(path(m, d[:k]), mth(d[k:]))
	}
	return append(path(m-k, d[k:]), mth(d[:k]))
}

func split(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

func node(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}
