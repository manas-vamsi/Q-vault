package rekor_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/rekor"
	"github.com/manas-vamsi/Q-vault/internal/rekor/rekortest"
)

func TestPublishAndVerify(t *testing.T) {
	log := rekortest.New(t)
	head := []byte("chain head hash")
	e, err := rekor.Client{URL: log.URL, Key: log.Key}.Publish(context.Background(), head)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rekor.Verify(e, head, log.Key); err != nil {
		t.Fatal(err)
	}

	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tests := []struct {
		name   string
		mutate func(e *rekor.Entry)
		data   []byte
		key    *ecdsa.PublicKey
	}{
		{"different data", nil, []byte("other head"), log.Key},
		{"different log key", nil, head, &otherKey.PublicKey},
		{"wrong index", func(e *rekor.Entry) { e.Verification.InclusionProof.LogIndex-- }, head, log.Key},
		{"rewritten root", func(e *rekor.Entry) {
			e.Verification.InclusionProof.RootHash = "00" + e.Verification.InclusionProof.RootHash[2:]
		}, head, log.Key},
		{"backdated time", func(e *rekor.Entry) { e.IntegratedTime -= 86400 }, head, log.Key},
		{"dropped proof hash", func(e *rekor.Entry) {
			h := e.Verification.InclusionProof.Hashes
			e.Verification.InclusionProof.Hashes = h[:len(h)-1]
		}, head, log.Key},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := *e
			if tc.mutate != nil {
				tc.mutate(&c)
			}
			if _, err := rekor.Verify(&c, tc.data, tc.key); err == nil {
				t.Fatal("expected verification to fail")
			}
		})
	}
}

func TestPinnedKeyParses(t *testing.T) {
	if rekor.PublicKey() == nil {
		t.Fatal("no pinned key")
	}
}
