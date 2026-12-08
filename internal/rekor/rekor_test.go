package rekor_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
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
			// Flip the first byte (setting it to 00 is a no-op 1 time in 256).
			r := e.Verification.InclusionProof.RootHash
			first := "00"
			if r[:2] == "00" {
				first = "ff"
			}
			e.Verification.InclusionProof.RootHash = first + r[2:]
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

func TestPublishBadServers(t *testing.T) {
	good := rekortest.New(t)
	tests := map[string]http.HandlerFunc{
		"server error":  func(w http.ResponseWriter, _ *http.Request) { http.Error(w, strings.Repeat("x", 5000), 500) },
		"garbage reply": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(201); w.Write([]byte("{")) },
		"two entries":   func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(201); w.Write([]byte(`{"a":{},"b":{}}`)) },
		"unverifiable": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(201)
			w.Write([]byte(`{"a":{"body":"e30="}}`))
		},
		"redirect to other": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, good.URL, http.StatusTemporaryRedirect)
		},
	}
	for name, h := range tests {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			_, err := rekor.Client{URL: srv.URL, Key: good.Key}.Publish(context.Background(), []byte("head"))
			if err == nil {
				t.Fatal("expected error")
			}
			if len(err.Error()) > 1000 {
				t.Fatalf("error message not truncated (%d bytes)", len(err.Error()))
			}
		})
	}
	if _, err := rekor.ParsePublicKey([]byte("not pem")); err == nil {
		t.Fatal("bad PEM accepted")
	}
}
