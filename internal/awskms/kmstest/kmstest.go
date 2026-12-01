// Package kmstest runs a fake AWS KMS endpoint for tests. It speaks the real
// wire protocol (AWS JSON 1.1), so tests drive it through the genuine AWS
// SDK client, and it holds one ML-DSA-87 key that signs external-mu requests
// like KMS does. It can be told to misbehave.
package kmstest

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Request is one call the fake received.
type Request struct {
	Operation     string // "Sign" or "GetPublicKey"
	Authorization string // the SigV4 header, which names the region
	Body          map[string]any
}

// Server is a fake KMS holding one ML-DSA-87 key.
type Server struct {
	URL    string
	KeyARN string
	Pub    []byte // raw ML-DSA-87 public key

	mu       sync.Mutex
	sk       *mldsa.PrivateKey
	requests []Request
	keySpec  string
	keyUsage string
	failWith string // AWS error type returned by every call
	mode     string // "", "other key", "garbage key"
}

// New starts a fake KMS that is stopped when the test ends.
func New(t *testing.T) *Server {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		KeyARN:   "arn:aws:kms:ap-south-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
		Pub:      sk.PublicKey().Bytes(),
		sk:       sk,
		keySpec:  "ML_DSA_87",
		keyUsage: "SIGN_VERIFY",
	}
	srv := httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Describe changes what GetPublicKey reports about the key.
func (s *Server) Describe(keySpec, keyUsage string) {
	s.set(func() { s.keySpec, s.keyUsage = keySpec, keyUsage })
}

// FailWith makes every call return this AWS error type ("" to stop).
func (s *Server) FailWith(awsError string) { s.set(func() { s.failWith = awsError }) }

// Misbehave sets a mode: "other key" signs with a different key,
// "garbage key" returns an unreadable public key, "alias id" answers
// GetPublicKey with an alias instead of the key ARN, "" behaves.
func (s *Server) Misbehave(mode string) { s.set(func() { s.mode = mode }) }

// Requests returns the calls received so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// Count returns how many calls of one operation were received.
func (s *Server) Count(operation string) int {
	n := 0
	for _, r := range s.Requests() {
		if r.Operation == operation {
			n++
		}
	}
	return n
}

func (s *Server) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// Env returns the environment for a process that must talk only to this
// fake: dummy credentials, this endpoint, no instance metadata, no retries,
// and none of the developer's own AWS settings.
func (s *Server) Env() []string {
	none := filepath.Join(os.TempDir(), "qvault-kmstest-no-such-file")
	return []string{
		"AWS_ENDPOINT_URL_KMS=" + s.URL,
		"AWS_ACCESS_KEY_ID=AKIAFAKEFAKEFAKEFAKE",
		"AWS_SECRET_ACCESS_KEY=fake-secret-for-tests-only",
		"AWS_REGION=ap-south-1",
		"AWS_EC2_METADATA_DISABLED=true",
		"AWS_MAX_ATTEMPTS=1",
		"AWS_CONFIG_FILE=" + none,
		"AWS_SHARED_CREDENTIALS_FILE=" + none,
		// Blank out anything the developer's own shell may carry.
		"AWS_PROFILE=", "AWS_SESSION_TOKEN=", "AWS_DEFAULT_REGION=", "AWS_ENDPOINT_URL=",
	}
}

// Setenv points the current process at the fake for the rest of the test.
func (s *Server) Setenv(t *testing.T) {
	t.Helper()
	for _, kv := range s.Env() {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	json.Unmarshal(raw, &body)
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")

	s.mu.Lock()
	s.requests = append(s.requests, Request{Operation: op, Authorization: r.Header.Get("Authorization"), Body: body})
	failWith, mode, keySpec, keyUsage := s.failWith, s.mode, s.keySpec, s.keyUsage
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	if failWith != "" {
		awsError(w, failWith, "simulated by kmstest")
		return
	}
	switch op {
	case "GetPublicKey":
		der, err := x509.MarshalPKIXPublicKey(s.sk.PublicKey())
		if err != nil {
			awsError(w, "KMSInternalException", err.Error())
			return
		}
		keyID := s.KeyARN
		switch mode {
		case "garbage key":
			der = []byte("not a public key")
		case "alias id":
			keyID = "alias/qvault-sealing"
		}
		json.NewEncoder(w).Encode(map[string]any{
			"KeyId": keyID, "PublicKey": der, "KeySpec": keySpec, "KeyUsage": keyUsage,
			"SigningAlgorithms": []string{"ML_DSA_SHAKE_256"},
		})
	case "Sign":
		msg, _ := body["Message"].(string)
		mu, err := decodeBase64(msg)
		if err != nil || body["MessageType"] != "EXTERNAL_MU" || body["SigningAlgorithm"] != "ML_DSA_SHAKE_256" || len(mu) != 64 {
			awsError(w, "ValidationException", "kmstest signs only 64-byte EXTERNAL_MU with ML_DSA_SHAKE_256")
			return
		}
		signer := s.sk
		if mode == "other key" {
			signer, _ = mldsa.GenerateKey(mldsa.MLDSA87())
		}
		sig, err := signer.Sign(nil, mu, crypto.MLDSAMu)
		if err != nil {
			awsError(w, "KMSInternalException", err.Error())
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"KeyId": s.KeyARN, "Signature": sig, "SigningAlgorithm": "ML_DSA_SHAKE_256"})
	default:
		awsError(w, "UnknownOperationException", op)
	}
}

func awsError(w http.ResponseWriter, typ, msg string) {
	w.Header().Set("X-Amzn-ErrorType", typ)
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"__type": typ, "message": msg})
}

func decodeBase64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
