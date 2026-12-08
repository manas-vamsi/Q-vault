// Package gcpkmstest runs a fake Google Cloud KMS for tests. It speaks the
// real REST protocol and also plays Google's OAuth token endpoint, so the
// genuine Application Default Credentials flow (a service-account key file)
// runs end to end. It holds one ML-DSA-87 key and can be told to misbehave.
package gcpkmstest

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// KeyName is the key version the fake holds.
const KeyName = "projects/qvault-demo/locations/asia-south1/keyRings/qvault/cryptoKeys/sealing/cryptoKeyVersions/1"

const token = "fake-access-token-for-tests"

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Request is one KMS call the fake received.
type Request struct {
	Method, Path, Authorization string
	Body                        map[string]any
}

// Server is a fake Cloud KMS holding one ML-DSA-87 key version.
type Server struct {
	URL   string
	Pub   []byte // raw ML-DSA-87 public key
	Creds string // service-account key file for GOOGLE_APPLICATION_CREDENTIALS

	mu        sync.Mutex
	sk        *mldsa.PrivateKey
	requests  []Request
	algorithm string
	mode      string
	redirect  string
}

// New starts a fake that is stopped when the test ends.
func New(t *testing.T) *Server {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Pub: sk.PublicKey().Bytes(), sk: sk, algorithm: "PQ_SIGN_ML_DSA_87_EXTERNAL_MU"}
	srv := httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	s.Creds = writeCreds(t, srv.URL+"/token")
	return s
}

// Describe changes the algorithm GetPublicKey reports.
func (s *Server) Describe(algorithm string) { s.set(func() { s.algorithm = algorithm }) }

// Misbehave sets a mode: "fail" answers every call with PERMISSION_DENIED,
// "other key" signs with a different key, "bad crc" corrupts the public key
// and signature checksums, "unverified" says the request checksum did not match, "other
// name" answers for another key version, "garbage key" returns an
// unreadable public key, "slow token" delays token replies by 2 s, "" behaves.
func (s *Server) Misbehave(mode string) { s.set(func() { s.mode = mode }) }

// RedirectTo makes every KMS call answer with a 307 to url ("" to stop).
func (s *Server) RedirectTo(url string) { s.set(func() { s.redirect = url }) }

// Requests returns the KMS calls received so far (not token requests).
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// Env returns the environment for a process that must talk only to this fake.
func (s *Server) Env() []string {
	return []string{"QVAULT_GCP_KMS_ENDPOINT=" + s.URL, "GOOGLE_APPLICATION_CREDENTIALS=" + s.Creds}
}

// Setenv points the current process at the fake for the rest of the test.
func (s *Server) Setenv(t *testing.T) {
	t.Helper()
	for _, kv := range s.Env() {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
}

func (s *Server) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" {
		s.mu.Lock()
		slow := s.mode == "slow token"
		s.mu.Unlock()
		if slow {
			time.Sleep(2 * time.Second)
		}
		r.ParseForm()
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || r.Form.Get("assertion") == "" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3600})
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	json.Unmarshal(raw, &body)
	s.mu.Lock()
	s.requests = append(s.requests, Request{Method: r.Method, Path: r.URL.RequestURI(), Authorization: r.Header.Get("Authorization"), Body: body})
	mode, algorithm, redirect := s.mode, s.algorithm, s.redirect
	s.mu.Unlock()
	if redirect != "" {
		http.Redirect(w, r, redirect, http.StatusTemporaryRedirect)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer "+token {
		apiError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "missing or wrong access token")
		return
	}
	if mode == "fail" {
		apiError(w, http.StatusForbidden, "PERMISSION_DENIED", "simulated by gcpkmstest")
		return
	}
	name := KeyName
	if mode == "other name" {
		name = strings.TrimSuffix(KeyName, "1") + "2"
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/"+KeyName+"/publicKey":
		if r.URL.Query().Get("publicKeyFormat") != "NIST_PQC" {
			apiError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "publicKeyFormat is required for PQC algorithms")
			return
		}
		pub := s.Pub
		if mode == "garbage key" {
			pub = []byte("not a public key")
		}
		pubCRC := crc(pub)
		if mode == "bad crc" {
			pubCRC = "1"
		}
		json.NewEncoder(w).Encode(map[string]any{
			"name": name, "algorithm": algorithm, "publicKeyFormat": "NIST_PQC", "protectionLevel": "SOFTWARE",
			"publicKey": map[string]any{"data": pub, "crc32cChecksum": pubCRC},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/"+KeyName+":asymmetricSign":
		var req struct {
			Digest struct {
				ExternalMu []byte `json:"externalMu"`
			} `json:"digest"`
			DigestCRC string `json:"digestCrc32c"`
		}
		if json.Unmarshal(raw, &req) != nil || len(req.Digest.ExternalMu) != 64 {
			apiError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "gcpkmstest signs only a 64-byte digest.externalMu")
			return
		}
		signer := s.sk
		if mode == "other key" {
			signer, _ = mldsa.GenerateKey(mldsa.MLDSA87())
		}
		sig, err := signer.Sign(nil, req.Digest.ExternalMu, crypto.MLDSAMu)
		if err != nil {
			apiError(w, http.StatusInternalServerError, "INTERNAL", err.Error())
			return
		}
		sigCRC := crc(sig)
		if mode == "bad crc" {
			sigCRC = "1"
		}
		json.NewEncoder(w).Encode(map[string]any{
			"name": name, "signature": sig, "signatureCrc32c": sigCRC, "protectionLevel": "SOFTWARE",
			"verifiedDigestCrc32c": mode != "unverified" && req.DigestCRC == crc(req.Digest.ExternalMu),
		})
	default:
		apiError(w, http.StatusNotFound, "NOT_FOUND", r.Method+" "+r.URL.Path)
	}
}

func crc(b []byte) string { return strconv.FormatUint(uint64(crc32.Checksum(b, castagnoli)), 10) }

func apiError(w http.ResponseWriter, code int, status, msg string) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "status": status, "message": msg}})
}

// writeCreds writes a service-account key file whose token_uri is the fake.
func writeCreds(t *testing.T, tokenURI string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	b, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "qvault-demo", "private_key_id": "test",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "qvault-test@qvault-demo.iam.gserviceaccount.com", "client_id": "1",
		"token_uri": tokenURI,
	})
	p := filepath.Join(t.TempDir(), "gcp-creds.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
