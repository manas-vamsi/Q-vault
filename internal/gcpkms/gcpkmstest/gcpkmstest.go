// Package gcpkmstest runs a fake Google Cloud KMS for tests. It speaks the
// real REST protocol and also plays Google's OAuth token endpoint, so the
// genuine Application Default Credentials flow (a service-account key file)
// runs end to end. It holds an ML-DSA-87 key (signs external μ) and an
// SLH-DSA-SHA2-128s key (signs whole messages, empty context), and can be
// told to misbehave.
package gcpkmstest

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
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

	"github.com/cloudflare/circl/sign/slhdsa"
)

// KeyName is the fake's ML-DSA-87 key version.
const KeyName = "projects/qvault-demo/locations/asia-south1/keyRings/qvault/cryptoKeys/sealing/cryptoKeyVersions/1"

// SLHKeyName is the fake's SLH-DSA-SHA2-128s key version.
const SLHKeyName = "projects/qvault-demo/locations/asia-south1/keyRings/qvault/cryptoKeys/sealing-slh/cryptoKeyVersions/1"

const token = "fake-access-token-for-tests"

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Request is one KMS call the fake received.
type Request struct {
	Method, Path, Authorization string
	Body                        map[string]any
}

// Server is a fake Cloud KMS holding an ML-DSA-87 and an SLH-DSA key version.
type Server struct {
	URL    string
	Pub    []byte // raw ML-DSA-87 public key
	SLHPub []byte // raw SLH-DSA-SHA2-128s public key (32 bytes)
	Creds  string // service-account key file for GOOGLE_APPLICATION_CREDENTIALS

	mu        sync.Mutex
	sk        *mldsa.PrivateKey
	slh       slhdsa.PrivateKey
	requests  []Request
	algorithm map[string]string // key version -> algorithm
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
	_, slh, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	slhPub, _ := slh.PublicKey().MarshalBinary()
	s := &Server{Pub: sk.PublicKey().Bytes(), SLHPub: slhPub, sk: sk, slh: slh, algorithm: map[string]string{
		KeyName:    "PQ_SIGN_ML_DSA_87_EXTERNAL_MU",
		SLHKeyName: "PQ_SIGN_SLH_DSA_SHA2_128S",
	}}
	srv := httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	s.Creds = writeCreds(t, srv.URL+"/token")
	return s
}

// Describe changes the algorithm GetPublicKey reports for the ML-DSA key.
func (s *Server) Describe(algorithm string) { s.DescribeKey(KeyName, algorithm) }

// DescribeKey changes the algorithm GetPublicKey reports for one key version.
func (s *Server) DescribeKey(name, algorithm string) { s.set(func() { s.algorithm[name] = algorithm }) }

// Misbehave sets a mode: "fail" answers every call with PERMISSION_DENIED,
// "other key" signs with a different key, "bad crc" corrupts the public key
// and signature checksums, "unverified" says the request checksum did not match, "other
// name" answers for another key version, "garbage key" returns an
// unreadable public key, "slow token" delays token replies by 2 s,
// "with context" makes SLH-DSA signatures with a non-empty context, "" behaves.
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
	mode, redirect := s.mode, s.redirect
	key := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/"), "/publicKey"), ":asymmetricSign")
	algorithm, known := s.algorithm[key]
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
	if !known {
		apiError(w, http.StatusNotFound, "NOT_FOUND", r.Method+" "+r.URL.Path)
		return
	}
	name := key
	if mode == "other name" {
		name = strings.TrimSuffix(key, "1") + "2"
	}
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/publicKey"):
		if r.URL.Query().Get("publicKeyFormat") != "NIST_PQC" {
			apiError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "publicKeyFormat is required for PQC algorithms")
			return
		}
		pub := s.Pub
		if key == SLHKeyName {
			pub = s.SLHPub
		}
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
	case r.Method == http.MethodPost && key == SLHKeyName && strings.HasSuffix(r.URL.Path, ":asymmetricSign"):
		s.signSLH(w, raw, name, mode)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":asymmetricSign"):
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

// signSLH answers asymmetricSign for the SLH-DSA key: pure SLH-DSA over
// the raw data with an empty context, as Cloud KMS documents it.
func (s *Server) signSLH(w http.ResponseWriter, raw []byte, name, mode string) {
	var req struct {
		Data    string `json:"data"`
		DataCRC string `json:"dataCrc32c"`
		Digest  any    `json:"digest"`
	}
	json.Unmarshal(raw, &req)
	data, err := base64.StdEncoding.DecodeString(req.Data)
	if err != nil || len(data) == 0 || req.Digest != nil {
		apiError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "SLH-DSA keys sign data, not a digest")
		return
	}
	sk, sigCtx := s.slh, []byte(nil)
	switch mode {
	case "other key":
		_, sk, _ = slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	case "with context":
		sigCtx = []byte("qvault-seal/v4")
	}
	sig, err := slhdsa.SignRandomized(&sk, rand.Reader, slhdsa.NewMessage(data), sigCtx)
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
		"verifiedDataCrc32c": mode != "unverified" && req.DataCRC == crc(data),
	})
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
