// Package kmstest runs a fake AWS KMS endpoint for tests. It speaks the real
// wire protocol (AWS JSON 1.1), so tests drive it through the genuine AWS
// SDK client. It holds one ML-DSA-87 key that signs external-mu requests,
// and the two halves of a Lock key: an ML-KEM-1024 key (Decapsulate) and a
// P-384 key (DeriveSharedSecret), like KMS. It can be told to misbehave.
package kmstest

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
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
	Operation     string // "Sign", "GetPublicKey", "Decapsulate", "DeriveSharedSecret"
	Authorization string // the SigV4 header, which names the region
	Body          map[string]any
}

// Server is a fake KMS holding one ML-DSA-87 key.
type Server struct {
	URL    string
	KeyARN string
	Pub    []byte // raw ML-DSA-87 public key

	// The Lock key's two halves.
	MLKEMKeyARN string
	ECDHKeyARN  string

	mu       sync.Mutex
	sk       *mldsa.PrivateKey
	dk       *mlkem.DecapsulationKey1024
	ek       *ecdh.PrivateKey
	requests []Request
	describe map[string][2]string // key ARN -> key spec, key usage
	failWith string               // AWS error type returned by every call
	mode     string               // "", "other key", "garbage key", "alias id"
}

// New starts a fake KMS that is stopped when the test ends.
func New(t *testing.T) *Server {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdh.P384().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		KeyARN:      "arn:aws:kms:ap-south-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
		MLKEMKeyARN: "arn:aws:kms:ap-south-1:111122223333:key/2234abcd-12ab-34cd-56ef-1234567890ab",
		ECDHKeyARN:  "arn:aws:kms:ap-south-1:111122223333:key/3234abcd-12ab-34cd-56ef-1234567890ab",
		Pub:         sk.PublicKey().Bytes(),
		sk:          sk,
		dk:          dk,
		ek:          ek,
	}
	s.describe = map[string][2]string{
		s.KeyARN:      {"ML_DSA_87", "SIGN_VERIFY"},
		s.MLKEMKeyARN: {"ML_KEM_1024", "ENCAPSULATE_DECAPSULATE"},
		s.ECDHKeyARN:  {"ECC_NIST_P384", "KEY_AGREEMENT"},
	}
	srv := httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Describe changes what GetPublicKey reports about the signing key.
func (s *Server) Describe(keySpec, keyUsage string) { s.DescribeKey(s.KeyARN, keySpec, keyUsage) }

// DescribeKey changes what GetPublicKey reports about one key.
func (s *Server) DescribeKey(arn, keySpec, keyUsage string) {
	s.set(func() { s.describe[arn] = [2]string{keySpec, keyUsage} })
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
	// No connection reuse: the SDK can close a pooled connection while
	// draining a reply whose call context was just cancelled, and the next
	// call then fails on it. Real AWS hides this with retries; tests run
	// with AWS_MAX_ATTEMPTS=1, so they would fail now and then.
	w.Header().Set("Connection", "close")
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	json.Unmarshal(raw, &body)
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")

	s.mu.Lock()
	s.requests = append(s.requests, Request{Operation: op, Authorization: r.Header.Get("Authorization"), Body: body})
	failWith, mode := s.failWith, s.mode
	keyID, _ := body["KeyId"].(string)
	desc, known := s.describe[keyID]
	if !known && op == "GetPublicKey" { // the signing tests look keys up by alias or bare ID
		desc, keyID = s.describe[s.KeyARN], s.KeyARN
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	if failWith != "" {
		awsError(w, failWith, "simulated by kmstest")
		return
	}
	switch op {
	case "GetPublicKey":
		der, err := s.publicKeyDER(keyID)
		if err != nil {
			awsError(w, "KMSInternalException", err.Error())
			return
		}
		switch mode {
		case "garbage key":
			der = []byte("not a public key")
		case "alias id":
			keyID = "alias/qvault-sealing"
		}
		json.NewEncoder(w).Encode(map[string]any{
			"KeyId": keyID, "PublicKey": der, "KeySpec": desc[0], "KeyUsage": desc[1],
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
	case "Decapsulate":
		ct, err := decodeBase64(str(body["SharedSecretCiphertextBlob"]))
		if err != nil || keyID != s.MLKEMKeyARN || body["EncapsulationAlgorithm"] != "ML_KEM" {
			awsError(w, "ValidationException", "kmstest decapsulates only ML_KEM with its ML-KEM-1024 key ARN")
			return
		}
		dk := s.dk
		if mode == "other key" {
			dk, _ = mlkem.GenerateKey1024()
		}
		ss, err := dk.Decapsulate(ct)
		if err != nil {
			awsError(w, "InvalidCiphertextException", err.Error())
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"KeyId": keyID, "SharedSecret": ss, "EncapsulationAlgorithm": "ML_KEM"})
	case "DeriveSharedSecret":
		der, err := decodeBase64(str(body["PublicKey"]))
		if err != nil || keyID != s.ECDHKeyARN || body["KeyAgreementAlgorithm"] != "ECDH" {
			awsError(w, "ValidationException", "kmstest does only ECDH with its P-384 key ARN")
			return
		}
		parsed, err := x509.ParsePKIXPublicKey(der)
		ecPub, ok := parsed.(*ecdsa.PublicKey)
		if err != nil || !ok {
			awsError(w, "ValidationException", "peer public key is not an EC SubjectPublicKeyInfo")
			return
		}
		peer, err := ecPub.ECDH()
		if err != nil {
			awsError(w, "ValidationException", err.Error())
			return
		}
		ek := s.ek
		if mode == "other key" {
			ek, _ = ecdh.P384().GenerateKey(nil)
		}
		ss, err := ek.ECDH(peer)
		if err != nil {
			awsError(w, "ValidationException", err.Error())
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"KeyId": keyID, "SharedSecret": ss, "KeyAgreementAlgorithm": "ECDH", "KeyOrigin": "AWS_KMS"})
	default:
		awsError(w, "UnknownOperationException", op)
	}
}

// publicKeyDER is a key's SubjectPublicKeyInfo, as KMS returns it.
func (s *Server) publicKeyDER(arn string) ([]byte, error) {
	switch arn {
	case s.MLKEMKeyARN:
		return asn1.Marshal(struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}{
			pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}},
			asn1.BitString{Bytes: s.dk.EncapsulationKey().Bytes(), BitLength: 8 * mlkem.EncapsulationKeySize1024},
		})
	case s.ECDHKeyARN:
		return x509.MarshalPKIXPublicKey(s.ek.PublicKey())
	}
	return x509.MarshalPKIXPublicKey(s.sk.PublicKey())
}

func str(v any) string { s, _ := v.(string); return s }

func awsError(w http.ResponseWriter, typ, msg string) {
	w.Header().Set("X-Amzn-ErrorType", typ)
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"__type": typ, "message": msg})
}

func decodeBase64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
