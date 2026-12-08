package gcpkms_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/gcpkms"
	"github.com/manas-vamsi/Q-vault/internal/gcpkms/gcpkmstest"
)

var mu64 = bytes.Repeat([]byte{0xA5}, 64)

func TestOpenAndSign(t *testing.T) {
	srv := gcpkmstest.New(t)
	srv.Setenv(t)
	ctx := context.Background()

	s, err := gcpkms.Open(ctx, " "+gcpkmstest.KeyName+"\n") // pasted with stray whitespace
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PublicKey(), srv.Pub) || s.KeyName() != gcpkmstest.KeyName {
		t.Fatalf("Open returned key %q with a different public key", s.KeyName())
	}
	sig, err := s.SignMu(ctx, mu64)
	if err != nil {
		t.Fatalf("SignMu: %v", err)
	}
	if len(sig) != 4627 {
		t.Fatalf("signature is %d bytes, want 4627 (ML-DSA-87)", len(sig))
	}

	reqs := srv.Requests()
	if len(reqs) != 2 || reqs[0].Method != "GET" || reqs[1].Method != "POST" {
		t.Fatalf("unexpected calls: %+v", reqs)
	}
	if !strings.HasSuffix(reqs[0].Path, "/publicKey?publicKeyFormat=NIST_PQC") {
		t.Fatalf("public key not requested in NIST_PQC format: %s", reqs[0].Path)
	}
	digest, _ := reqs[1].Body["digest"].(map[string]any)
	// μ goes in digest.externalMu unchanged, with its checksum; nothing else.
	if digest["externalMu"] != base64.StdEncoding.EncodeToString(mu64) || reqs[1].Body["digestCrc32c"] == nil || len(reqs[1].Body) != 2 {
		t.Fatalf("unexpected sign request: %+v", reqs[1].Body)
	}
	for _, r := range reqs {
		if r.Authorization != "Bearer fake-access-token-for-tests" {
			t.Fatalf("request without the OAuth token: %+v", r)
		}
	}
}

// TestSignatureIsOverMu signs μ for a message and context, computed here
// independently (FIPS 204 Algorithm 7 line 6), and checks the result is an
// ordinary ML-DSA-87 signature of that message.
func TestSignatureIsOverMu(t *testing.T) {
	srv := gcpkmstest.New(t)
	srv.Setenv(t)
	s, _ := gcpkms.Connect(context.Background(), gcpkmstest.KeyName)
	msg, sigCtx := []byte("sale deed, plot 42"), "qvault-seal/v4"
	h := sha3.NewSHAKE256()
	h.Write(sha3.SumSHAKE256(srv.Pub, 64))
	h.Write(append([]byte{0, byte(len(sigCtx))}, sigCtx...))
	h.Write(msg)
	mu := make([]byte, 64)
	h.Read(mu)
	sig, err := s.SignMu(context.Background(), mu)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := mldsa.NewPublicKey(mldsa.MLDSA87(), srv.Pub)
	if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: sigCtx}); err != nil {
		t.Fatalf("not a signature of the message: %v", err)
	}
}

func TestConnectMakesNoCallUntilSigning(t *testing.T) {
	srv := gcpkmstest.New(t)
	srv.Setenv(t)
	s, err := gcpkms.Connect(context.Background(), gcpkmstest.KeyName)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(srv.Requests()); n != 0 {
		t.Fatalf("Connect made %d KMS calls; daily use must need only useToSign", n)
	}
	if _, err := s.SignMu(context.Background(), mu64); err != nil {
		t.Fatal(err)
	}
	if reqs := srv.Requests(); len(reqs) != 1 || reqs[0].Method != "POST" {
		t.Fatalf("unexpected calls: %+v", reqs)
	}
}

func TestKeyNameMustBeAFullVersion(t *testing.T) {
	srv := gcpkmstest.New(t)
	srv.Setenv(t)
	for _, name := range []string{
		"",
		"projects/p/locations/l/keyRings/r/cryptoKeys/k", // no version: could change under us
		"projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/latest",
		"projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1/../../other/cryptoKeyVersions/1",
		"projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1?x=y",
		"https://cloudkms.googleapis.com/v1/projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
		"projects/../locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
		"projects/Upper-Case/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
	} {
		if _, err := gcpkms.Connect(context.Background(), name); err == nil || !strings.Contains(err.Error(), "full key version name") {
			t.Errorf("%q: got %v", name, err)
		}
	}
	if len(srv.Requests()) != 0 {
		t.Fatal("a rejected name still reached KMS")
	}
}

func TestEndpointMustBeHTTPS(t *testing.T) {
	srv := gcpkmstest.New(t)
	srv.Setenv(t)
	for _, e := range []string{"http://kms.example.com", "http://localhost:9", "ftp://127.0.0.1", "https://host/v1", "not a url",
		"https://host#frag", "https://user:secret@host"} {
		t.Setenv(gcpkms.EndpointEnv, e)
		if _, err := gcpkms.Connect(context.Background(), gcpkmstest.KeyName); err == nil {
			t.Errorf("endpoint %q was accepted", e)
		}
	}
	for _, e := range []string{"https://cloudkms-psc.p.googleapis.com", "http://127.0.0.1:9", "http://[::1]:9/"} {
		t.Setenv(gcpkms.EndpointEnv, e)
		if _, err := gcpkms.Connect(context.Background(), gcpkmstest.KeyName); err != nil {
			t.Errorf("endpoint %q: %v", e, err)
		}
	}
}

func TestOpenRejectsUnsuitableKeys(t *testing.T) {
	cases := []struct{ name, algorithm, mode, want string }{
		{"pure ML-DSA-87 key (no external mu)", "PQ_SIGN_ML_DSA_87", "", gcpkms.Algorithm},
		{"ML-DSA-65 key", "PQ_SIGN_ML_DSA_65_EXTERNAL_MU", "", gcpkms.Algorithm},
		{"SLH-DSA key", "PQ_SIGN_SLH_DSA_SHA2_128S", "", gcpkms.Algorithm},
		{"EC key", "EC_SIGN_P384_SHA384", "", gcpkms.Algorithm},
		{"unreadable public key", gcpkms.Algorithm, "garbage key", "not ML-DSA-87"},
		{"public key damaged in transit", gcpkms.Algorithm, "bad crc", "checksum"},
		{"reply for another version", gcpkms.Algorithm, "other name", "answered for key"},
		{"permission denied", gcpkms.Algorithm, "fail", "PERMISSION_DENIED"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := gcpkmstest.New(t)
			srv.Setenv(t)
			srv.Describe(c.algorithm)
			srv.Misbehave(c.mode)
			_, err := gcpkms.Open(context.Background(), gcpkmstest.KeyName)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error mentioning %q", err, c.want)
			}
		})
	}
}

func TestSignRejectsBadReplies(t *testing.T) {
	cases := []struct{ mode, want string }{
		{"bad crc", "checksum"},
		{"unverified", "checksum"},
		{"other name", "signed with key"},
		{"fail", "PERMISSION_DENIED"},
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			srv := gcpkmstest.New(t)
			srv.Setenv(t)
			s, _ := gcpkms.Connect(context.Background(), gcpkmstest.KeyName)
			srv.Misbehave(c.mode)
			if _, err := s.SignMu(context.Background(), mu64); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error mentioning %q", err, c.want)
			}
		})
	}
	t.Run("mu of the wrong size", func(t *testing.T) {
		srv := gcpkmstest.New(t)
		srv.Setenv(t)
		s, _ := gcpkms.Connect(context.Background(), gcpkmstest.KeyName)
		if _, err := s.SignMu(context.Background(), mu64[:32]); err == nil {
			t.Fatal("32-byte mu accepted")
		}
		if len(srv.Requests()) != 0 {
			t.Fatal("bad mu reached KMS")
		}
	})
}

func TestNoCredentials(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", t.TempDir()+"/missing.json")
	if _, err := gcpkms.Connect(context.Background(), gcpkmstest.KeyName); err == nil || !strings.Contains(err.Error(), "Application Default Credentials") {
		t.Fatalf("got %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var stolen atomic.Int32
	thief := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			stolen.Add(1)
		}
	}))
	defer thief.Close()
	srv := gcpkmstest.New(t)
	srv.Setenv(t)
	srv.RedirectTo(thief.URL + "/steal")
	s, _ := gcpkms.Connect(context.Background(), gcpkmstest.KeyName)
	if _, err := s.SignMu(context.Background(), mu64); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("got %v, want the redirect reported", err)
	}
	if _, err := gcpkms.Open(context.Background(), gcpkmstest.KeyName); err == nil {
		t.Fatal("Open followed a redirect")
	}
	if stolen.Load() != 0 {
		t.Fatal("the access token was sent to the redirect target")
	}
}

func TestHangingTokenEndpointTimesOut(t *testing.T) {
	defer gcpkms.SetTokenTimeout(200 * time.Millisecond)()
	srv := gcpkmstest.New(t)
	srv.Setenv(t)
	srv.Misbehave("slow token")
	s, _ := gcpkms.Connect(context.Background(), gcpkmstest.KeyName)
	start := time.Now()
	if _, err := s.SignMu(context.Background(), mu64); err == nil {
		t.Fatal("signed without a token")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("waited %v for a hanging token endpoint", d)
	}
}

func TestServerErrorTextIsQuotedAndShort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `{"error":{"status":"PERMISSION_DENIED","message":"\u001b[31mred%s"}}`, strings.Repeat("x", 5000))
	}))
	defer srv.Close()
	kms := gcpkmstest.New(t)
	kms.Setenv(t)
	t.Setenv(gcpkms.EndpointEnv, srv.URL)
	s, _ := gcpkms.Connect(context.Background(), gcpkmstest.KeyName)
	_, err := s.SignMu(context.Background(), mu64)
	if err == nil || strings.ContainsRune(err.Error(), 0x1b) || !strings.Contains(err.Error(), "PERMISSION_DENIED") || len(err.Error()) > 600 {
		t.Fatalf("server text not quoted and shortened: %q", err)
	}
}
