// Package tsatest runs a throwaway RFC 3161 Time-Stamp Authority for tests.
package tsatest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
)

// Server is a fake TSA. Roots trusts its CA. Now is the TSA's clock, for
// clients that compare it with theirs.
type Server struct {
	URL     string
	Roots   *x509.CertPool
	RootPEM []byte // the same root, for tools that read certificate files
	Now     func() time.Time
}

// Options shape a fake TSA for time-related tests.
type Options struct {
	Offset   time.Duration // the TSA's clock runs at now + Offset
	NotAfter time.Time     // TSA certificate expiry (zero: 24 hours from now)
	NoEKU    bool          // leave out the time-stamping key usage
}

// New starts a well-formed fake TSA that is stopped when the test ends.
func New(t *testing.T) *Server { return NewWithOptions(t, Options{}) }

// NewWithoutEKU starts a fake TSA whose certificate lacks the time-stamping
// usage, which verifiers must reject.
func NewWithoutEKU(t *testing.T) *Server { return NewWithOptions(t, Options{NoEKU: true}) }

// NewWithOptions starts a fake TSA shaped by o.
func NewWithOptions(t *testing.T, o Options) *Server {
	t.Helper()
	now := func() time.Time { return time.Now().Add(o.Offset) }
	notAfter := o.NotAfter
	if notAfter.IsZero() {
		notAfter = time.Now().Add(24 * time.Hour)
	}
	notBefore := now().Add(-48 * time.Hour)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test TSA Root"},
		NotBefore: notBefore, NotAfter: time.Now().Add(100 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &caKey.PublicKey, caKey)
	tsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test TSA"},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if !o.NoEKU {
		// RFC 3161: critical EKU extension containing only id-kp-timeStamping.
		val, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: val}}
	}
	cert := mustCert(t, tmpl, ca, &tsaKey.PublicKey, caKey)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ts := timestamp.Timestamp{
			HashAlgorithm: req.HashAlgorithm, HashedMessage: req.HashedMessage,
			Time: now(), Nonce: req.Nonce, SerialNumber: big.NewInt(time.Now().UnixNano()),
			Policy: asn1.ObjectIdentifier{1, 2, 3, 4}, AddTSACertificate: true,
		}
		resp, err := ts.CreateResponseWithOpts(cert, tsaKey, crypto.SHA256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &Server{URL: srv.URL, Roots: roots, RootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), Now: now}
}

func mustCert(t *testing.T, tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
