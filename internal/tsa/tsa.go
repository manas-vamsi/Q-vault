// Package tsa gets and checks RFC 3161 timestamps from a Time-Stamp Authority:
// an outside, trusted clock that signs "this data existed at time T".
//
// Note: today's public TSAs sign with RSA/ECDSA, so a timestamp's own
// signature is not quantum-safe. Q-Vault binds the token under its PQC seal,
// and evidence renewal re-timestamps before the TSA algorithm weakens.
package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

const (
	maxResponse = 1 << 20 // 1 MiB is far above any real TSA reply
	// maxSkew is how far a fresh timestamp may differ from our clock.
	maxSkew = 10 * time.Minute
)

var oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}

// HTTPClient is the client used for TSA and log requests: bounded time and
// no redirects (a redirect could send our request to another host).
var HTTPClient = &http.Client{
	Timeout: 60 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not followed")
	},
}

// Info is what a verified timestamp proves.
type Info struct {
	Time       time.Time
	TSA        string    // subject of the TSA's signing certificate
	ValidUntil time.Time // the signing certificate's expiry: renew before this
}

// Client requests timestamps from one TSA URL. Roots must trust the TSA:
// every token is fully verified before it is used, so a wrong or hostile
// server can never put a bad token into a seal.
type Client struct {
	URL   string
	Roots *x509.CertPool
	HTTP  *http.Client // nil means HTTPClient
	Now   func() time.Time
}

// Stamp asks the TSA to timestamp digest (a SHA-384 value, used as the
// message imprint as-is, as RFC 4998 requires for hash-tree roots) and
// returns the verified token (DER).
func (c Client) Stamp(ctx context.Context, digest []byte) ([]byte, error) {
	if len(digest) != crypto.SHA384.Size() {
		return nil, errors.New("timestamp digest must be a SHA-384 value")
	}
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, fmt.Errorf("timestamp nonce: %w", err)
	}
	req, err := (&timestamp.Request{
		HashAlgorithm: crypto.SHA384, HashedMessage: digest, Certificates: true, Nonce: nonce,
	}).Marshal()
	if err != nil {
		return nil, fmt.Errorf("build timestamp request: %w", err)
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(req))
	if err != nil {
		return nil, fmt.Errorf("timestamp request: %w", err)
	}
	hr.Header.Set("Content-Type", "application/timestamp-query")
	hc := c.HTTP
	if hc == nil {
		hc = HTTPClient
	}
	resp, err := hc.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("contact TSA %s: %w", c.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("TSA %s answered HTTP %d", c.URL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("read TSA reply: %w", err)
	}
	ts, err := timestamp.ParseResponse(body)
	if err != nil {
		return nil, fmt.Errorf("TSA reply rejected: %w", err)
	}
	if ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0 {
		return nil, errors.New("TSA reply does not answer our request (nonce mismatch)")
	}
	info, err := Verify(ts.RawToken, digest, c.Roots)
	if err != nil {
		return nil, fmt.Errorf("TSA %s: %w", c.URL, err)
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	if d := info.Time.Sub(now); d > maxSkew || d < -maxSkew {
		return nil, fmt.Errorf("TSA time %s is too far from this computer's clock %s", info.Time, now.UTC())
	}
	return ts.RawToken, nil
}

// Verify checks that token's imprint is the SHA-384 value digest and that it is signed by exactly
// one TSA certificate that chains to roots with the time-stamping usage.
// The chain is checked at the stamped time.
func Verify(token, digest []byte, roots *x509.CertPool) (Info, error) {
	return VerifyAt(token, digest, roots, time.Time{})
}

// VerifyAt is Verify with the certificate chain checked at time at (the
// stamped time if at is zero). Evidence renewal uses it to require that an
// old timestamp was still valid when it was renewed, and that the newest one
// is valid now.
func VerifyAt(token, digest []byte, roots *x509.CertPool, at time.Time) (Info, error) {
	if roots == nil {
		// pkcs7 skips the whole chain check for nil roots: never allow that.
		return Info{}, errors.New("no trusted timestamp-authority roots given")
	}
	ts, err := timestamp.Parse(token)
	if err != nil {
		return Info{}, fmt.Errorf("timestamp unreadable or badly signed: %w", err)
	}
	if err := checkImprint(ts, digest); err != nil {
		return Info{}, err
	}
	p7, err := pkcs7.Parse(token)
	if err != nil {
		return Info{}, fmt.Errorf("parse timestamp signature: %w", err)
	}
	if len(p7.Signers) != 1 {
		return Info{}, fmt.Errorf("timestamp has %d signers, want 1", len(p7.Signers))
	}
	signer := p7.GetOnlySigner()
	if signer == nil {
		return Info{}, errors.New("timestamp carries no TSA certificate")
	}
	checkAt := ts.Time
	if !at.IsZero() {
		if at.Before(ts.Time) {
			return Info{}, errors.New("timestamp is checked at a time before it was made")
		}
		checkAt = at
	}
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		inter.AddCert(c)
	}
	if err := p7.VerifyWithOpts(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: checkAt,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return Info{}, fmt.Errorf("timestamp authority not trusted: %w", err)
	}
	if err := checkTSAUsage(signer); err != nil {
		return Info{}, err
	}
	return Info{Time: ts.Time.UTC(), TSA: signer.Subject.String(), ValidUntil: signer.NotAfter.UTC()}, nil
}

// checkTSAUsage enforces RFC 3161 section 2.3: the signing certificate's
// extended key usage is critical and is time-stamping only. (Go's chain check
// alone would accept a certificate with no EKU at all.)
func checkTSAUsage(c *x509.Certificate) error {
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(c.UnknownExtKeyUsage) != 0 {
		return errors.New("timestamp certificate is not a dedicated time-stamping certificate")
	}
	for _, e := range c.Extensions {
		if e.Id.Equal(oidExtKeyUsage) && e.Critical {
			return nil
		}
	}
	return errors.New("timestamp certificate's key usage is not marked critical")
}

func checkImprint(ts *timestamp.Timestamp, digest []byte) error {
	if ts.HashAlgorithm != crypto.SHA384 || !bytes.Equal(ts.HashedMessage, digest) {
		return errors.New("timestamp is for different data")
	}
	return nil
}

// ParseRoots builds a root pool from PEM or DER certificate bytes.
func ParseRoots(b []byte) (*x509.CertPool, error) {
	certs, err := parseCerts(b)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found")
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}

// LoadRoots reads trusted TSA root certificates (.pem/.cer/.crt/.der) from
// dir. An empty dir means the operating system's trust store.
func LoadRoots(dir string) (*x509.CertPool, error) {
	if dir == "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load system trust store: %w", err)
		}
		return pool, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read TSA roots: %w", err)
	}
	pool := x509.NewCertPool()
	n := 0
	for _, e := range entries {
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".pem", ".cer", ".crt", ".der":
		default:
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", e.Name(), err)
		}
		certs, err := parseCerts(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		for _, c := range certs {
			pool.AddCert(c)
			n++
		}
	}
	if n == 0 {
		return nil, fmt.Errorf("no certificates in %s", dir)
	}
	return pool, nil
}

func parseCerts(b []byte) ([]*x509.Certificate, error) {
	if !bytes.Contains(b, []byte("-----BEGIN")) {
		return x509.ParseCertificates(b)
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out, nil
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}
