// Package gcpkms signs with keys held in Google Cloud KMS: an ML-DSA-87 key
// (algorithm PQ_SIGN_ML_DSA_87_EXTERNAL_MU), to which Q-Vault sends only μ,
// the 64-byte message representative of FIPS 204; and an SLH-DSA-SHA2-128s
// key (PQ_SIGN_SLH_DSA_SHA2_128S), to which it sends the short seal
// statement (seal format v5). Never documents.
//
// It talks to the Cloud KMS REST API directly. Credentials come from
// Application Default Credentials: GOOGLE_APPLICATION_CREDENTIALS, gcloud's
// application-default login, or the attached service account on Google
// Cloud. IAM permissions needed: cloudkms.cryptoKeyVersions.useToSign for
// daily use, plus cloudkms.cryptoKeyVersions.viewPublicKey once when the
// Q-Vault key file is created (roles/cloudkms.signerVerifier has both).
//
// Note: Cloud KMS offers its post-quantum keys at the SOFTWARE protection
// level only (no HSM yet). The key still never leaves Google, and every use
// is checked by IAM and can be audit-logged.
package gcpkms

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// Provider is the name stored in Q-Vault key files for Cloud KMS keys.
const Provider = "gcp-kms"

// Algorithm is the Cloud KMS algorithm of an ML-DSA-87 half.
const Algorithm = "PQ_SIGN_ML_DSA_87_EXTERNAL_MU"

// SLHAlgorithm is the Cloud KMS algorithm of an SLH-DSA half. Pure
// SLH-DSA, not the pre-hash (HASH_...) variant.
const SLHAlgorithm = "PQ_SIGN_SLH_DSA_SHA2_128S"

// EndpointEnv overrides the API endpoint, e.g. for a Private Service Connect
// endpoint. It must be https, except on the loopback address (tests).
const EndpointEnv = "QVAULT_GCP_KMS_ENDPOINT"

const (
	defaultEndpoint = "https://cloudkms.googleapis.com"
	scope           = "https://www.googleapis.com/auth/cloudkms"
	callTimeout     = 30 * time.Second
	maxReply        = 1 << 20
	maxErrorText    = 300
)

// tokenTimeout bounds one OAuth token fetch or metadata-server call.
var tokenTimeout = 30 * time.Second

// versionName is a full key version name. A version (not just a key) is
// required, so the signer is pinned to one exact key.
// Project IDs are [a-z][a-z0-9-]{4,28}[a-z0-9], optionally "domain.com:".
var versionName = regexp.MustCompile(`^projects/(?:[a-z][a-z0-9.-]*:)?[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[A-Za-z0-9_-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+/cryptoKeyVersions/[0-9]+$`)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Signer signs with one key version in Cloud KMS: SignMu for an ML-DSA-87
// key, SignMessage for an SLH-DSA key.
type Signer struct {
	hc   *http.Client
	base string
	name string
	pub  []byte
}

// Connect returns a signer for a key version without calling Cloud KMS, so
// signing needs only the useToSign permission.
func Connect(ctx context.Context, name string) (*Signer, error) {
	name = strings.TrimSpace(name)
	if !versionName.MatchString(name) {
		return nil, fmt.Errorf("Cloud KMS key %q: need a full key version name, projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N", name)
	}
	base, err := endpoint()
	if err != nil {
		return nil, err
	}
	// Not ctx: the client refreshes tokens long after Connect. Token and
	// metadata calls get their own time limit instead.
	tokenCtx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Timeout: tokenTimeout})
	hc, err := google.DefaultClient(tokenCtx, scope)
	if err != nil {
		return nil, fmt.Errorf("Google Cloud credentials (Application Default Credentials): %w", err)
	}
	// The token is added to every request, redirected ones too, so never
	// follow a redirect: it could carry the token to another host.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Signer{hc: hc, base: base, name: name}, nil
}

// Open connects, then checks that the key version is an ML-DSA-87
// external-mu key and fetches its public key. Used once, when a key file
// is created.
func Open(ctx context.Context, name string) (*Signer, error) {
	return open(ctx, name, Algorithm, "ML-DSA-87", func(pub []byte) error {
		_, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub)
		return err
	})
}

// OpenSLHDSA is Open for an SLH-DSA-SHA2-128s key version.
func OpenSLHDSA(ctx context.Context, name string) (*Signer, error) {
	return open(ctx, name, SLHAlgorithm, "SLH-DSA-SHA2-128s", func(pub []byte) error {
		k := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		return k.UnmarshalBinary(pub)
	})
}

func open(ctx context.Context, name, algorithm, keyType string, checkPub func([]byte) error) (*Signer, error) {
	s, err := Connect(ctx, name)
	if err != nil {
		return nil, err
	}
	var out struct {
		Name      string `json:"name"`
		Algorithm string `json:"algorithm"`
		PublicKey struct {
			Data   []byte `json:"data"`
			CRC32C string `json:"crc32cChecksum"`
		} `json:"publicKey"`
	}
	if err := s.call(ctx, http.MethodGet, "/publicKey?publicKeyFormat=NIST_PQC", nil, &out); err != nil {
		return nil, err
	}
	if out.Algorithm != algorithm {
		return nil, fmt.Errorf("Cloud KMS key %s has algorithm %s; Q-Vault needs %s", s.name, out.Algorithm, algorithm)
	}
	if out.Name != s.name {
		return nil, fmt.Errorf("Cloud KMS answered for key %q, not %q", out.Name, s.name)
	}
	if !crcMatches(out.PublicKey.Data, out.PublicKey.CRC32C) {
		return nil, errors.New("Cloud KMS public key failed its checksum (damaged in transit); try again")
	}
	if err := checkPub(out.PublicKey.Data); err != nil {
		return nil, fmt.Errorf("Cloud KMS key %s: public key is not %s: %w", s.name, keyType, err)
	}
	s.pub = out.PublicKey.Data
	return s, nil
}

// KeyName is the key version this signer is pinned to.
func (s *Signer) KeyName() string { return s.name }

// PublicKey is the raw public key (set by Open and OpenSLHDSA only).
func (s *Signer) PublicKey() []byte { return s.pub }

// SignMu asks Cloud KMS for an ML-DSA-87 signature over the 64-byte μ.
// ponytail: a checksum failure is reported, not retried; the caller's
// signature check catches anything else.
func (s *Signer) SignMu(ctx context.Context, mu []byte) ([]byte, error) {
	if len(mu) != 64 {
		return nil, fmt.Errorf("gcpkms: mu must be 64 bytes, got %d", len(mu))
	}
	r, err := s.sign(ctx, map[string]any{
		"digest":       map[string][]byte{"externalMu": mu},
		"digestCrc32c": crc(mu),
	})
	if err != nil {
		return nil, err
	}
	return r.check(s.name, r.VerifiedDigest)
}

// maxMessage is Cloud KMS's limit on data sent for signing.
const maxMessage = 64 << 10

// SignMessage asks Cloud KMS for a pure SLH-DSA signature over msg (empty
// context). Q-Vault sends only its short seal statement.
func (s *Signer) SignMessage(ctx context.Context, msg []byte) ([]byte, error) {
	if len(msg) == 0 || len(msg) > maxMessage {
		return nil, fmt.Errorf("gcpkms: message must be 1 to %d bytes, got %d", maxMessage, len(msg))
	}
	r, err := s.sign(ctx, map[string]any{"data": msg, "dataCrc32c": crc(msg)})
	if err != nil {
		return nil, err
	}
	return r.check(s.name, r.VerifiedData)
}

// signReply is an asymmetricSign reply.
type signReply struct {
	Name           string `json:"name"`
	Sig            []byte `json:"signature"`
	SigCRC         string `json:"signatureCrc32c"`
	VerifiedDigest bool   `json:"verifiedDigestCrc32c"`
	VerifiedData   bool   `json:"verifiedDataCrc32c"`
}

func (s *Signer) sign(ctx context.Context, req map[string]any) (signReply, error) {
	var r signReply
	err := s.call(ctx, http.MethodPost, ":asymmetricSign", req, &r)
	return r, err
}

// check returns the signature if Cloud KMS confirmed the request's
// checksum (verified), the signature matches its checksum, and the key
// that signed is name.
func (r signReply) check(name string, verified bool) ([]byte, error) {
	if !verified || !crcMatches(r.Sig, r.SigCRC) {
		return nil, errors.New("Cloud KMS sign request or reply failed its checksum (damaged in transit); try again")
	}
	if r.Name != name {
		return nil, fmt.Errorf("Cloud KMS signed with key %q, not %q", r.Name, name)
	}
	return r.Sig, nil
}

// crc is a CRC32C as Cloud KMS wants it: a decimal string (int64 in JSON).
func crc(b []byte) string { return strconv.FormatUint(uint64(crc32.Checksum(b, castagnoli)), 10) }

// call sends one request about s.name and decodes the JSON reply into out.
func (s *Signer) call(ctx context.Context, method, suffix string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+"/v1/"+s.name+suffix, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return fmt.Errorf("Cloud KMS %s: %w", s.name, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		return fmt.Errorf("Cloud KMS %s: reading reply: %w", s.name, err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct{ Status, Message string } `json:"error"`
		}
		json.Unmarshal(raw, &e)
		msg := e.Error.Status + ": " + e.Error.Message
		if len(msg) > maxErrorText {
			msg = msg[:maxErrorText] + "..."
		}
		return fmt.Errorf("Cloud KMS %s: %s %q", s.name, resp.Status, msg) // quoted: the text comes from the server
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("Cloud KMS %s: unreadable reply: %w", s.name, err)
	}
	return nil
}

// crcMatches checks a CRC32C sent as a decimal string (int64 in JSON).
func crcMatches(b []byte, want string) bool {
	n, err := strconv.ParseUint(want, 10, 32)
	return err == nil && uint32(n) == crc32.Checksum(b, castagnoli)
}

// endpoint returns the API base URL. Access tokens are sent to it, so plain
// http is refused except on the loopback address.
func endpoint() (string, error) {
	e := strings.TrimRight(os.Getenv(EndpointEnv), "/")
	if e == "" {
		return defaultEndpoint, nil
	}
	u, err := url.Parse(e)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%s=%q is not a base URL like https://host", EndpointEnv, e)
	}
	if u.Scheme == "https" {
		return e, nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && ip != nil && ip.IsLoopback() {
		return e, nil
	}
	return "", fmt.Errorf("%s=%q must use https (access tokens are sent to it)", EndpointEnv, e)
}
