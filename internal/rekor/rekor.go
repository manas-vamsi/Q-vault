// Package rekor publishes a hash to Sigstore's public Rekor transparency log
// and verifies the receipt offline.
//
// A receipt proves the hash was in a public, append-only, widely-mirrored
// log at a given time. Q-Vault publishes its chain head this way, so history
// can't be silently rewritten even by someone holding the sealing key.
//
// Note: Rekor signs with ECDSA P-256, which is not quantum-safe. The receipt
// is extra, independent evidence on top of the PQC seal, not a replacement.
package rekor

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultURL is the public Sigstore Rekor instance.
const DefaultURL = "https://rekor.sigstore.dev"

// publicKeyPEM is rekor.sigstore.dev's log key, pinned so a receipt can be
// checked offline. Source: GET https://rekor.sigstore.dev/api/v1/log/publicKey
// (log ID c0d23d6a..., the SHA-256 of this key, matches Sigstore's TUF root).
const publicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----
`

const maxResponse = 1 << 20

// httpClient bounds request time and refuses redirects to other hosts.
var httpClient = &http.Client{
	Timeout: 60 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not followed")
	},
}

// Entry is Rekor's receipt for one log entry, stored as returned.
type Entry struct {
	UUID           string `json:"uuid"`
	Body           string `json:"body"` // base64 canonical entry
	IntegratedTime int64  `json:"integratedTime"`
	LogID          string `json:"logID"`
	LogIndex       int64  `json:"logIndex"`
	Verification   struct {
		InclusionProof struct {
			Checkpoint string   `json:"checkpoint"`
			Hashes     []string `json:"hashes"`
			LogIndex   int64    `json:"logIndex"`
			RootHash   string   `json:"rootHash"`
			TreeSize   int64    `json:"treeSize"`
		} `json:"inclusionProof"`
		SignedEntryTimestamp string `json:"signedEntryTimestamp"`
	} `json:"verification"`
}

// Info is what a verified receipt proves.
type Info struct {
	Time     time.Time // when Rekor added the entry
	LogIndex int64
}

// PublicKey returns the pinned rekor.sigstore.dev key.
func PublicKey() *ecdsa.PublicKey {
	k, err := ParsePublicKey([]byte(publicKeyPEM))
	if err != nil {
		panic("rekor: bad pinned key: " + err.Error())
	}
	return k
}

// ParsePublicKey reads an ECDSA public key in PEM form.
func ParsePublicKey(pemBytes []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return ek, nil
}

// Client publishes to one Rekor instance.
type Client struct {
	URL  string
	Key  *ecdsa.PublicKey // log key used to check the receipt; nil = pinned key
	HTTP *http.Client
}

// Publish logs SHA-256(data) and returns the verified receipt.
// A throwaway ECDSA key signs the entry: Rekor requires a signature, but the
// evidence comes from the log, not from this key.
func (c Client) Publish(ctx context.Context, data []byte) (*Entry, error) {
	digest := sha256.Sum256(data)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("entry key: %w", err)
	}
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign entry: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("encode entry key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	req, err := json.Marshal(map[string]any{
		"apiVersion": "0.0.1",
		"kind":       "hashedrekord",
		"spec": map[string]any{
			"signature": map[string]any{
				"content":   base64.StdEncoding.EncodeToString(sig),
				"publicKey": map[string]any{"content": base64.StdEncoding.EncodeToString(pubPEM)},
			},
			"data": map[string]any{"hash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(digest[:])}},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("encode entry: %w", err)
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/api/v1/log/entries", bytes.NewReader(req))
	if err != nil {
		return nil, fmt.Errorf("log request: %w", err)
	}
	hr.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = httpClient
	}
	resp, err := hc.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("contact public log %s: %w", c.URL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("read log reply: %w", err)
	}
	if resp.StatusCode != http.StatusCreated {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 300 {
			msg = msg[:300] + "..."
		}
		return nil, fmt.Errorf("public log answered HTTP %d: %s", resp.StatusCode, msg)
	}
	var entries map[string]Entry
	if err := json.Unmarshal(body, &entries); err != nil || len(entries) != 1 {
		return nil, errors.New("unexpected reply from public log")
	}
	var e Entry
	for uuid, v := range entries {
		e, e.UUID = v, uuid
	}
	logKey := c.Key
	if logKey == nil {
		logKey = PublicKey()
	}
	if _, err := Verify(&e, data, logKey); err != nil {
		return nil, fmt.Errorf("log receipt failed verification: %w", err)
	}
	return &e, nil
}

// Verify checks a receipt offline: the entry is for SHA-256(data), it is
// included in the tree the log signed (checkpoint), and the log signed the
// entry's timestamp (SET).
func Verify(e *Entry, data []byte, logKey *ecdsa.PublicKey) (Info, error) {
	body, err := base64.StdEncoding.DecodeString(e.Body)
	if err != nil {
		return Info{}, fmt.Errorf("entry body: %w", err)
	}
	if err := checkBody(body, data); err != nil {
		return Info{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(logKey)
	if err != nil {
		return Info{}, fmt.Errorf("log key: %w", err)
	}
	keyID := sha256.Sum256(der)
	if e.LogID != hex.EncodeToString(keyID[:]) {
		return Info{}, errors.New("receipt is from a different log")
	}
	if err := checkSET(e, logKey); err != nil {
		return Info{}, err
	}
	ip := e.Verification.InclusionProof
	root, err := hex.DecodeString(ip.RootHash)
	if err != nil {
		return Info{}, fmt.Errorf("root hash: %w", err)
	}
	proof := make([][]byte, len(ip.Hashes))
	for i, h := range ip.Hashes {
		if proof[i], err = hex.DecodeString(h); err != nil {
			return Info{}, fmt.Errorf("proof hash: %w", err)
		}
	}
	leaf := sha256.Sum256(append([]byte{0}, body...))
	if !inclusionOK(leaf[:], ip.LogIndex, ip.TreeSize, proof, root) {
		return Info{}, errors.New("entry is not in the log tree (bad inclusion proof)")
	}
	if err := checkCheckpoint(ip.Checkpoint, ip.TreeSize, root, keyID[:4], logKey); err != nil {
		return Info{}, err
	}
	return Info{Time: time.Unix(e.IntegratedTime, 0).UTC(), LogIndex: e.LogIndex}, nil
}

func checkBody(body, data []byte) error {
	var b struct {
		Kind string `json:"kind"`
		Spec struct {
			Data struct {
				Hash struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"hash"`
			} `json:"data"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return fmt.Errorf("entry body: %w", err)
	}
	want := sha256.Sum256(data)
	h := b.Spec.Data.Hash
	if b.Kind != "hashedrekord" || h.Algorithm != "sha256" || h.Value != hex.EncodeToString(want[:]) {
		return errors.New("log entry is for different data")
	}
	return nil
}

// checkSET verifies the log's signature over the entry and its time.
func checkSET(e *Entry, logKey *ecdsa.PublicKey) error {
	sig, err := base64.StdEncoding.DecodeString(e.Verification.SignedEntryTimestamp)
	if err != nil {
		return fmt.Errorf("signed entry timestamp: %w", err)
	}
	// Canonical JSON (RFC 8785): keys sorted, no spaces. Field order below is sorted.
	payload, err := json.Marshal(struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogID          string `json:"logID"`
		LogIndex       int64  `json:"logIndex"`
	}{e.Body, e.IntegratedTime, e.LogID, e.LogIndex})
	if err != nil {
		return err
	}
	d := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(logKey, d[:], sig) {
		return errors.New("log's signed entry timestamp is invalid")
	}
	return nil
}

// checkCheckpoint verifies the log's signed tree head (a signed note).
func checkCheckpoint(cp string, size int64, root, keyHint []byte, logKey *ecdsa.PublicKey) error {
	text, sigs, ok := strings.Cut(cp, "\n\n")
	if !ok {
		return errors.New("checkpoint malformed")
	}
	text += "\n"
	lines := strings.Split(text, "\n")
	if len(lines) < 3 {
		return errors.New("checkpoint malformed")
	}
	n, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || n != size {
		return errors.New("checkpoint is for a different tree size")
	}
	if r, err := base64.StdEncoding.DecodeString(lines[2]); err != nil || !bytes.Equal(r, root) {
		return errors.New("checkpoint is for a different tree")
	}
	d := sha256.Sum256([]byte(text))
	for _, line := range strings.Split(strings.TrimSpace(sigs), "\n") {
		fields := strings.Fields(strings.TrimPrefix(line, "— "))
		if len(fields) != 2 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(raw) < 5 || !bytes.Equal(raw[:4], keyHint) {
			continue
		}
		if ecdsa.VerifyASN1(logKey, d[:], raw[4:]) {
			return nil
		}
	}
	return errors.New("checkpoint is not signed by the log")
}

// inclusionOK verifies an RFC 9162 inclusion proof.
func inclusionOK(leaf []byte, index, size int64, proof [][]byte, root []byte) bool {
	if index < 0 || index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = node(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = node(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(r, root)
}

func node(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}
