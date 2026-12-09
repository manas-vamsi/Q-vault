package seal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// fakeSLHKMS plays Google Cloud KMS for SLH-DSA-SHA2-128s: it signs whole
// messages with an empty context. mode makes it misbehave.
type fakeSLHKMS struct {
	*fakeHSM // also signs μ, so one connector can return it for both halves
	sk       slhdsa.PrivateKey
	pub      []byte
	slhMode  string
	slhCalls int
}

func newFakeSLHKMS(t *testing.T) *fakeSLHKMS {
	t.Helper()
	_, sk, err := slhdsa.GenerateKey(rand.Reader, slhParam)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := sk.PublicKey().MarshalBinary()
	return &fakeSLHKMS{fakeHSM: newFakeHSM(t), sk: sk, pub: pub}
}

func (f *fakeSLHKMS) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	f.slhCalls++
	sk, sigCtx := f.sk, []byte(nil)
	switch f.slhMode {
	case "error":
		return nil, errors.New("PERMISSION_DENIED: cloudkms.cryptoKeyVersions.useToSign")
	case "other key":
		_, sk, _ = slhdsa.GenerateKey(rand.Reader, slhParam)
	case "with context": // a provider that adds a context would not match v5
		sigCtx = []byte(Context)
	}
	return slhdsa.SignRandomized(&sk, rand.Reader, slhdsa.NewMessage(msg), sigCtx)
}

var gcpSLHRef = RemoteKey{Provider: "gcp-kms", KeyID: "projects/p-test1/locations/global/keyRings/r/cryptoKeys/slh/cryptoKeyVersions/1"}

func newAllRemoteKey(t *testing.T) (*PrivateKey, *fakeSLHKMS) {
	t.Helper()
	f := newFakeSLHKMS(t)
	k, err := NewRemoteKeySLHDSA(context.Background(), awsRef, f.fakeHSM.pub(), f.fakeHSM, gcpSLHRef, f.pub, f)
	if err != nil {
		t.Fatal(err)
	}
	return k, f
}

func TestSealWithRemoteSLHDSA(t *testing.T) {
	k, f := newAllRemoteKey(t)
	if f.slhCalls != 1 {
		t.Fatalf("key setup made %d SLH-DSA check signatures, want 1", f.slhCalls)
	}
	if ref, ok := k.SLHDSARemote(); !ok || ref != gcpSLHRef {
		t.Fatalf("SLHDSARemote() = %+v, %v", ref, ok)
	}
	srv := tsatest.New(t)
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "deed.txt"), []byte("sale deed, plot 42"), 0o644)
	out := filepath.Join(t.TempDir(), "proofs")
	if _, err := SealDir(context.Background(), k, docs, out, Options{TSA: clientFor(srv)}); err != nil {
		t.Fatal(err)
	}
	if f.slhCalls != 2 {
		t.Fatalf("one batch must cost one remote SLH-DSA signature, got %d", f.slhCalls-1)
	}
	p, _, err := VerifyFile(k.Public(), filepath.Join(docs, "deed.txt"), proofFor(t, out, "deed.txt"), pool(srv))
	if err != nil {
		t.Fatal(err)
	}
	if p.Seal.Format != Context {
		t.Fatalf("seal format %q, want %q", p.Seal.Format, Context)
	}

	for _, mode := range []string{"error", "other key", "with context"} {
		t.Run("KMS misbehaves: "+mode, func(t *testing.T) {
			f.slhMode = mode
			defer func() { f.slhMode = "" }()
			if _, err := SealDir(context.Background(), k, docs, filepath.Join(t.TempDir(), "p"), Options{TSA: clientFor(srv)}); err == nil {
				t.Fatal("sealed with a bad SLH-DSA signature")
			}
		})
	}
}

func TestRemoteSLHDSARefusedAtSetup(t *testing.T) {
	for _, mode := range []string{"error", "other key", "with context"} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeSLHKMS(t)
			f.slhMode = mode
			if _, err := NewRemoteKeySLHDSA(context.Background(), awsRef, f.fakeHSM.pub(), f.fakeHSM, gcpSLHRef, f.pub, f); err == nil {
				t.Fatal("key set up although its SLH-DSA half does not sign as v5 needs")
			}
		})
	}
	f := newFakeSLHKMS(t)
	if _, err := NewRemoteKeySLHDSA(context.Background(), awsRef, f.fakeHSM.pub(), f.fakeHSM, gcpSLHRef, f.pub[:16], f); err == nil {
		t.Fatal("short SLH-DSA public key accepted")
	}
	if _, err := NewRemoteKeySLHDSA(context.Background(), awsRef, f.fakeHSM.pub(), f.fakeHSM, RemoteKey{}, f.pub, f); err == nil {
		t.Fatal("empty SLH-DSA key reference accepted")
	}
}

func TestRemoteSLHDSAKeyFile(t *testing.T) {
	k, f := newAllRemoteKey(t)
	dir := t.TempDir()
	if err := WriteKeyPairProtected(dir, k, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, PrivKeyFile)
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), `"slhdsa":`) || !strings.Contains(string(b), gcpSLHRef.KeyID) {
		t.Fatalf("key file must name the SLH-DSA key and hold no SLH-DSA private key:\n%s", b)
	}
	var asked []RemoteKey
	connect := func(_ context.Context, ref RemoteKey) (MuSigner, error) {
		asked = append(asked, ref)
		return f, nil
	}
	got, err := LoadPrivateKeyWith(context.Background(), path, nil, connect)
	if err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0] != awsRef || asked[1] != gcpSLHRef {
		t.Fatalf("connector asked for %+v", asked)
	}
	if got.Public().KeyID() != k.Public().KeyID() {
		t.Fatal("reloaded key has a different key ID")
	}
	pub, err := LoadPublicKey(filepath.Join(dir, PubKeyFile))
	if err != nil || pub.KeyID() != k.Public().KeyID() {
		t.Fatalf("qvault.pub: %v", err)
	}

	t.Run("provider that cannot hold SLH-DSA", func(t *testing.T) {
		muOnly := func(context.Context, RemoteKey) (MuSigner, error) { return f.fakeHSM, nil }
		if _, err := LoadPrivateKeyWith(context.Background(), path, nil, muOnly); err == nil || !strings.Contains(err.Error(), "cannot hold SLH-DSA") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a swapped SLH-DSA key is caught at load", func(t *testing.T) {
		impostor := newFakeSLHKMS(t)
		impostor.fakeHSM = f.fakeHSM // same ML-DSA half, different SLH-DSA half
		swap := func(context.Context, RemoteKey) (MuSigner, error) { return impostor, nil }
		if _, err := LoadPrivateKeyWith(context.Background(), path, nil, swap); err == nil {
			t.Fatal("loaded a key whose SLH-DSA half was swapped")
		}
	})
}

// signV4 makes a seal the way Q-Vault did before format v5: both
// signatures under the "qvault-seal/v4" context, no Format field.
func signV4(t *testing.T, k *PrivateKey, s *Seal) {
	t.Helper()
	s.Format, s.SLHParam = "", k.slhPub.ID.String()
	msg := s.statement()
	if !bytes.HasPrefix(msg, []byte(contextV4+"\n")) {
		t.Fatalf("v4 statement starts %q", msg[:20])
	}
	var err error
	if s.MLDSA87, err = k.signMLDSA(context.Background(), msg, contextV4); err != nil {
		t.Fatal(err)
	}
	if s.SLHDSASig, err = slhdsa.SignRandomized(&k.slh, rand.Reader, slhdsa.NewMessage(msg), []byte(contextV4)); err != nil {
		t.Fatal(err)
	}
}

func TestSealVersions(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	base := Seal{Seq: 3, Prev: bytes.Repeat([]byte{1}, 48), Root: bytes.Repeat([]byte{2}, 48), Leaves: 5,
		SealedAt: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC).Format(time.RFC3339), TSAToken: []byte("token")}

	v4 := base
	signV4(t, k, &v4)
	if err := verifySeal(pub, &v4); err != nil {
		t.Fatalf("a v4 seal no longer verifies: %v", err)
	}

	v5 := base
	v5.Format, v5.SLHParam = Context, k.slhPub.ID.String()
	msg := v5.statement()
	if !bytes.HasPrefix(msg, []byte(Context+"\n")) {
		t.Fatalf("v5 statement starts %q", msg[:20])
	}
	if v5.MLDSA87, err = k.signMLDSA(context.Background(), msg, Context); err != nil {
		t.Fatal(err)
	}
	if v5.SLHDSASig, err = k.signSLHDSA(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	if err := verifySeal(pub, &v5); err != nil {
		t.Fatalf("v5 seal: %v", err)
	}
	if !slhdsa.Verify(&pub.slh, slhdsa.NewMessage(msg), v5.SLHDSASig, nil) {
		t.Fatal("v5 SLH-DSA signature must have an empty context")
	}
	if !bytes.Equal(v4.Hash(), v4.Hash()) || bytes.Equal(v4.Hash(), v5.Hash()) {
		t.Fatal("the format must be part of the seal hash (chain link)")
	}

	relabel := func(s Seal, format string) *Seal { s.Format = format; return &s }
	if verifySeal(pub, relabel(v5, "")) == nil {
		t.Fatal("a v5 seal passed as v4")
	}
	if verifySeal(pub, relabel(v4, Context)) == nil {
		t.Fatal("a v4 seal passed as v5")
	}
	if err := verifySeal(pub, relabel(v5, "qvault-seal/v9")); err == nil || !strings.Contains(err.Error(), "unknown seal format") {
		t.Fatalf("unknown format: %v", err)
	}
	// v5's empty-context SLH-DSA signature over a key check must never
	// verify as a seal: the first lines differ.
	check, err := k.signSLHDSA(context.Background(), []byte(keyCheckMessage))
	if err != nil {
		t.Fatal(err)
	}
	forged := v5
	forged.SLHDSASig = check
	if verifySeal(pub, &forged) == nil {
		t.Fatal("a key-check signature verified as a seal")
	}
}

// TestV4SealFixture: a seal made by the v4 code (testdata/v4seal.*, never
// regenerate) must keep verifying, and keep its chain hash.
func TestV4SealFixture(t *testing.T) {
	pub, err := LoadPublicKey(filepath.Join("testdata", "v4seal.pub"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("testdata", "v4seal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s Seal
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s.Format != "" {
		t.Fatal("fixture is not a v4 seal")
	}
	if err := verifySeal(pub, &s); err != nil {
		t.Fatalf("a real v4 seal no longer verifies: %v", err)
	}
	s.Leaves++
	if verifySeal(pub, &s) == nil {
		t.Fatal("altered v4 seal verified")
	}
}
