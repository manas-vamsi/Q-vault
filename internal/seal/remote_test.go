package seal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/lock"
)

// fakeHSM plays a KMS/HSM: it holds an ML-DSA-87 key and signs μ values.
// mode switches it to misbehave after the key was set up.
type fakeHSM struct {
	sk    *mldsa.PrivateKey
	mode  string
	calls int
}

func newFakeHSM(t *testing.T) *fakeHSM {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return &fakeHSM{sk: sk}
}

func (h *fakeHSM) pub() []byte { return h.sk.PublicKey().Bytes() }

func (h *fakeHSM) SignMu(_ context.Context, mu []byte) ([]byte, error) {
	h.calls++
	switch h.mode {
	case "error":
		return nil, errors.New("AccessDeniedException: not allowed to use this key")
	case "garbage":
		return bytes.Repeat([]byte{7}, mldsa.MLDSA87SignatureSize), nil
	case "empty":
		return nil, nil
	case "other key":
		other, _ := mldsa.GenerateKey(mldsa.MLDSA87())
		return other.Sign(nil, mu, crypto.MLDSAMu)
	case "other message":
		return h.sk.Sign(nil, bytes.Repeat([]byte{1}, 64), crypto.MLDSAMu)
	}
	return h.sk.Sign(nil, mu, crypto.MLDSAMu)
}

var awsRef = RemoteKey{Provider: "aws-kms", KeyID: "arn:aws:kms:ap-south-1:111122223333:key/test"}

func newRemoteTestKey(t *testing.T) (*PrivateKey, *fakeHSM) {
	t.Helper()
	h := newFakeHSM(t)
	k, err := NewRemoteKey(context.Background(), awsRef, h.pub(), h)
	if err != nil {
		t.Fatal(err)
	}
	return k, h
}

// TestExternalMuMatchesStandardLibrary: a signature made from OUR μ must
// verify with the standard library's ordinary Verify, which derives μ from
// the message and context by itself. So the two derivations agree.
// TestKeyIDCoversBothHalves: the ID people compare by phone must change if
// either half of qvault.pub is swapped. Otherwise someone allowed to use a
// KMS key could pair its real ML-DSA half with their own SLH-DSA half, pass
// the phone check, and forge seals.
func TestKeyIDCoversBothHalves(t *testing.T) {
	a, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pa, pb := a.Public(), b.Public()
	swappedSLH := &PublicKey{mldsa: pa.mldsa, slh: pb.slh}
	swappedMLDSA := &PublicKey{mldsa: pb.mldsa, slh: pa.slh}
	if !bytes.Equal(swappedSLH.AuthorID(), pa.AuthorID()) {
		t.Fatal("setup: AuthorID should ignore the SLH-DSA half")
	}
	if swappedSLH.KeyID() == pa.KeyID() || swappedMLDSA.KeyID() == pa.KeyID() || pa.KeyID() == pb.KeyID() {
		t.Fatal("a swapped half kept the same key ID")
	}
	if len(pa.KeyID()) != 32 {
		t.Fatalf("key ID %q is not 16 bytes of hex", pa.KeyID())
	}
	dir := t.TempDir()
	if err := WriteKeyPair(dir, a); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPublicKey(filepath.Join(dir, PubKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.KeyID() != pa.KeyID() {
		t.Fatal("key ID changed after saving and loading qvault.pub")
	}
	// People write key IDs down, so the format must never change silently.
	fixed, err := LoadPublicKey(filepath.Join("testdata", "keyid.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fixed.KeyID(); got != "df3cb01c8170fa4241eb770f2d56e697" {
		t.Fatalf("key ID of testdata/keyid.pub changed: %s", got)
	}
}

func TestExternalMuMatchesStandardLibrary(t *testing.T) {
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	pub := sk.PublicKey()
	cases := []struct {
		name, ctx string
		msg       []byte
	}{
		{"seal context", Context, []byte("statement")},
		{"author context", authorContext, bytes.Repeat([]byte("x"), 112)},
		{"empty context", "", []byte("m")},
		{"empty message", "c", nil},
		{"255-byte context", strings.Repeat("c", 255), []byte("m")},
		{"1 MiB message", "big", bytes.Repeat([]byte{9}, 1<<20)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mu, err := externalMu(pub.Bytes(), c.ctx, c.msg)
			if err != nil || len(mu) != 64 {
				t.Fatalf("mu: %d bytes, %v", len(mu), err)
			}
			sig, err := sk.Sign(nil, mu, crypto.MLDSAMu)
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(pub, c.msg, sig, &mldsa.Options{Context: c.ctx}); err != nil {
				t.Fatalf("our μ disagrees with the standard library: %v", err)
			}
			if mldsa.Verify(pub, c.msg, sig, &mldsa.Options{Context: c.ctx + "x"}) == nil && len(c.ctx) < 255 {
				t.Fatal("signature verified under a different context")
			}
		})
	}
	if _, err := externalMu(pub.Bytes(), strings.Repeat("c", 256), nil); err == nil {
		t.Fatal("256-byte context accepted")
	}
}

func TestRemoteKeySealsLikeALocalKey(t *testing.T) {
	k, h := newRemoteTestKey(t)
	client, roots := newTSA(t)
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "deed.txt"), []byte("sale deed"), 0o644)
	chain := filepath.Join(t.TempDir(), "qvault.chain")
	out := filepath.Join(t.TempDir(), "proofs")
	opts := Options{TSA: client, ChainFile: chain}

	before := h.calls
	if _, err := SealDir(context.Background(), k, docs, out, opts); err != nil {
		t.Fatal(err)
	}
	if h.calls != before+1 {
		t.Fatalf("one batch must cost one HSM signature, got %d", h.calls-before)
	}
	proof := proofFor(t, out, "deed.txt")
	// The verifier needs nothing new: only the public key.
	p, _, err := VerifyFile(k.Public(), filepath.Join(docs, "deed.txt"), proof, roots)
	if err != nil || p.File != "deed.txt" {
		t.Fatalf("verify: %v", err)
	}
	if _, err := Renew(context.Background(), k, []string{proof}, roots, opts); err != nil {
		t.Fatalf("renew with a remote key: %v", err)
	}
	if rep, err := VerifyChain(k.Public(), chain, roots); err != nil || rep.Seals != 2 {
		t.Fatalf("chain: %+v %v", rep, err)
	}

	t.Run("author signatures on locked files", func(t *testing.T) {
		var _ lock.Author = k
		sig, err := k.SignAuthor([]byte("locked file hash"))
		if err != nil {
			t.Fatal(err)
		}
		if err := k.Public().VerifyAuthor([]byte("locked file hash"), sig); err != nil {
			t.Fatal(err)
		}
		if k.Public().VerifyAuthor([]byte("another hash"), sig) == nil {
			t.Fatal("author signature verified for other content")
		}
	})
}

func TestMisbehavingHSMNeverProducesASeal(t *testing.T) {
	for _, mode := range []string{"error", "garbage", "empty", "other key", "other message"} {
		t.Run(mode, func(t *testing.T) {
			k, h := newRemoteTestKey(t)
			client, _ := newTSA(t)
			docs := t.TempDir()
			os.WriteFile(filepath.Join(docs, "a.txt"), []byte("a"), 0o644)
			chain := filepath.Join(t.TempDir(), "qvault.chain")
			out := filepath.Join(t.TempDir(), "proofs")

			h.mode = mode
			if _, err := SealDir(context.Background(), k, docs, out, Options{TSA: client, ChainFile: chain}); err == nil {
				t.Fatal("sealed with a misbehaving HSM")
			}
			if _, err := os.Stat(chain); err == nil {
				t.Fatal("a failed seal was added to the chain")
			}
			if m, _ := filepath.Glob(filepath.Join(out, "*")); len(m) != 0 {
				t.Fatalf("a failed seal left proofs: %v", m)
			}
			if _, err := k.SignAuthor([]byte("x")); err == nil {
				t.Fatal("author signature from a misbehaving HSM accepted")
			}
		})
	}

	t.Run("key setup fails if the HSM key does not match the public key", func(t *testing.T) {
		h, other := newFakeHSM(t), newFakeHSM(t)
		if _, err := NewRemoteKey(context.Background(), awsRef, other.pub(), h); err == nil {
			t.Fatal("accepted an HSM key that does not match the pinned public key")
		}
		if _, err := NewRemoteKey(context.Background(), awsRef, []byte("short"), h); err == nil {
			t.Fatal("accepted a malformed public key")
		}
		if _, err := NewRemoteKey(context.Background(), RemoteKey{}, h.pub(), h); err == nil {
			t.Fatal("accepted an empty key reference")
		}
	})
}

func TestRemoteKeyFile(t *testing.T) {
	k, h := newRemoteTestKey(t)
	dir := t.TempDir()
	pass := []byte("a long enough passphrase")
	if err := WriteKeyPairProtected(dir, k, pass); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, PrivKeyFile)
	var asked RemoteKey
	connect := func(_ context.Context, ref RemoteKey) (MuSigner, error) {
		asked = ref
		return h, nil
	}

	got, err := LoadPrivateKeyWith(context.Background(), path, pass, connect)
	if err != nil {
		t.Fatal(err)
	}
	if asked != awsRef {
		t.Fatalf("connector asked for %+v, want %+v", asked, awsRef)
	}
	if !bytes.Equal(got.AuthorID(), k.AuthorID()) {
		t.Fatal("reloaded key has a different public key")
	}
	sig, err := got.SignAuthor([]byte("m"))
	if err != nil || k.Public().VerifyAuthor([]byte("m"), sig) != nil {
		t.Fatalf("reloaded key does not sign: %v", err)
	}

	t.Run("public key file is the ordinary format", func(t *testing.T) {
		pub, err := LoadPublicKey(filepath.Join(dir, PubKeyFile))
		if err != nil || !bytes.Equal(pub.AuthorID(), k.AuthorID()) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no connector: clear error naming the provider", func(t *testing.T) {
		_, err := LoadPrivateKeyWithPassphrase(path, pass)
		if err == nil || !strings.Contains(err.Error(), "aws-kms") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("connector fails", func(t *testing.T) {
		bad := func(context.Context, RemoteKey) (MuSigner, error) {
			return nil, errors.New("no AWS credentials")
		}
		if _, err := LoadPrivateKeyWith(context.Background(), path, pass, bad); err == nil || !strings.Contains(err.Error(), "no AWS credentials") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a swapped cloud key is caught at load", func(t *testing.T) {
		impostor := newFakeHSM(t)
		swap := func(context.Context, RemoteKey) (MuSigner, error) { return impostor, nil }
		if _, err := LoadPrivateKeyWith(context.Background(), path, pass, swap); err == nil {
			t.Fatal("loaded a key whose cloud half was swapped")
		}
	})
	t.Run("the key file is protected and holds no ML-DSA private key", func(t *testing.T) {
		b, _ := os.ReadFile(path)
		if !strings.Contains(string(b), "qvault-encrypted-key/v1") {
			t.Fatal("remote key file is not passphrase-protected")
		}
		if _, err := LoadPrivateKeyWith(context.Background(), path, []byte("the wrong passphrase"), connect); err == nil {
			t.Fatal("wrong passphrase accepted")
		}
	})
}
