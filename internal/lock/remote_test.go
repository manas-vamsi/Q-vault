package lock

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// localHalves stands in for a KMS: a hybrid key built from separate halves,
// and the RemoteKey describing it.
func localHalves(t *testing.T) (hpke.PrivateKey, RemoteKey) {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdh.P384().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	k, err := hpke.NewHybridPrivateKey(dk, ek)
	if err != nil {
		t.Fatal(err)
	}
	return k, RemoteKey{Provider: "test-kms", MLKEMKey: "mlkem-1", ECDHKey: "ecdh-1",
		MLKEMPub: dk.EncapsulationKey().Bytes(), ECDHPub: ek.PublicKey().Bytes()}
}

func TestRemoteKeyFile(t *testing.T) {
	dir := t.TempDir()
	k, r := localHalves(t)
	if err := WriteRemoteKeyPair(dir, k, r); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, PrivKeyFile)
	b, _ := os.ReadFile(path)
	if !IsRemoteKeyFile(b) {
		t.Fatal("not recognised as a remote key file")
	}
	var got RemoteKey
	loaded, err := LoadPrivateKeyWith(path, nil, func(rk RemoteKey) (hpke.PrivateKey, error) { got = rk; return k, nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.Provider != "test-kms" || got.MLKEMKey != "mlkem-1" || got.ECDHKey != "ecdh-1" ||
		!bytes.Equal(got.MLKEMPub, r.MLKEMPub) || !bytes.Equal(got.ECDHPub, r.ECDHPub) {
		t.Fatalf("connector got %+v", got)
	}

	// lock.pub is an ordinary public key: senders see no difference.
	pub, err := LoadPublicKey(filepath.Join(dir, PubKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	var locked, out bytes.Buffer
	if err := Encrypt(&locked, strings.NewReader("hello"), []hpke.PublicKey{pub}, "a.txt", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(&out, &locked, loaded, nil); err != nil || out.String() != "hello" {
		t.Fatalf("got %q, %v", out.String(), err)
	}
}

func TestRemoteKeyFileRefusals(t *testing.T) {
	dir := t.TempDir()
	k, r := localHalves(t)
	if err := WriteRemoteKeyPair(dir, k, r); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, PrivKeyFile)

	if _, err := LoadPrivateKeyWith(path, nil, nil); err == nil || !strings.Contains(err.Error(), "test-kms") {
		t.Fatalf("no connector: %v", err)
	}
	other, _ := localHalves(t)
	if _, err := LoadPrivateKeyWith(path, nil, func(RemoteKey) (hpke.PrivateKey, error) { return other, nil }); err == nil ||
		!strings.Contains(err.Error(), "do not match") {
		t.Fatalf("KMS keys swapped for others were accepted: %v", err)
	}
	boom := errors.New("access denied")
	if _, err := LoadPrivateKeyWith(path, nil, func(RemoteKey) (hpke.PrivateKey, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("connector error lost: %v", err)
	}
	// Old programs must not mistake it for a local key.
	if _, err := LoadPrivateKey(path); err == nil {
		t.Fatal("remote key file loaded as a local key")
	}
	// Halves that don't match the key are refused at write time.
	bad := r
	bad.ECDHPub = other.PublicKey().Bytes()[len(r.MLKEMPub):]
	if err := WriteRemoteKeyPair(t.TempDir(), k, bad); err == nil {
		t.Fatal("mismatched halves written")
	}
	// Never overwrites an existing key.
	if err := WriteRemoteKeyPair(dir, k, r); err == nil {
		t.Fatal("overwrote an existing lock.key")
	}
}

func TestLoadPrivateKeyWithLocalKey(t *testing.T) {
	dir := t.TempDir()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyPair(dir, k); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, PrivKeyFile))
	if IsRemoteKeyFile(b) {
		t.Fatal("local key taken for a remote one")
	}
	got, err := LoadPrivateKeyWith(filepath.Join(dir, PrivKeyFile), nil, nil)
	if err != nil || KeyID(got.PublicKey()) != KeyID(k.PublicKey()) {
		t.Fatalf("local key: %v", err)
	}
}

func TestEncSizeMatchesKEM(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := hpke.Seal(k.PublicKey(), kdf, aead, nil, make([]byte, keySize))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(ct) - keySize - tagSize; got != encSize {
		t.Fatalf("encapsulation is %d bytes, encSize says %d", got, encSize)
	}
}
