package seal

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/keyfile"
)

func TestProtectedSealingKey(t *testing.T) {
	dir := t.TempDir()
	k, _ := GenerateKey()
	pass := []byte("a long enough passphrase")
	if err := WriteKeyPairProtected(dir, k, pass); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, PrivKeyFile)
	if _, err := LoadPrivateKey(path); !errors.Is(err, keyfile.ErrPassphraseNeeded) {
		t.Fatalf("without passphrase: got %v", err)
	}
	if _, err := LoadPrivateKeyWithPassphrase(path, []byte("the wrong passphrase!")); !errors.Is(err, keyfile.ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: got %v", err)
	}
	got, err := LoadPrivateKeyWithPassphrase(path, pass)
	if err != nil || !got.Public().mldsa.Equal(k.Public().mldsa) {
		t.Fatalf("right passphrase: %v", err)
	}
	if err := WriteKeyPairProtected(t.TempDir(), k, []byte("short")); err == nil {
		t.Fatal("short passphrase accepted")
	}
}
