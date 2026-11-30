package lock

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/keyfile"
)

func TestProtectedLockKey(t *testing.T) {
	dir := t.TempDir()
	k := key(t)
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
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("payroll")
	if out, err := open(lockBytes(t, pt, k.PublicKey()), got); err != nil || !bytes.Equal(out, pt) {
		t.Fatalf("reloaded key does not open files: %v", err)
	}
}
