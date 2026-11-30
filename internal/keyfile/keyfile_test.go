package keyfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var pass = []byte("correct horse battery staple")

func TestRoundTripAndWrongPassphrase(t *testing.T) {
	plain := []byte(`{"format":"qvault-key/v1","mldsa87":"c2VjcmV0"}`)
	enc, err := Encrypt(plain, pass)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, []byte("c2VjcmV0")) || !IsEncrypted(enc) || IsEncrypted(plain) {
		t.Fatal("secret visible, or detection wrong")
	}
	got, err := Decrypt(enc, pass)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := Decrypt(enc, []byte("wrong horse battery staple")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: got %v", err)
	}
}

func TestTamperedFilesRejected(t *testing.T) {
	enc, _ := Encrypt([]byte("secret key"), pass)
	edit := func(f func(e *envelope)) []byte {
		var e envelope
		json.Unmarshal(enc, &e)
		f(&e)
		b, _ := json.Marshal(e)
		return b
	}
	cases := map[string][]byte{
		"weakened time cost": edit(func(e *envelope) { e.Time = 1 }), // allowed range, but authenticated
		"weakened memory":    edit(func(e *envelope) { e.MemoryKiB = 19 * 1024 }),
		"memory bomb":        edit(func(e *envelope) { e.MemoryKiB = 1 << 30 }),
		"toy memory":         edit(func(e *envelope) { e.MemoryKiB = 8 }),
		"zero threads":       edit(func(e *envelope) { e.Threads = 0 }),
		"other KDF":          edit(func(e *envelope) { e.KDF = "pbkdf2" }),
		"short salt":         edit(func(e *envelope) { e.Salt = e.Salt[:4] }),
		"flipped ciphertext": edit(func(e *envelope) { e.Ciphertext[0] ^= 1 }),
		"swapped salt":       edit(func(e *envelope) { e.Salt[0] ^= 1 }),
		"not a key file":     []byte("hello"),
		"plain key file":     []byte(`{"format":"qvault-key/v1"}`),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Decrypt(b, pass); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestShortPassphraseRefused(t *testing.T) {
	for _, p := range []string{"", "short", "           x"} {
		if _, err := Encrypt([]byte("k"), []byte(p)); err == nil {
			t.Fatalf("passphrase %q accepted", p)
		}
	}
}

func TestReviewHardening(t *testing.T) {
	enc, _ := Encrypt([]byte("k"), pass)
	edit := func(f func(e *envelope)) []byte {
		var e envelope
		json.Unmarshal(enc, &e)
		f(&e)
		b, _ := json.Marshal(e)
		return b
	}
	for name, b := range map[string][]byte{
		"512 MiB memory": edit(func(e *envelope) { e.MemoryKiB = 512 * 1024 }),
		"255 threads":    edit(func(e *envelope) { e.Threads = 255 }),
		"huge salt":      edit(func(e *envelope) { e.Salt = make([]byte, 4096) }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Decrypt(b, pass); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("oversized key file is not read", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "big.key")
		os.WriteFile(p, bytes.Repeat([]byte(" "), maxFileSize+1), 0o600)
		if _, err := ReadPrivate(p, pass); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("length counts characters, not bytes", func(t *testing.T) {
		if err := CheckPassphrase([]byte("भूमि रिकॉर्ड सुरक्षित")); err != nil {
			t.Fatalf("Hindi passphrase rejected: %v", err)
		}
		if err := CheckPassphrase([]byte("भूमि")); err == nil { // 4 characters, 12 bytes
			t.Fatal("4-character passphrase accepted because it is 12 bytes")
		}
	})
}

func TestReadPrivateAndProtect(t *testing.T) {
	dir := t.TempDir()
	plain := []byte(`{"format":"qvault-key/v1"}`)
	if got, _ := Protect(plain, nil); !bytes.Equal(got, plain) {
		t.Fatal("nil passphrase must leave the file unprotected")
	}
	enc, err := Protect(plain, pass)
	if err != nil || !IsEncrypted(enc) {
		t.Fatalf("protect: %v", err)
	}
	plainPath, encPath := filepath.Join(dir, "plain.key"), filepath.Join(dir, "enc.key")
	os.WriteFile(plainPath, plain, 0o600)
	os.WriteFile(encPath, enc, 0o600)

	if got, err := ReadPrivate(plainPath, nil); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("plain file: %v", err)
	}
	if _, err := ReadPrivate(encPath, nil); !errors.Is(err, ErrPassphraseNeeded) {
		t.Fatalf("protected, no passphrase: %v", err)
	}
	if _, err := ReadPrivate(encPath, []byte("wrong wrong wrong")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("protected, wrong passphrase: %v", err)
	}
	if got, err := ReadPrivate(encPath, pass); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("protected, right passphrase: %v", err)
	}
	if _, err := ReadPrivate(filepath.Join(dir, "missing.key"), pass); err == nil {
		t.Fatal("missing file accepted")
	}
}
