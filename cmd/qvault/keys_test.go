package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withoutPassphrase(env []string) []string {
	var out []string
	for _, e := range env {
		if !strings.HasPrefix(e, passphraseEnv+"=") {
			out = append(out, e)
		}
	}
	return out
}

func TestKeyProtection(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "docs", "a.txt"), "a")
	ok(t, dir, "keep secret", "keygen", "-dir", mkdir(t, dir, "keys"))
	ok(t, dir, "Key ID", "lock-keygen", "-dir", mkdir(t, dir, "lockkeys"))
	for _, f := range []string{filepath.Join("keys", "qvault.key"), filepath.Join("lockkeys", "lock.key")} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		if !strings.Contains(string(b), "qvault-encrypted-key/v1") || strings.Contains(string(b), "mldsa87") || strings.Contains(string(b), `"key":`) {
			t.Fatalf("%s is not protected:\n%s", f, b)
		}
	}
	ok(t, dir, "Locked 1 files", "lock", "-to", filepath.Join("lockkeys", "lock.pub"), "-out", "locked", "docs")
	unlock := []string{"unlock", "-key", filepath.Join("lockkeys", "lock.key"), "-out", "o", "locked"}

	out, code := runEnv(t, dir, []string{passphraseEnv + "=wrong passphrase here"}, unlock...)
	if code == 0 || !strings.Contains(out, "wrong passphrase") {
		t.Fatalf("wrong passphrase: exit %d\n%s", code, out)
	}
	out, code = runEnv(t, dir, nil, unlock...) // no passphrase and no terminal
	if code == 0 || !strings.Contains(out, "a passphrase is needed") {
		t.Fatalf("no passphrase: exit %d\n%s", code, out)
	}
	ok(t, dir, "Opened 1 files", unlock...)

	out, code = runEnv(t, dir, []string{passphraseEnv + "=short"}, "keygen", "-dir", mkdir(t, dir, "weak"))
	if code == 0 || !strings.Contains(out, "at least 12") {
		t.Fatalf("short passphrase: exit %d\n%s", code, out)
	}

	t.Run("protect an existing unprotected key", func(t *testing.T) {
		out := ok(t, dir, "keep secret", "keygen", "-no-passphrase", "-dir", mkdir(t, dir, "plain"))
		if !strings.Contains(out, "NOT passphrase-protected") {
			t.Fatalf("missing warning:\n%s", out)
		}
		plainKey := filepath.Join("plain", "qvault.key")
		// An unprotected key must load without asking (the seal then fails
		// later at the unreachable TSA, which is fine here).
		out, code := runEnv(t, dir, nil, "seal", "-key", plainKey, "-no-pdf-check", "-tsa", "http://127.0.0.1:1", "docs")
		if strings.Contains(out, "a passphrase is needed") || !strings.Contains(out, "is not passphrase-protected") {
			t.Fatalf("unprotected key must load with a warning, not a prompt (exit %d):\n%s", code, out)
		}
		ok(t, dir, "now passphrase-protected", "protect-key", plainKey)
		fails(t, dir, "already passphrase-protected", "protect-key", plainKey)
		fails(t, dir, "not a Q-Vault private key", "protect-key", filepath.Join("plain", "qvault.pub"))
		out, code = runEnv(t, dir, nil, "seal", "-key", plainKey, "-no-pdf-check", "-tsa", "http://127.0.0.1:1", "docs")
		if code == 0 || !strings.Contains(out, "a passphrase is needed") {
			t.Fatalf("protected key used without passphrase: exit %d\n%s", code, out)
		}
	})
}
