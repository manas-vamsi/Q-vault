package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/awskms/kmstest"
)

// TestAWSLockKeyFlow runs the real qvault binary with a Lock key whose two
// private halves live in a fake AWS KMS (reached through the genuine AWS SDK).
func TestAWSLockKeyFlow(t *testing.T) {
	dir := t.TempDir()
	kms := kmstest.New(t)
	env := kms.Env() // no passphrase: a KMS Lock key needs none
	ok := func(want string, args ...string) string {
		t.Helper()
		out, code := runEnv(t, dir, env, args...)
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("qvault %v: exit %d, want %q in:\n%s", args, code, want, out)
		}
		return out
	}
	fails := func(want string, args ...string) {
		t.Helper()
		out, code := runEnv(t, dir, env, args...)
		if code == 0 || !strings.Contains(out, want) {
			t.Fatalf("qvault %v: exit %d, want failure with %q in:\n%s", args, code, want, out)
		}
	}
	keys := mkdir(t, dir, "keys")
	fails("needs both", "lock-keygen", "-aws-kms-mlkem", kms.MLKEMKeyARN, "-dir", keys)

	ok("no secret inside", "lock-keygen", "-aws-kms-mlkem", kms.MLKEMKeyARN, "-aws-kms-p384", kms.ECDHKeyARN, "-dir", keys)
	if kms.Count("Decapsulate") != 1 || kms.Count("DeriveSharedSecret") != 1 {
		t.Fatalf("keygen must prove KMS can open a file: %+v", kms.Requests())
	}
	b, _ := os.ReadFile(filepath.Join(dir, "keys", "lock.key"))
	if !strings.Contains(string(b), kms.MLKEMKeyARN) || !strings.Contains(string(b), kms.ECDHKeyARN) {
		t.Fatalf("lock.key does not name both KMS keys:\n%s", b)
	}

	write(t, filepath.Join(dir, "docs", "payslip.txt"), "salary slip, March 2026")
	ok("Locked 1", "lock", "-to", filepath.Join("keys", "lock.pub"), "docs")
	out := ok("", "unlock", "-key", filepath.Join("keys", "lock.key"), "qvault-locked")
	if strings.Contains(out, "WARNING") {
		t.Fatalf("a KMS key holds no secret, so no plain-key warning:\n%s", out)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "qvault-unlocked", "payslip.txt")); string(got) != "salary slip, March 2026" {
		t.Fatalf("unlocked %q", got)
	}

	fails("nothing to protect", "protect-key", filepath.Join("keys", "lock.key"))

	t.Run("KMS refuses", func(t *testing.T) {
		kms.FailWith("AccessDeniedException")
		defer kms.FailWith("")
		fails("AccessDenied", "unlock", "-key", filepath.Join("keys", "lock.key"), "-out", "denied", "qvault-locked")
		if entries, _ := os.ReadDir(filepath.Join(dir, "denied")); len(entries) != 0 {
			t.Fatal("files written although KMS refused")
		}
	})
	t.Run("keygen refuses a key KMS cannot use", func(t *testing.T) {
		kms.DescribeKey(kms.ECDHKeyARN, "ECC_NIST_P384", "SIGN_VERIFY")
		defer kms.DescribeKey(kms.ECDHKeyARN, "ECC_NIST_P384", "KEY_AGREEMENT")
		fails("KEY_AGREEMENT", "lock-keygen", "-aws-kms-mlkem", kms.MLKEMKeyARN, "-aws-kms-p384", kms.ECDHKeyARN, "-dir", mkdir(t, dir, "keys2"))
	})
}
