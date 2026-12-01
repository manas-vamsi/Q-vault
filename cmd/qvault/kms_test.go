package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/awskms/kmstest"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// TestAWSKMSKeyFlow runs the real qvault binary with its ML-DSA-87 key in a
// fake AWS KMS (reached through the genuine AWS SDK) and checks the whole
// life of such a key.
func TestAWSKMSKeyFlow(t *testing.T) {
	dir := t.TempDir()
	kms := kmstest.New(t)
	tsaSrv := tsatest.New(t)
	awsEnv := append(kms.Env(), passphraseEnv+"="+testPassphrase)
	aws := func(want string, args ...string) string {
		t.Helper()
		out, code := runEnv(t, dir, awsEnv, args...)
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("qvault %v: exit %d, want %q in:\n%s", args, code, want, out)
		}
		return out
	}
	awsFails := func(want string, args ...string) {
		t.Helper()
		out, code := runEnv(t, dir, awsEnv, args...)
		if code == 0 || !strings.Contains(out, want) {
			t.Fatalf("qvault %v: exit %d, want failure with %q in:\n%s", args, code, want, out)
		}
	}
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(tsaSrv.RootPEM))
	write(t, filepath.Join(dir, "docs", "deed.txt"), "sale deed, plot 42")
	key, pub := filepath.Join("keys", "qvault.key"), filepath.Join("keys", "qvault.pub")
	chain := filepath.Join("keys", "qvault.chain")
	seal := []string{"seal", "-key", key, "-no-pdf-check", "-tsa", tsaSrv.URL, "-tsa-roots", "tsa-roots", "docs"}

	// Create the key from an alias: it must be pinned to the key's ARN.
	out := aws("it never leaves the provider", "keygen", "-aws-kms", "alias/qvault-sealing", "-dir", mkdir(t, dir, "keys"))
	if !strings.Contains(out, kms.KeyARN) {
		t.Fatalf("key not pinned to the ARN:\n%s", out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, key)); !strings.Contains(string(b), "qvault-encrypted-key/v1") {
		t.Fatalf("KMS key file is not passphrase-protected:\n%s", b)
	}
	if kms.Count("GetPublicKey") != 1 || kms.Count("Sign") != 1 {
		t.Fatalf("keygen calls: %+v", kms.Requests())
	}

	aws("Sealed 1 files", seal...)
	if kms.Count("GetPublicKey") != 1 || kms.Count("Sign") != 3 {
		t.Fatalf("a seal must cost one key check and one signature, with kms:Sign only: %d Sign, %d GetPublicKey",
			kms.Count("Sign"), kms.Count("GetPublicKey"))
	}

	t.Run("verifying needs no AWS at all", func(t *testing.T) {
		before := len(kms.Requests())
		ok(t, dir, "VALID", "verify", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", chain,
			filepath.Join("docs", "deed.txt"), proofOf(t, dir, "deed.txt"))
		ok(t, dir, "CHAIN OK: 1 batches", "verify-chain", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", chain)
		if len(kms.Requests()) != before {
			t.Fatal("verification called KMS")
		}
	})

	t.Run("renew and author signatures use the KMS key", func(t *testing.T) {
		aws("Renewed 1 proofs", "renew", "-key", key, "-tsa", tsaSrv.URL, "-tsa-roots", "tsa-roots", "qvault-proofs")
		aws("Key ID", "lock-keygen", "-dir", mkdir(t, dir, "lockkeys"))
		aws("Signed as author key", "lock", "-to", filepath.Join("lockkeys", "lock.pub"), "-sign", key, "-out", "locked", "docs")
		ok(t, dir, "(verified)", "unlock", "-key", filepath.Join("lockkeys", "lock.key"), "-author", pub, "-out", "opened", "locked")
	})

	t.Run("a swapped KMS key never produces a seal", func(t *testing.T) {
		kms.Misbehave("other key")
		defer kms.Misbehave("")
		awsFails("does not verify", seal...)
		ok(t, dir, "CHAIN OK: 2 batches", "verify-chain", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", chain)
	})

	t.Run("AWS errors are shown", func(t *testing.T) {
		kms.FailWith("AccessDeniedException")
		defer kms.FailWith("")
		awsFails("AccessDeniedException", seal...)
	})

	t.Run("no AWS credentials", func(t *testing.T) {
		env := append(kms.Env(), passphraseEnv+"="+testPassphrase, "AWS_ACCESS_KEY_ID=", "AWS_SECRET_ACCESS_KEY=")
		before := len(kms.Requests())
		out, code := runEnv(t, dir, env, seal...)
		if code == 0 || !strings.Contains(out, "aws-kms") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if len(kms.Requests()) != before {
			t.Fatal("a request without credentials reached KMS")
		}
	})

	t.Run("unsuitable KMS keys are refused at keygen", func(t *testing.T) {
		kms.Describe("ML_DSA_65", "SIGN_VERIFY")
		defer kms.Describe("ML_DSA_87", "SIGN_VERIFY")
		awsFails("ML_DSA_87", "keygen", "-aws-kms", kms.KeyARN, "-dir", mkdir(t, dir, "bad"))
		if _, err := os.Stat(filepath.Join(dir, "bad", "qvault.key")); err == nil {
			t.Fatal("a key file was written for an unsuitable KMS key")
		}
	})

	t.Run("protect-key works on a KMS key file", func(t *testing.T) {
		out := aws("it never leaves the provider", "keygen", "-aws-kms", kms.KeyARN, "-no-passphrase", "-dir", mkdir(t, dir, "plain"))
		if !strings.Contains(out, "NOT passphrase-protected") {
			t.Fatalf("missing warning:\n%s", out)
		}
		plain := filepath.Join("plain", "qvault.key")
		aws("now passphrase-protected", "protect-key", plain)
		aws("Sealed 1 files", "seal", "-key", plain, "-no-pdf-check", "-tsa", tsaSrv.URL, "-tsa-roots", "tsa-roots", "-out", "proofs2", "docs")
	})
}
