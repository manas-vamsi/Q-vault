package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/gcpkms/gcpkmstest"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// TestGCPKMSKeyFlow runs the real qvault binary with its ML-DSA-87 key in a
// fake Google Cloud KMS, reached with genuine service-account credentials.
func TestGCPKMSKeyFlow(t *testing.T) {
	dir := t.TempDir()
	kms := gcpkmstest.New(t)
	tsaSrv := tsatest.New(t)
	env := append(kms.Env(), passphraseEnv+"="+testPassphrase)
	run := func(wantOK bool, want string, args ...string) string {
		t.Helper()
		out, code := runEnv(t, dir, env, args...)
		if (code == 0) != wantOK || !strings.Contains(out, want) {
			t.Fatalf("qvault %v: exit %d, want ok=%v with %q in:\n%s", args, code, wantOK, want, out)
		}
		return out
	}
	signs := func() int {
		n := 0
		for _, r := range kms.Requests() {
			if r.Method == "POST" {
				n++
			}
		}
		return n
	}
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(tsaSrv.RootPEM))
	write(t, filepath.Join(dir, "docs", "deed.txt"), "sale deed, plot 42")
	key, pub := filepath.Join("keys", "qvault.key"), filepath.Join("keys", "qvault.pub")
	chain := filepath.Join("keys", "qvault.chain")
	seal := []string{"seal", "-key", key, "-no-pdf-check", "-tsa", tsaSrv.URL, "-tsa-roots", "tsa-roots", "docs"}

	out := run(true, "it never leaves the provider", "keygen", "-gcp-kms", gcpkmstest.KeyName, "-dir", mkdir(t, dir, "keys"))
	if !strings.Contains(out, "gcp-kms key "+gcpkmstest.KeyName) {
		t.Fatalf("key version not named:\n%s", out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, key)); !strings.Contains(string(b), "qvault-encrypted-key/v1") {
		t.Fatalf("KMS key file is not passphrase-protected:\n%s", b)
	}
	if len(kms.Requests()) != 2 || signs() != 1 {
		t.Fatalf("keygen must fetch the public key once and sign one check: %+v", kms.Requests())
	}

	run(true, "Sealed 1 files", seal...)
	if len(kms.Requests()) != 4 || signs() != 3 {
		t.Fatalf("a seal must cost one key check and one signature, and no public-key fetch: %+v", kms.Requests())
	}

	t.Run("verifying needs no Google Cloud at all", func(t *testing.T) {
		before := len(kms.Requests())
		ok(t, dir, "VALID", "verify", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", chain,
			filepath.Join("docs", "deed.txt"), proofOf(t, dir, "deed.txt"))
		ok(t, dir, "CHAIN OK: 1 batches", "verify-chain", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", chain)
		if len(kms.Requests()) != before {
			t.Fatal("verification called KMS")
		}
	})

	t.Run("a swapped KMS key never produces a seal", func(t *testing.T) {
		kms.Misbehave("other key")
		defer kms.Misbehave("")
		run(false, "does not verify", seal...)
		ok(t, dir, "CHAIN OK: 1 batches", "verify-chain", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", chain)
	})

	t.Run("Cloud KMS errors are shown", func(t *testing.T) {
		kms.Misbehave("fail")
		defer kms.Misbehave("")
		run(false, "PERMISSION_DENIED", seal...)
	})

	t.Run("unsuitable KMS keys are refused at keygen", func(t *testing.T) {
		kms.Describe("PQ_SIGN_ML_DSA_87") // pure ML-DSA: can't sign μ
		defer kms.Describe("PQ_SIGN_ML_DSA_87_EXTERNAL_MU")
		run(false, "PQ_SIGN_ML_DSA_87_EXTERNAL_MU", "keygen", "-gcp-kms", gcpkmstest.KeyName, "-dir", mkdir(t, dir, "bad"))
		if _, err := os.Stat(filepath.Join(dir, "bad", "qvault.key")); err == nil {
			t.Fatal("a key file was written for an unsuitable KMS key")
		}
	})

	t.Run("one cloud at a time", func(t *testing.T) {
		run(false, "choose one", "keygen", "-gcp-kms", gcpkmstest.KeyName, "-aws-kms", "alias/x", "-dir", mkdir(t, dir, "both"))
	})
}
