package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestPKCS11Wiring runs the real qvault binary against the fake PKCS#11
// library (internal/pkcs11/testdata). The fake echoes instead of signing,
// so qvault must reach the token, log in and find the key, and then refuse
// the "signature": that is the whole path short of real cryptography.
func TestPKCS11Wiring(t *testing.T) {
	cc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc not installed: can't build the fake PKCS#11 library")
	}
	libDir, err := os.MkdirTemp("", "qvault-fakep11-") // not t.TempDir: Windows can't delete a loaded DLL
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(libDir) })
	lib := filepath.Join(libDir, "fakep11.so")
	args := []string{"-shared", "-o", lib, filepath.Join("..", "..", "internal", "pkcs11", "testdata", "fakep11.c")}
	if runtime.GOOS == "windows" {
		lib = strings.TrimSuffix(lib, ".so") + ".dll"
		args[2] = lib
	} else {
		args = append(args, "-fPIC")
	}
	if b, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("build fake library: %v\n%s", err, b)
	}
	dir := t.TempDir()
	fails := func(env []string, want string, args ...string) {
		t.Helper()
		out, code := runEnv(t, dir, append(env, passphraseEnv+"="+testPassphrase), args...)
		if code == 0 || !strings.Contains(out, want) {
			t.Fatalf("qvault %v: exit %d, want failure with %q in:\n%s", args, code, want, out)
		}
	}
	env := []string{"QVAULT_PKCS11_MODULE=" + lib, "QVAULT_PKCS11_PIN=1234"}
	uri := "pkcs11:token=qvault-test;object=seal-mldsa"

	// QVAULT_PASSPHRASE (set by fails) must never be sent to the HSM as its PIN.
	fails([]string{env[0]}, "set QVAULT_PKCS11_PIN", "keygen", "-pkcs11", uri, "-dir", mkdir(t, dir, "g"))
	fails(nil, "QVAULT_PKCS11_MODULE", "keygen", "-pkcs11", uri, "-dir", mkdir(t, dir, "a"))
	fails([]string{env[0], "QVAULT_PKCS11_PIN=9999"}, "CKR_PIN_INCORRECT", "keygen", "-pkcs11", uri, "-dir", mkdir(t, dir, "b"))
	fails(env, "does not verify", "keygen", "-pkcs11", uri, "-dir", mkdir(t, dir, "c"))
	fails(env, "this half needs ML-DSA-87", "keygen", "-pkcs11", "pkcs11:token=qvault-test;object=seal-slh", "-dir", mkdir(t, dir, "d"))
	fails(env, "query attributes", "keygen", "-pkcs11", uri+"?module-path=/tmp/x.so", "-dir", mkdir(t, dir, "e"))
	fails(env, "choose one of", "keygen", "-pkcs11", uri, "-gcp-kms", "x", "-dir", mkdir(t, dir, "f"))
	for _, sub := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		if _, err := os.Stat(filepath.Join(dir, sub, "qvault.key")); err == nil {
			t.Fatalf("a key file was written in %s after a failure", sub)
		}
	}
}
