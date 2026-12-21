package pkcs11

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// buildFake compiles testdata/fakep11.c into a shared library with the
// system C compiler, or skips the test if there is none.
func buildFake(t *testing.T) string {
	t.Helper()
	cc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc not installed: can't build the fake PKCS#11 library")
	}
	// Not t.TempDir: Windows can't delete a DLL that is still loaded.
	dir, err := os.MkdirTemp("", "qvault-fakep11-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) // best effort
	out := filepath.Join(dir, "fakep11.so")
	args := []string{"-shared", "-O1", "-Wall", "-Werror", "-o", out, filepath.Join("testdata", "fakep11.c")}
	if runtime.GOOS == "windows" {
		out = strings.TrimSuffix(out, ".so") + ".dll"
		args[5] = out
	} else {
		args = append(args, "-fPIC")
	}
	if b, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("build fake PKCS#11 library: %v\n%s", err, b)
	}
	return out
}

// echo is what the fake's C_Sign returns: the request as it arrived in C.
func echo(mech, key string, param bool, ctx, msg []byte) string {
	p := "0"
	if param {
		p = "1"
	}
	return "mech=" + mech + ";key=" + key + ";param=" + p + ";hedge=0;ctx=" + hex.EncodeToString(ctx) + ";msg=" + hex.EncodeToString(msg)
}

// TestFakeModule drives the real Cryptoki calls, through the platform's C
// ABI, against a library whose struct layouts come from the C compiler.
// Subtests share the loaded library and its login state, so order matters.
func TestFakeModule(t *testing.T) {
	lib := buildFake(t)
	ctx := context.Background()
	asked := 0
	pin := func(code string) PINFunc {
		return func(token string) ([]byte, error) {
			asked++
			if token != "qvault-test" {
				t.Errorf("PIN asked for token %q", token)
			}
			return []byte(code), nil
		}
	}

	t.Run("wrong PIN", func(t *testing.T) {
		_, err := Open("pkcs11:token=qvault-test;object=seal-mldsa", lib, pin("0000"))
		var e *Error
		if !errors.As(err, &e) || e.RV != ckrPinIncorrect || !strings.Contains(err.Error(), "CKR_PIN_INCORRECT") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("failed open logs out; the next open logs in again", func(t *testing.T) {
		asked = 0
		if _, err := Open("pkcs11:token=qvault-test;object=nope", lib, pin("1234")); err == nil {
			t.Fatal("missing key found")
		}
		if _, err := Open("pkcs11:token=qvault-test;object=seal-slh", lib, pin("1234")); err != nil {
			t.Fatal(err)
		}
		if asked != 2 {
			t.Fatalf("PIN asked %d times, want 2", asked)
		}
	})

	var mldsa *Key
	t.Run("ML-DSA-87 key", func(t *testing.T) {
		asked = 0
		k, err := Open(" pkcs11:token=qvault-test;object=seal-mldsa;type=private\n", lib, pin("1234"))
		if err != nil {
			t.Fatal(err)
		}
		mldsa = k
		if k.Algorithm() != MLDSA87 || !bytes.Equal(k.PublicKey(), bytes.Repeat([]byte{0xa1}, 2592)) {
			t.Fatalf("got %s with a %d-byte public key", k.Algorithm(), len(k.PublicKey()))
		}
		if k.URI() != "pkcs11:token=qvault-test;object=seal-mldsa" {
			t.Fatalf("canonical URI %q", k.URI())
		}
		msg := []byte("qvault-seal/v5\n7\n")
		sig, err := k.SignWithContext(ctx, msg, "qvault-seal/v5")
		if err != nil {
			t.Fatal(err)
		}
		if want := echo("1d", "seal-mldsa", true, []byte("qvault-seal/v5"), msg); string(sig) != want {
			t.Fatalf("the HSM received\n%s\nwant\n%s", sig, want)
		}
		if _, err := k.SignMessage(ctx, msg); err == nil {
			t.Fatal("ML-DSA key used as SLH-DSA")
		}
		if _, err := k.SignWithContext(ctx, msg, ""); err == nil {
			t.Fatal("empty ML-DSA context accepted")
		}
	})

	t.Run("SLH-DSA key, by id, no second PIN", func(t *testing.T) {
		k, err := Open("pkcs11:token=qvault-test;id=%02", lib, pin("1234"))
		if err != nil {
			t.Fatal(err)
		}
		if asked != 0 { // the token is still logged in from earlier opens
			t.Fatalf("PIN asked %d more times for a logged-in token", asked)
		}
		if k.Algorithm() != SLHDSA128s || !bytes.Equal(k.PublicKey(), bytes.Repeat([]byte{0xb2}, 32)) {
			t.Fatalf("got %s", k.Algorithm())
		}
		msg := bytes.Repeat([]byte{0x00, 0xff, 0x7f}, 300) // binary, longer than a statement
		sig, err := k.SignMessage(ctx, msg)
		if err != nil {
			t.Fatal(err)
		}
		if want := echo("2e", "seal-slh", false, nil, msg); string(sig) != want {
			t.Fatalf("the HSM received\n%.200s\nwant\n%.200s", sig, want)
		}
		if _, err := k.SignWithContext(ctx, msg, "x"); err == nil {
			t.Fatal("SLH-DSA key used as ML-DSA")
		}
	})

	t.Run("the first key still signs after opening another", func(t *testing.T) {
		sig, err := mldsa.SignWithContext(ctx, []byte("m"), "qvault-lock-author/v1")
		if err != nil || string(sig) != echo("1d", "seal-mldsa", true, []byte("qvault-lock-author/v1"), []byte("m")) {
			t.Fatalf("got %q, %v", sig, err)
		}
	})

	for _, tc := range []struct{ name, uri, want string }{
		{"unknown token", "pkcs11:token=nope;object=seal-mldsa", `no PKCS#11 token labelled "nope" (found ["other" "qvault-test"])`},
		{"unknown key", "pkcs11:token=qvault-test;object=nope", "no private key matching"},
		{"two keys match", "pkcs11:token=qvault-test;object=dup", "more than one private key"},
		{"RSA key", "pkcs11:token=qvault-test;object=rsa-key", "key type 0x0"},
		{"ML-DSA-65 key", "pkcs11:token=qvault-test;object=mldsa65", "parameter set 0x2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Open(tc.uri, lib, pin("1234")); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error with %q, got %v", tc.want, err)
			}
		})
	}
	t.Run("no library", func(t *testing.T) {
		if _, err := Open("pkcs11:token=qvault-test;object=seal-mldsa", "", nil); err == nil || !strings.Contains(err.Error(), ModuleEnv) {
			t.Fatalf("got %v", err)
		}
		if _, err := Open("pkcs11:token=qvault-test;object=seal-mldsa", filepath.Join(t.TempDir(), "missing.so"), nil); err == nil {
			t.Fatal("missing library loaded")
		}
		if _, err := Open("pkcs11:token=qvault-test;object=seal-mldsa", filepath.Base(lib), nil); err == nil || !strings.Contains(err.Error(), "absolute path") {
			t.Fatalf("relative library path: %v", err)
		}
	})
}

func TestParseURI(t *testing.T) {
	u, err := ParseURI("pkcs11:token=My%20HSM;object=seal%3Bkey;id=%01%ff")
	if err != nil {
		t.Fatal(err)
	}
	if u.Token != "My HSM" || u.Object != "seal;key" || !bytes.Equal(u.ID, []byte{1, 0xff}) {
		t.Fatalf("got %+v", u)
	}
	if s := u.String(); s != "pkcs11:token=My%20HSM;object=seal%3Bkey;id=%01%ff" {
		t.Fatalf("String() = %q", s)
	}
	back, err := ParseURI(u.String())
	if err != nil || back.Token != u.Token || back.Object != u.Object || !bytes.Equal(back.ID, u.ID) {
		t.Fatalf("round trip: %+v, %v", back, err)
	}
	for _, bad := range []string{
		"token=x;object=y", // no scheme
		"pkcs11:object=y",  // no token
		"pkcs11:token=x",   // no key
		"pkcs11:token=x;object=y?module-path=/tmp/evil.so", // library from a key file
		"pkcs11:token=x;object=y?pin-value=1234",           // PIN in a key file
		"pkcs11:token=x;object=y;slot-id=3",                // unsupported attribute
		"pkcs11:token=x;object=y;type=cert",                // not a key
		"pkcs11:token=x;object=%zz",                        // bad escape
		"pkcs11:token=x;objecty",                           // not name=value
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestLayouts checks the hand-built C structs for both ABIs on any host.
func TestLayouts(t *testing.T) {
	x := []byte{1}
	lp64 := layout{ulong: 8, fnBase: 8}.triple(0x1d, nil, 0x2a)
	if len(lp64) != 24 || lp64[0] != 0x1d || lp64[16] != 0x2a {
		t.Fatalf("LP64 triple %x", lp64)
	}
	win := layout{ulong: 4, fnBase: 2}.triple(0x1d, nil, 0x2a)
	if len(win) != 16 || win[0] != 0x1d || win[12] != 0x2a {
		t.Fatalf("Windows triple %x", win)
	}
	runtime.KeepAlive(x)
	if (layout{ulong: 4}).getUlong([]byte{1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}) != 1 {
		t.Fatal("4-byte CK_ULONG read past its end")
	}
}
