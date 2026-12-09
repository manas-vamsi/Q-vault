package pkcs11

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"os"
	"runtime"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// TestRealModule runs against a real PKCS#11 3.2 library with ML-DSA and
// SLH-DSA (e.g. SoftHSMv2 built with OpenSSL 3.5+):
//
//	QVAULT_TEST_PKCS11_MODULE=/usr/local/lib/softhsm/libsofthsm2.so
//	QVAULT_TEST_PKCS11_TOKEN=qvault-ci QVAULT_TEST_PKCS11_PIN=1234 go test ./internal/pkcs11
//
// It makes session-only key pairs (gone when the test ends), opens them as
// Q-Vault does, and checks every signature with Go's own ML-DSA and
// CIRCL's SLH-DSA, so the token's signatures and contexts are real.
func TestRealModule(t *testing.T) {
	lib := os.Getenv("QVAULT_TEST_PKCS11_MODULE")
	if lib == "" {
		t.Skip("set QVAULT_TEST_PKCS11_MODULE, QVAULT_TEST_PKCS11_TOKEN and QVAULT_TEST_PKCS11_PIN to test a real HSM library")
	}
	token, pin := os.Getenv("QVAULT_TEST_PKCS11_TOKEN"), os.Getenv("QVAULT_TEST_PKCS11_PIN")
	ctx := context.Background()
	m, err := loadModule(lib)
	if err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(randBytes(4))
	mlLabel, slhLabel := "qvault-test-mldsa-"+suffix, "qvault-test-slh-"+suffix
	// The generating session must stay open: session objects live with it.
	genSession := generate(t, m, token, pin, 0x1c, ckkMLDSA, ckpMLDSA87, mlLabel)
	generate(t, m, token, pin, 0x2d, ckkSLHDSA, ckpSLHDSA128s, slhLabel)
	defer m.call(fnCloseSession, uintptr(genSession))

	pinFn := func(string) ([]byte, error) { return []byte(pin), nil }
	ml, err := Open("pkcs11:token="+token+";object="+mlLabel, lib, pinFn)
	if err != nil {
		t.Fatal(err)
	}
	mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), ml.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("qvault-seal/v5\n1\nnone\nabcd\n1\n2026-12-10T10:00:00Z\nnone\n")
	for _, c := range []string{"qvault-seal/v5", "qvault-lock-author/v1", "qvault-key-check/v1"} {
		sig, err := ml.SignWithContext(ctx, msg, c)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(mlPub, msg, sig, &mldsa.Options{Context: c}); err != nil {
			t.Fatalf("ML-DSA signature under context %q does not verify: %v", c, err)
		}
		if mldsa.Verify(mlPub, msg, sig, &mldsa.Options{Context: c + "x"}) == nil {
			t.Fatalf("the token ignored the context %q", c)
		}
	}

	slh, err := Open("pkcs11:token="+token+";object="+slhLabel, lib, pinFn)
	if err != nil {
		t.Fatal(err)
	}
	slhPub := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err := slhPub.UnmarshalBinary(slh.PublicKey()); err != nil {
		t.Fatal(err)
	}
	sig, err := slh.SignMessage(ctx, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !slhdsa.Verify(&slhPub, slhdsa.NewMessage(msg), sig, nil) {
		t.Fatal("SLH-DSA signature does not verify with an empty context")
	}
}

// generate makes a session-only key pair on the token and returns the
// session that holds it (CKM_*_KEY_PAIR_GEN, test use only).
func generate(t *testing.T, m *module, token, userPIN string, mech, keyType, pset uint64, label string) uint64 {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	slot, err := m.findToken(token)
	if err != nil {
		t.Fatal(err)
	}
	session, err := m.openSession(slot)
	if err != nil {
		t.Fatal(err)
	}
	if !m.loggedIn[slot] {
		var p runtime.Pinner
		c := []byte(userPIN)
		err := m.ok("C_Login", fnLogin, uintptr(session), ckuUser, addr(&p, c), uintptr(len(c)))
		p.Unpin()
		if e, ok := err.(*Error); err != nil && !(ok && e.RV == ckrUserAlreadyLoggedIn) {
			t.Fatal(err)
		}
		m.loggedIn[slot] = true
	}
	var p runtime.Pinner
	defer p.Unpin()
	no, yes := []byte{0}, []byte{1}
	tmpl := func(attrs ...[]byte) (uintptr, uintptr) {
		var b []byte
		for _, a := range attrs {
			b = append(b, a...)
		}
		return addr(&p, b), uintptr(len(attrs))
	}
	at := func(typ uint64, v []byte) []byte { return m.l.triple(typ, pin(&p, v), uint64(len(v))) }
	const ckaTokenAttr, ckaPrivate, ckaSensitive, ckaVerify, ckaSign = 0x001, 0x002, 0x103, 0x10a, 0x108
	pubT, pubN := tmpl(at(ckaTokenAttr, no), at(ckaLabel, []byte(label)), at(ckaParameterSet, m.l.ulongBytes(pset)),
		at(ckaVerify, yes), at(ckaKeyType, m.l.ulongBytes(keyType)))
	privT, privN := tmpl(at(ckaTokenAttr, no), at(ckaLabel, []byte(label)), at(ckaPrivate, yes),
		at(ckaSensitive, yes), at(ckaSign, yes), at(ckaKeyType, m.l.ulongBytes(keyType)))
	mechanism := m.l.triple(mech, nil, 0)
	pubH, privH := m.l.ulongBytes(0), m.l.ulongBytes(0)
	const fnGenerateKeyPair = 59
	if err := m.ok("C_GenerateKeyPair", fnGenerateKeyPair, uintptr(session), addr(&p, mechanism),
		pubT, pubN, privT, privN, addr(&p, pubH), addr(&p, privH)); err != nil {
		t.Fatalf("generate %s: %v", label, err)
	}
	return session
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
