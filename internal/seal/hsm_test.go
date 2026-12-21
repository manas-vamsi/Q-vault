package seal

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"testing"
)

// fakeP11 plays a PKCS#11 3.2 HSM: it signs whole messages with an
// ML-DSA-87 key under the context it is given (CKM_ML_DSA). With
// ignoreContext it behaves like a token that drops the context parameter.
type fakeP11 struct {
	sk            *mldsa.PrivateKey
	ignoreContext bool
	contexts      []string
}

func (f *fakeP11) SignWithContext(_ context.Context, msg []byte, sigContext string) ([]byte, error) {
	f.contexts = append(f.contexts, sigContext)
	if f.ignoreContext {
		sigContext = ""
	}
	return f.sk.Sign(rand.Reader, msg, &mldsa.Options{Context: sigContext})
}

func TestContextSignerKey(t *testing.T) {
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	f := &fakeP11{sk: sk}
	ref := RemoteKey{Provider: "pkcs11", KeyID: "pkcs11:token=qvault;object=seal"}
	k, err := NewRemoteKey(context.Background(), ref, sk.PublicKey().Bytes(), f)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.SignAuthor([]byte("payslip"))
	if err != nil || k.Public().VerifyAuthor([]byte("payslip"), sig) != nil {
		t.Fatalf("author signature: %v", err)
	}
	if len(f.contexts) != 2 || f.contexts[0] != keyCheckContext || f.contexts[1] != authorContext {
		t.Fatalf("HSM was asked for contexts %q", f.contexts)
	}

	f.ignoreContext = true
	if _, err := k.SignAuthor([]byte("payslip")); err == nil {
		t.Fatal("a token that ignores the signing context was trusted")
	}
	if _, err := NewRemoteKey(context.Background(), ref, sk.PublicKey().Bytes(), f); err == nil {
		t.Fatal("a token that ignores the signing context passed the key check")
	}
	if _, err := NewRemoteKey(context.Background(), ref, sk.PublicKey().Bytes(), struct{}{}); err == nil {
		t.Fatal("a signer with no ML-DSA interface was accepted")
	}
}
