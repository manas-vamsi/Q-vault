package awskms_test

import (
	"bytes"
	"context"
	"crypto/hpke"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/awskms"
	"github.com/manas-vamsi/Q-vault/internal/awskms/kmstest"
	"github.com/manas-vamsi/Q-vault/internal/lock"
)

func openLock(t *testing.T, srv *kmstest.Server) hpke.PrivateKey {
	t.Helper()
	ctx := context.Background()
	ref, err := awskms.OpenLock(ctx, srv.MLKEMKeyARN, srv.ECDHKeyARN)
	if err != nil {
		t.Fatal(err)
	}
	k, err := awskms.ConnectLock(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// lockTo locks a message to pub with the real Lock file format.
func lockTo(t *testing.T, pub hpke.PublicKey, msg []byte) []byte {
	t.Helper()
	var locked bytes.Buffer
	if err := lock.Encrypt(&locked, bytes.NewReader(msg), []hpke.PublicKey{pub}, "note.txt", nil); err != nil {
		t.Fatal(err)
	}
	return locked.Bytes()
}

func TestLockKeyRoundTrip(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	k := openLock(t, srv)

	msg := []byte("offer letter, kept for 40 years")
	locked := lockTo(t, k.PublicKey(), msg) // a sender needs only the public key
	before := len(srv.Requests())
	var out bytes.Buffer
	if _, err := lock.Decrypt(&out, bytes.NewReader(locked), k, nil); err != nil {
		t.Fatalf("unlock through KMS: %v", err)
	}
	if !bytes.Equal(out.Bytes(), msg) {
		t.Fatal("unlocked text differs")
	}
	// Opening asks KMS for exactly one decapsulation and one ECDH, by ARN.
	calls := srv.Requests()[before:]
	if len(calls) != 2 || srv.Count("Decapsulate") != 1 || srv.Count("DeriveSharedSecret") != 1 {
		t.Fatalf("unexpected KMS calls: %+v", calls)
	}
	for _, c := range calls {
		if id := c.Body["KeyId"]; id != srv.MLKEMKeyARN && id != srv.ECDHKeyARN {
			t.Fatalf("%s named key %v, not a pinned ARN", c.Operation, id)
		}
	}
}

func TestLockKeyMatchesLocalKey(t *testing.T) {
	// A file locked to a local key built from the same two public halves
	// must open with the KMS key: the formats are identical.
	srv := kmstest.New(t)
	srv.Setenv(t)
	ctx := context.Background()
	ref, err := awskms.OpenLock(ctx, srv.MLKEMKeyARN, srv.ECDHKeyARN)
	if err != nil {
		t.Fatal(err)
	}
	if len(ref.MLKEMPub) != 1568 || len(ref.ECDHPub) != 97 || ref.MLKEMKey != srv.MLKEMKeyARN || ref.ECDHKey != srv.ECDHKeyARN {
		t.Fatalf("unexpected key reference: %d/%d bytes, %s %s", len(ref.MLKEMPub), len(ref.ECDHPub), ref.MLKEMKey, ref.ECDHKey)
	}
	k, err := awskms.ConnectLock(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hpke.MLKEM1024P384().NewPublicKey(append(append([]byte{}, ref.MLKEMPub...), ref.ECDHPub...))
	if err != nil {
		t.Fatal(err)
	}
	if lock.KeyID(pub) != lock.KeyID(k.PublicKey()) {
		t.Fatal("KMS Lock key has a different public key than its two halves")
	}
	var out bytes.Buffer
	if _, err := lock.Decrypt(&out, bytes.NewReader(lockTo(t, pub, []byte("x"))), k, nil); err != nil {
		t.Fatal(err)
	}
}

func TestLockKeyWrongKeysRefused(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, arnField, spec, usage, want string
	}{
		{"ML-KEM key of another size", "mlkem", "ML_KEM_768", "ENCAPSULATE_DECAPSULATE", "ML_KEM_1024"},
		{"ML-KEM key with wrong usage", "mlkem", "ML_KEM_1024", "SIGN_VERIFY", "ENCAPSULATE_DECAPSULATE"},
		{"ECDH key on another curve", "ecdh", "ECC_NIST_P256", "KEY_AGREEMENT", "ECC_NIST_P384"},
		{"P-384 key for signing", "ecdh", "ECC_NIST_P384", "SIGN_VERIFY", "KEY_AGREEMENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := kmstest.New(t)
			srv.Setenv(t)
			arn := srv.MLKEMKeyARN
			if tc.arnField == "ecdh" {
				arn = srv.ECDHKeyARN
			}
			srv.DescribeKey(arn, tc.spec, tc.usage)
			if _, err := awskms.OpenLock(ctx, srv.MLKEMKeyARN, srv.ECDHKeyARN); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want refusal naming %s, got %v", tc.want, err)
			}
		})
	}
	t.Run("keys swapped", func(t *testing.T) {
		srv := kmstest.New(t)
		srv.Setenv(t)
		if _, err := awskms.OpenLock(ctx, srv.ECDHKeyARN, srv.MLKEMKeyARN); err == nil {
			t.Fatal("swapped keys accepted")
		}
	})
	t.Run("unreadable public key", func(t *testing.T) {
		srv := kmstest.New(t)
		srv.Setenv(t)
		srv.Misbehave("garbage key")
		if _, err := awskms.OpenLock(ctx, srv.MLKEMKeyARN, srv.ECDHKeyARN); err == nil {
			t.Fatal("garbage public key accepted")
		}
	})
}

func TestLockKeyKMSFailures(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	k := openLock(t, srv)
	locked := lockTo(t, k.PublicKey(), []byte("secret"))

	t.Run("KMS uses different keys", func(t *testing.T) {
		srv.Misbehave("other key")
		defer srv.Misbehave("")
		var out bytes.Buffer
		if _, err := lock.Decrypt(&out, bytes.NewReader(locked), k, nil); err == nil || out.Len() != 0 {
			t.Fatal("file opened with the wrong KMS keys")
		}
	})
	t.Run("access denied", func(t *testing.T) {
		srv.FailWith("AccessDeniedException")
		defer srv.FailWith("")
		var out bytes.Buffer
		_, err := lock.Decrypt(&out, bytes.NewReader(locked), k, nil)
		if err == nil || out.Len() != 0 {
			t.Fatal("opened despite KMS refusing")
		}
	})
	t.Run("works again afterwards", func(t *testing.T) {
		var out bytes.Buffer
		if _, err := lock.Decrypt(&out, bytes.NewReader(locked), k, nil); err != nil || out.String() != "secret" {
			t.Fatalf("got %q, %v", out.String(), err)
		}
	})
}

func TestConnectLockRejectsBadPublicHalves(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	ctx := context.Background()
	ref, err := awskms.OpenLock(ctx, srv.MLKEMKeyARN, srv.ECDHKeyARN)
	if err != nil {
		t.Fatal(err)
	}
	bad := ref
	bad.MLKEMPub = ref.MLKEMPub[:100]
	if _, err := awskms.ConnectLock(ctx, bad); err == nil {
		t.Fatal("short ML-KEM key accepted")
	}
	bad = ref
	bad.ECDHPub = append([]byte{0x04}, make([]byte, 96)...) // not on the curve
	if _, err := awskms.ConnectLock(ctx, bad); err == nil {
		t.Fatal("invalid P-384 point accepted")
	}
}
