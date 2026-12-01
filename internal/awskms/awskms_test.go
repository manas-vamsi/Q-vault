package awskms_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/awskms"
	"github.com/manas-vamsi/Q-vault/internal/awskms/kmstest"
)

var mu64 = bytes.Repeat([]byte{0xA5}, 64)

func TestOpenAndSign(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	ctx := context.Background()

	s, err := awskms.Open(ctx, " alias/qvault-sealing\t") // pasted with stray whitespace
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PublicKey(), srv.Pub) || s.KeyARN() != srv.KeyARN {
		t.Fatalf("Open returned key %q with a different public key", s.KeyARN())
	}
	sig, err := s.SignMu(ctx, mu64)
	if err != nil || len(sig) == 0 {
		t.Fatalf("SignMu: %v", err)
	}

	reqs := srv.Requests()
	if len(reqs) != 2 || reqs[0].Operation != "GetPublicKey" || reqs[1].Operation != "Sign" {
		t.Fatalf("unexpected calls: %+v", reqs)
	}
	sign := reqs[1].Body
	// The alias was resolved once; signing must name the exact key (ARN), send
	// μ unchanged, and ask for external-mu ML-DSA.
	if sign["KeyId"] != srv.KeyARN || sign["MessageType"] != "EXTERNAL_MU" || sign["SigningAlgorithm"] != "ML_DSA_SHAKE_256" ||
		sign["Message"] != base64.StdEncoding.EncodeToString(mu64) {
		t.Fatalf("unexpected Sign request: %+v", sign)
	}
	if !strings.Contains(reqs[1].Authorization, "AWS4-HMAC-SHA256") {
		t.Fatal("request was not signed with AWS credentials")
	}
}

func TestConnectMakesNoCallUntilSigning(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	s, err := awskms.Connect(context.Background(), srv.KeyARN)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(srv.Requests()); n != 0 {
		t.Fatalf("Connect made %d KMS calls; daily use must need only kms:Sign", n)
	}
	if _, err := s.SignMu(context.Background(), mu64); err != nil {
		t.Fatal(err)
	}
	if srv.Count("Sign") != 1 || srv.Count("GetPublicKey") != 0 {
		t.Fatalf("unexpected calls: %+v", srv.Requests())
	}
}

func TestRegionComesFromTheKeyARN(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	t.Setenv("AWS_REGION", "us-east-1") // the machine's default region differs from the key's
	s, err := awskms.Connect(context.Background(), "arn:aws:kms:eu-central-1:111122223333:key/abc")
	if err != nil {
		t.Fatal(err)
	}
	s.SignMu(context.Background(), mu64)
	reqs := srv.Requests()
	if len(reqs) != 1 || !strings.Contains(reqs[0].Authorization, "/eu-central-1/kms/aws4_request") {
		t.Fatalf("request not signed for the key's region: %+v", reqs)
	}
}

func TestOpenRejectsUnsuitableKeys(t *testing.T) {
	cases := []struct {
		name, spec, usage, mode, want string
	}{
		{"ML-DSA-65 key", "ML_DSA_65", "SIGN_VERIFY", "", "ML_DSA_87"},
		{"RSA key", "RSA_4096", "SIGN_VERIFY", "", "ML_DSA_87"},
		{"encryption key", "ML_DSA_87", "ENCRYPT_DECRYPT", "", "SIGN_VERIFY"},
		{"unreadable public key", "ML_DSA_87", "SIGN_VERIFY", "garbage key", "public key"},
		{"reply without the key ARN", "ML_DSA_87", "SIGN_VERIFY", "alias id", "did not return the key's ARN"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := kmstest.New(t)
			srv.Setenv(t)
			srv.Describe(c.spec, c.usage)
			srv.Misbehave(c.mode)
			_, err := awskms.Open(context.Background(), srv.KeyARN)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error mentioning %q", err, c.want)
			}
		})
	}
}

func TestAWSErrorsAreReported(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	ctx := context.Background()
	s, err := awskms.Open(ctx, srv.KeyARN)
	if err != nil {
		t.Fatal(err)
	}
	for _, awsErr := range []string{"AccessDeniedException", "DisabledException", "KMSInvalidStateException", "NotFoundException"} {
		t.Run(awsErr, func(t *testing.T) {
			srv.FailWith(awsErr)
			defer srv.FailWith("")
			if _, err := s.SignMu(ctx, mu64); err == nil || !strings.Contains(err.Error(), awsErr) {
				t.Fatalf("Sign: got %v", err)
			}
			if _, err := awskms.Open(ctx, srv.KeyARN); err == nil || !strings.Contains(err.Error(), awsErr) {
				t.Fatalf("Open: got %v", err)
			}
		})
	}
}

func TestBadInput(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	ctx := context.Background()
	s, _ := awskms.Connect(ctx, srv.KeyARN)
	for _, n := range []int{0, 32, 63, 65, 4096} {
		if _, err := s.SignMu(ctx, make([]byte, n)); err == nil {
			t.Fatalf("%d-byte mu accepted", n)
		}
	}
	if n := len(srv.Requests()); n != 0 {
		t.Fatalf("bad mu reached KMS (%d calls)", n)
	}
	for _, id := range []string{"", "   "} {
		if _, err := awskms.Open(ctx, id); err == nil {
			t.Fatalf("empty key ID %q accepted by Open", id)
		}
		if _, err := awskms.Connect(ctx, id); err == nil {
			t.Fatalf("empty key ID %q accepted by Connect", id)
		}
	}
}

func TestNoCredentialsIsAClearError(t *testing.T) {
	srv := kmstest.New(t)
	srv.Setenv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	_, err := awskms.Open(context.Background(), srv.KeyARN)
	if err == nil {
		t.Fatal("opened a KMS key without credentials")
	}
	if len(srv.Requests()) != 0 {
		t.Fatal("an unsigned request reached KMS")
	}
}
