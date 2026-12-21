package gcpkms_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/manas-vamsi/Q-vault/internal/gcpkms"
	"github.com/manas-vamsi/Q-vault/internal/gcpkms/gcpkmstest"
)

var statement = []byte("qvault-seal/v5\n7\nnone\nabcd\n2\n2026-12-10T10:00:00Z\nnone\n")

func TestSLHDSAOpenAndSign(t *testing.T) {
	srv := gcpkmstest.New(t)
	srv.Setenv(t)
	ctx := context.Background()

	s, err := gcpkms.OpenSLHDSA(ctx, gcpkmstest.SLHKeyName)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PublicKey(), srv.SLHPub) || len(s.PublicKey()) != 32 {
		t.Fatalf("OpenSLHDSA returned a different public key (%d bytes)", len(s.PublicKey()))
	}
	sig, err := s.SignMessage(ctx, statement)
	if err != nil {
		t.Fatal(err)
	}
	pub := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err := pub.UnmarshalBinary(srv.SLHPub); err != nil {
		t.Fatal(err)
	}
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(statement), sig, nil) {
		t.Fatal("signature does not verify with an empty context")
	}
	reqs := srv.Requests()
	sign := reqs[len(reqs)-1].Body
	// The statement goes in "data" unchanged, with its checksum; nothing else.
	if sign["data"] != base64.StdEncoding.EncodeToString(statement) || sign["dataCrc32c"] == nil || len(sign) != 2 {
		t.Fatalf("unexpected sign request: %+v", sign)
	}
}

func TestSLHDSARefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("ML-DSA key opened as SLH-DSA", func(t *testing.T) {
		srv := gcpkmstest.New(t)
		srv.Setenv(t)
		if _, err := gcpkms.OpenSLHDSA(ctx, gcpkmstest.KeyName); err == nil || !strings.Contains(err.Error(), gcpkms.SLHAlgorithm) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("SLH-DSA key opened as ML-DSA", func(t *testing.T) {
		srv := gcpkmstest.New(t)
		srv.Setenv(t)
		if _, err := gcpkms.Open(ctx, gcpkmstest.SLHKeyName); err == nil || !strings.Contains(err.Error(), gcpkms.Algorithm) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("pre-hash SLH-DSA variant", func(t *testing.T) {
		srv := gcpkmstest.New(t)
		srv.Setenv(t)
		srv.DescribeKey(gcpkmstest.SLHKeyName, "PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256")
		if _, err := gcpkms.OpenSLHDSA(ctx, gcpkmstest.SLHKeyName); err == nil {
			t.Fatal("pre-hash variant accepted")
		}
	})
	t.Run("unreadable public key", func(t *testing.T) {
		srv := gcpkmstest.New(t)
		srv.Setenv(t)
		srv.Misbehave("garbage key")
		if _, err := gcpkms.OpenSLHDSA(ctx, gcpkmstest.SLHKeyName); err == nil || !strings.Contains(err.Error(), "SLH-DSA-SHA2-128s") {
			t.Fatalf("got %v", err)
		}
	})
	for _, mode := range []string{"bad crc", "unverified", "other name", "fail"} {
		t.Run("sign: "+mode, func(t *testing.T) {
			srv := gcpkmstest.New(t)
			srv.Setenv(t)
			s, err := gcpkms.OpenSLHDSA(ctx, gcpkmstest.SLHKeyName)
			if err != nil {
				t.Fatal(err)
			}
			srv.Misbehave(mode)
			if _, err := s.SignMessage(ctx, statement); err == nil {
				t.Fatal("bad reply accepted")
			}
		})
	}
	t.Run("message size", func(t *testing.T) {
		gcpkmstest.New(t).Setenv(t)
		s, err := gcpkms.Connect(ctx, gcpkmstest.SLHKeyName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.SignMessage(ctx, nil); err == nil {
			t.Fatal("empty message sent")
		}
		if _, err := s.SignMessage(ctx, make([]byte, 64<<10+1)); err == nil {
			t.Fatal("oversized message sent")
		}
	})
}
