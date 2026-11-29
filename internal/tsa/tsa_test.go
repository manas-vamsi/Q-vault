package tsa_test

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/tsa"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

func TestStampAndVerify(t *testing.T) {
	srv := tsatest.New(t)
	data := []byte("merkle root bytes")
	token, err := tsa.Client{URL: srv.URL}.Stamp(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}

	info, err := tsa.Verify(token, data, srv.Roots)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(info.Time) > time.Minute || info.TSA == "" {
		t.Fatalf("unexpected info %+v", info)
	}

	tests := []struct {
		name  string
		data  []byte
		roots *x509.CertPool
	}{
		{"different data", []byte("other root"), srv.Roots},
		{"untrusted TSA", data, x509.NewCertPool()},
		{"other TSA's roots", data, tsatest.New(t).Roots},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tsa.Verify(token, tc.data, tc.roots); err == nil {
				t.Fatal("expected verification to fail")
			}
		})
	}

	t.Run("corrupted token", func(t *testing.T) {
		bad := append([]byte{}, token...)
		bad[len(bad)-5] ^= 0xff
		if _, err := tsa.Verify(bad, data, srv.Roots); err == nil {
			t.Fatal("corrupted token verified")
		}
	})
}

func TestStampUnreachableTSA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := (tsa.Client{URL: "http://127.0.0.1:1"}).Stamp(ctx, []byte("x")); err == nil {
		t.Fatal("expected error")
	}
}
