package tsa_test

import (
	"context"
	"crypto/sha512"
	"crypto/x509"
	"testing"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/tsa"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

func TestStampAndVerify(t *testing.T) {
	srv := tsatest.New(t)
	data := sha384("merkle root")
	token, err := tsa.Client{URL: srv.URL, Roots: srv.Roots}.Stamp(context.Background(), data)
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
		{"different data", sha384("other root"), srv.Roots},
		{"untrusted TSA", data, x509.NewCertPool()},
		{"other TSA's roots", data, tsatest.New(t).Roots},
		{"no roots at all", data, nil},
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

func TestTSAWithoutTimeStampingUsageRejected(t *testing.T) {
	srv := tsatest.NewWithoutEKU(t)
	_, err := tsa.Client{URL: srv.URL, Roots: srv.Roots}.Stamp(context.Background(), sha384("x"))
	if err == nil {
		t.Fatal("token from a certificate without time-stamping usage was accepted")
	}
}

func TestStampRejectsUntrustedOrSkewedTSA(t *testing.T) {
	srv := tsatest.New(t)
	if _, err := (tsa.Client{URL: srv.URL, Roots: x509.NewCertPool()}).Stamp(context.Background(), sha384("x")); err == nil {
		t.Fatal("untrusted TSA accepted at seal time")
	}
	future := func() time.Time { return time.Now().Add(time.Hour) }
	if _, err := (tsa.Client{URL: srv.URL, Roots: srv.Roots, Now: future}).Stamp(context.Background(), sha384("x")); err == nil {
		t.Fatal("TSA time far from local clock accepted")
	}
}

func TestStampUnreachableTSA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := (tsa.Client{URL: "http://127.0.0.1:1"}).Stamp(ctx, sha384("x")); err == nil {
		t.Fatal("expected error")
	}
}

func sha384(s string) []byte {
	h := sha512.Sum384([]byte(s))
	return h[:]
}
