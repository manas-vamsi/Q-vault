package tsa_test

import (
	"context"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestLoadAndParseRoots(t *testing.T) {
	srv := tsatest.New(t)
	block, _ := pem.Decode(srv.RootPEM)

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "root.pem"), srv.RootPEM, 0o644)
	os.WriteFile(filepath.Join(dir, "root.der"), block.Bytes, 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o644)
	empty := t.TempDir()
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "x.pem"), []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), 0o644)

	tests := []struct {
		name    string
		dir     string
		wantErr bool
	}{
		{"pem and der files", dir, false},
		{"system store", "", false},
		{"no certificates", empty, true},
		{"missing folder", filepath.Join(dir, "nope"), true},
		{"broken certificate", bad, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tsa.LoadRoots(tc.dir); (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}

	for name, in := range map[string][]byte{"pem": srv.RootPEM, "der": block.Bytes} {
		if _, err := tsa.ParseRoots(in); err != nil {
			t.Fatalf("ParseRoots(%s): %v", name, err)
		}
	}
	for name, in := range map[string][]byte{"garbage": []byte("nope"), "empty pem": []byte("-----BEGIN NOTHING-----\n-----END NOTHING-----\n")} {
		if _, err := tsa.ParseRoots(in); err == nil {
			t.Fatalf("ParseRoots(%s) accepted bad input", name)
		}
	}
}

func TestStampBadServers(t *testing.T) {
	good := tsatest.New(t)
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"server error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", 500) }},
		{"garbage reply", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("not a timestamp")) }},
		{"redirect elsewhere", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, good.URL, http.StatusTemporaryRedirect)
		}},
		{"replayed reply (wrong nonce)", replayHandler(t, good)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			if _, err := (tsa.Client{URL: srv.URL, Roots: good.Roots}).Stamp(context.Background(), sha384("x")); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if _, err := (tsa.Client{URL: good.URL, Roots: good.Roots}).Stamp(context.Background(), []byte("short")); err == nil {
		t.Fatal("non-SHA-384 digest accepted")
	}
}

// replayHandler answers every request with one reply captured earlier, as an
// attacker replaying an old timestamp would.
func replayHandler(t *testing.T, good *tsatest.Server) http.HandlerFunc {
	var old []byte
	capture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Post(good.URL, "application/timestamp-query", r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		old, _ = io.ReadAll(resp.Body)
		w.Write(old)
	}))
	defer capture.Close()
	if _, err := (tsa.Client{URL: capture.URL, Roots: good.Roots}).Stamp(context.Background(), sha384("x")); err != nil {
		t.Fatal(err)
	}
	return func(w http.ResponseWriter, _ *http.Request) { w.Write(old) }
}
