package seal

import (
	"bytes"
	"context"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/ers"
	"github.com/manas-vamsi/Q-vault/internal/merkle"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// pool trusts the roots of all given fake TSAs.
func pool(servers ...*tsatest.Server) *x509.CertPool {
	p := x509.NewCertPool()
	for _, s := range servers {
		p.AppendCertsFromPEM(s.RootPEM)
	}
	return p
}

func clientFor(s *tsatest.Server) tsa.Client {
	return tsa.Client{URL: s.URL, Roots: s.Roots, Now: s.Now}
}

// sealedDocs seals two documents with TSA srv and returns key, folder and
// proof paths by document name.
func sealedDocs(t *testing.T, srv *tsatest.Server, chain string) (*PrivateKey, string, map[string]string) {
	t.Helper()
	k, _ := GenerateKey()
	docs := t.TempDir()
	os.WriteFile(filepath.Join(docs, "deed.txt"), []byte("sale deed, plot 42"), 0o644)
	os.WriteFile(filepath.Join(docs, "offer.txt"), []byte("offer letter"), 0o644)
	out := filepath.Join(t.TempDir(), "proofs")
	if _, err := SealDir(context.Background(), k, docs, out, Options{TSA: clientFor(srv), ChainFile: chain}); err != nil {
		t.Fatal(err)
	}
	return k, docs, map[string]string{"deed.txt": proofFor(t, out, "deed.txt"), "offer.txt": proofFor(t, out, "offer.txt")}
}

func TestRenewKeepsProofValid(t *testing.T) {
	srv := tsatest.New(t)
	roots := pool(srv)
	chain := filepath.Join(t.TempDir(), "qvault.chain")
	k, docs, proofs := sealedDocs(t, srv, chain)
	opts := Options{TSA: clientFor(srv), ChainFile: chain}
	paths := []string{proofs["deed.txt"], proofs["offer.txt"]}

	for round := 1; round <= 2; round++ {
		res, err := Renew(context.Background(), k, paths, roots, opts)
		if err != nil {
			t.Fatalf("renewal %d: %v", round, err)
		}
		for _, r := range res {
			if r.Renewals != round || r.RenewBy.IsZero() {
				t.Fatalf("renewal %d: got %+v", round, r)
			}
		}
	}
	for name, proof := range proofs {
		p, info, err := VerifyFile(k.Public(), filepath.Join(docs, name), proof, roots)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(p.Renewals) != 2 || len(p.Stamps) != 3 || p.File != name || !info.Time.Equal(p.Stamps[0].Time) {
			t.Fatalf("%s: got %d renewals, %d stamps, file %q", name, len(p.Renewals), len(p.Stamps), p.File)
		}
	}
	rep, err := VerifyChain(k.Public(), chain, roots)
	if err != nil || rep.Seals != 3 {
		t.Fatalf("chain with renewal batches: %+v, %v", rep, err)
	}
	t.Run("renewed proof still catches an edited document", func(t *testing.T) {
		os.WriteFile(filepath.Join(docs, "deed.txt"), []byte("sale deed, plot 43"), 0o644)
		if _, _, err := VerifyFile(k.Public(), filepath.Join(docs, "deed.txt"), proofs["deed.txt"], roots); err == nil {
			t.Fatal("edited document verified")
		}
	})
}

func TestRenewalTampering(t *testing.T) {
	srv := tsatest.New(t)
	roots := pool(srv)
	k, docs, proofs := sealedDocs(t, srv, "")
	for i := 0; i < 2; i++ {
		if _, err := Renew(context.Background(), k, []string{proofs["deed.txt"], proofs["offer.txt"]}, roots, Options{TSA: clientFor(srv)}); err != nil {
			t.Fatal(err)
		}
	}
	deed := filepath.Join(docs, "deed.txt")
	read := func(p string) ers.Record {
		der, _ := os.ReadFile(p)
		r, err := ers.Unmarshal(der)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	write := func(r ers.Record) string {
		der, err := ers.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "bad.ers")
		os.WriteFile(p, der, 0o644)
		return p
	}
	d, o := read(proofs["deed.txt"]).Stamps, read(proofs["offer.txt"]).Stamps

	cases := map[string]string{
		"middle renewal dropped":         write(ers.Record{Stamps: []ers.Stamp{d[0], d[2]}}),
		"initial seal dropped":           write(ers.Record{Stamps: []ers.Stamp{d[1], d[2]}}),
		"renewals reordered":             write(ers.Record{Stamps: []ers.Stamp{d[0], d[2], d[1]}}),
		"renewal grafted from other doc": write(ers.Record{Stamps: []ers.Stamp{d[0], o[1], o[2]}}),
		"renewal number edited": tamperStamp(t, proofs["deed.txt"], 1, func(_ *ers.Stamp, pl *payload) {
			editMeta(pl, func(m *Meta) { m.Renewal = 5 })
		}),
		"renewal backdated": tamperStamp(t, proofs["deed.txt"], 2, func(_ *ers.Stamp, pl *payload) {
			pl.Seal.SealedAt = "2001-01-01T00:00:00Z"
		}),
		"renewal points at another timestamp": tamperStamp(t, proofs["deed.txt"], 2, func(st *ers.Stamp, _ *payload) {
			st.ReducedHashtree[0] = o[2].ReducedHashtree[0]
		}),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := VerifyFile(k.Public(), deed, bad, roots); err == nil {
				t.Fatal("tampered renewal accepted")
			}
		})
	}

	t.Run("dropping the newest renewals leaves an older but valid proof", func(t *testing.T) {
		// RFC 4998 allows this: the proof is weaker (it relies on older
		// timestamps), not false.
		p, _, err := VerifyFile(k.Public(), deed, write(ers.Record{Stamps: d[:2]}), roots)
		if err != nil || len(p.Renewals) != 1 {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("another key cannot renew these proofs", func(t *testing.T) {
		other, _ := GenerateKey()
		if _, err := Renew(context.Background(), other, []string{proofs["deed.txt"]}, roots, Options{TSA: clientFor(srv)}); err == nil {
			t.Fatal("renewed with someone else's key")
		}
	})
}

func TestRenewalTiming(t *testing.T) {
	t.Run("renewed in time", func(t *testing.T) {
		a := tsatest.NewWithOptions(t, tsatest.Options{NotAfter: time.Now().Add(time.Hour)})
		b := tsatest.NewWithOptions(t, tsatest.Options{Offset: 30 * time.Minute})
		k, docs, proofs := sealedDocs(t, a, "")
		if _, err := Renew(context.Background(), k, []string{proofs["deed.txt"]}, pool(a, b), Options{TSA: clientFor(b)}); err != nil {
			t.Fatal(err)
		}
		p, _, err := VerifyFile(k.Public(), filepath.Join(docs, "deed.txt"), proofs["deed.txt"], pool(a, b))
		if err != nil || !p.Stamps[1].Time.After(p.Stamps[0].Time) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("renewed too late is refused and leaves the proof unchanged", func(t *testing.T) {
		// TSA a's certificate expires in an hour; the renewal timestamp comes
		// from a clock two hours ahead, i.e. after a's certificate expired.
		a := tsatest.NewWithOptions(t, tsatest.Options{NotAfter: time.Now().Add(time.Hour)})
		late := tsatest.NewWithOptions(t, tsatest.Options{Offset: 2 * time.Hour})
		k, _, proofs := sealedDocs(t, a, "")
		before, _ := os.ReadFile(proofs["deed.txt"])
		_, err := Renew(context.Background(), k, []string{proofs["deed.txt"]}, pool(a, late), Options{TSA: clientFor(late)})
		if err == nil || !strings.Contains(err.Error(), "renewed too late") {
			t.Fatalf("got %v", err)
		}
		if after, _ := os.ReadFile(proofs["deed.txt"]); !bytes.Equal(before, after) {
			t.Fatal("a failed renewal changed the proof")
		}
	})

	t.Run("expired proof is reported and cannot be renewed", func(t *testing.T) {
		srv := tsatest.New(t) // certificate valid for 24 hours
		k, docs, proofs := sealedDocs(t, srv, "")
		timeNow = func() time.Time { return time.Now().Add(48 * time.Hour) } // two days later
		defer func() { timeNow = time.Now }()
		_, _, err := VerifyFile(k.Public(), filepath.Join(docs, "deed.txt"), proofs["deed.txt"], pool(srv))
		if err == nil || !strings.Contains(err.Error(), "needed renewal") {
			t.Fatalf("verify: got %v", err)
		}
		_, err = Renew(context.Background(), k, []string{proofs["deed.txt"]}, pool(srv), Options{TSA: clientFor(srv)})
		if err == nil || !strings.Contains(err.Error(), "cannot renew") {
			t.Fatalf("renew: got %v", err)
		}
	})

	t.Run("valid today, needs renewal once the certificate expires", func(t *testing.T) {
		srv := tsatest.New(t) // certificate valid for 24 hours
		k, docs, proofs := sealedDocs(t, srv, "")
		der, _ := os.ReadFile(proofs["deed.txt"])
		rec, _ := ers.Unmarshal(der)
		doc, _ := os.ReadFile(filepath.Join(docs, "deed.txt"))
		if _, err := verifyRecord(k.Public(), merkle.Sum(doc), rec, pool(srv), time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyRecord(k.Public(), merkle.Sum(doc), rec, pool(srv), time.Now().Add(48*time.Hour)); err == nil {
			t.Fatal("proof with an expired, unrenewed timestamp accepted")
		}
	})
}

func TestRenewBadInput(t *testing.T) {
	srv := tsatest.New(t)
	k, _, proofs := sealedDocs(t, srv, "")
	opts := Options{TSA: clientFor(srv)}
	notProof := filepath.Join(t.TempDir(), "x.ers")
	os.WriteFile(notProof, []byte("not a proof"), 0o644)
	cases := map[string]struct {
		paths []string
		roots *x509.CertPool
	}{
		"nothing to renew":  {nil, pool(srv)},
		"same proof twice":  {[]string{proofs["deed.txt"], proofs["deed.txt"]}, pool(srv)},
		"not a proof":       {[]string{notProof}, pool(srv)},
		"missing file":      {[]string{filepath.Join(t.TempDir(), "gone.ers")}, pool(srv)},
		"no trusted roots":  {[]string{proofs["deed.txt"]}, nil},
		"untrusted old TSA": {[]string{proofs["deed.txt"]}, x509.NewCertPool()},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Renew(context.Background(), k, c.paths, c.roots, opts); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := Renew(context.Background(), k, []string{proofs["deed.txt"]}, pool(srv), Options{}); err == nil {
		t.Fatal("renewed without a timestamp authority")
	}
}

// TestIndependentCheckOfRenewedProof reads a twice-renewed proof with
// asn1crypto (Python), which shares no code with Q-Vault.
func TestIndependentCheckOfRenewedProof(t *testing.T) {
	py := filepath.Join("..", "..", ".venv", "Scripts", "python.exe")
	if runtime.GOOS != "windows" {
		py = filepath.Join("..", "..", ".venv", "bin", "python")
	}
	if exec.Command(py, "-c", "import asn1crypto").Run() != nil {
		t.Skip("no Python with asn1crypto")
	}
	srv := tsatest.New(t)
	k, docs, proofs := sealedDocs(t, srv, "")
	for i := 0; i < 2; i++ {
		if _, err := Renew(context.Background(), k, []string{proofs["deed.txt"]}, pool(srv), Options{TSA: clientFor(srv)}); err != nil {
			t.Fatal(err)
		}
	}
	check := filepath.Join("testdata", "check_ers.py")
	out, err := exec.Command(py, check, proofs["deed.txt"], filepath.Join(docs, "deed.txt")).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "renewals=2") {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := exec.Command(py, check, proofs["deed.txt"], filepath.Join(docs, "offer.txt")).CombinedOutput(); err == nil {
		t.Fatalf("independent checker accepted the wrong document: %s", out)
	}
}
