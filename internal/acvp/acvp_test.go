// Package acvp checks the post-quantum algorithms Q-Vault ships against
// NIST's official ACVP test vectors (testdata/vectors.json, cut down by
// tools/acvp_subset.py to the parameter sets we use).
package acvp

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

type test struct {
	TcID       int    `json:"tcId"`
	TestPassed *bool  `json:"testPassed"`
	Seed       string `json:"seed"`
	Pk         string `json:"pk"`
	Sk         string `json:"sk"`
	Message    string `json:"message"`
	Context    string `json:"context"`
	Signature  string `json:"signature"`
	SkSeed     string `json:"skSeed"`
	SkPrf      string `json:"skPrf"`
	PkSeed     string `json:"pkSeed"`
	D          string `json:"d"`
	Z          string `json:"z"`
	Ek         string `json:"ek"`
	C          string `json:"c"`
	K          string `json:"k"`
	M          string `json:"m"`
}

type group struct {
	ParameterSet string `json:"parameterSet"`
	Function     string `json:"function"`
	Tests        []test `json:"tests"`
}

func load(t *testing.T, set string) []group {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Sets map[string][]group `json:"sets"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	gs := v.Sets[set]
	n := 0
	for _, g := range gs {
		n += len(g.Tests)
	}
	if n == 0 {
		t.Fatalf("no vectors for %s", set)
	}
	t.Logf("%s: %d NIST test cases", set, n)
	return gs
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMLDSA87KeyGen(t *testing.T) {
	for _, g := range load(t, "ML-DSA-keyGen-FIPS204") {
		for _, tc := range g.Tests {
			k, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), unhex(t, tc.Seed))
			if err != nil {
				t.Fatalf("tc %d: %v", tc.TcID, err)
			}
			if !bytes.Equal(k.PublicKey().Bytes(), unhex(t, tc.Pk)) {
				t.Errorf("tc %d: public key differs from NIST's", tc.TcID)
			}
		}
	}
}

func TestMLDSA87Verify(t *testing.T) {
	for _, g := range load(t, "ML-DSA-sigVer-FIPS204") {
		for _, tc := range g.Tests {
			pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), unhex(t, tc.Pk))
			if err != nil {
				t.Fatalf("tc %d: %v", tc.TcID, err)
			}
			ctx := string(unhex(t, tc.Context))
			err = mldsa.Verify(pk, unhex(t, tc.Message), unhex(t, tc.Signature), &mldsa.Options{Context: ctx})
			if got := err == nil; got != *tc.TestPassed {
				t.Errorf("tc %d: valid=%v, NIST says %v (%v)", tc.TcID, got, *tc.TestPassed, err)
			}
		}
	}
}

func TestSLHDSAKeyGen(t *testing.T) {
	for _, g := range load(t, "SLH-DSA-keyGen-FIPS205") {
		for _, tc := range g.Tests {
			// FIPS 205 key generation draws SK.seed, SK.prf, PK.seed in that order.
			seeds := bytes.NewReader(unhex(t, tc.SkSeed+tc.SkPrf+tc.PkSeed))
			pub, priv, err := slhdsa.GenerateKey(seeds, slhdsa.SHA2_128s)
			if err != nil {
				t.Fatalf("tc %d: %v", tc.TcID, err)
			}
			pb, _ := pub.MarshalBinary()
			sb, _ := priv.MarshalBinary()
			if !bytes.Equal(pb, unhex(t, tc.Pk)) || !bytes.Equal(sb, unhex(t, tc.Sk)) {
				t.Errorf("tc %d: keys differ from NIST's", tc.TcID)
			}
		}
	}
}

func TestSLHDSAVerify(t *testing.T) {
	for _, g := range load(t, "SLH-DSA-sigVer-FIPS205") {
		for _, tc := range g.Tests {
			pub := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
			if err := pub.UnmarshalBinary(unhex(t, tc.Pk)); err != nil {
				t.Fatalf("tc %d: %v", tc.TcID, err)
			}
			got := slhdsa.Verify(&pub, slhdsa.NewMessage(unhex(t, tc.Message)), unhex(t, tc.Signature), unhex(t, tc.Context))
			if got != *tc.TestPassed {
				t.Errorf("tc %d: valid=%v, NIST says %v", tc.TcID, got, *tc.TestPassed)
			}
		}
	}
}

func TestMLKEM1024KeyGen(t *testing.T) {
	for _, g := range load(t, "ML-KEM-keyGen-FIPS203") {
		for _, tc := range g.Tests {
			dk, err := mlkem.NewDecapsulationKey1024(unhex(t, tc.D+tc.Z))
			if err != nil {
				t.Fatalf("tc %d: %v", tc.TcID, err)
			}
			if !bytes.Equal(dk.EncapsulationKey().Bytes(), unhex(t, tc.Ek)) {
				t.Errorf("tc %d: encapsulation key differs from NIST's", tc.TcID)
			}
		}
	}
}

func TestMLKEM1024Encapsulation(t *testing.T) {
	for _, g := range load(t, "ML-KEM-encapDecap-FIPS203") {
		for _, tc := range g.Tests {
			ek, err := mlkem.NewEncapsulationKey1024(unhex(t, tc.Ek))
			switch g.Function {
			case "encapsulationKeyCheck": // malformed keys must be refused
				if got := err == nil; got != *tc.TestPassed {
					t.Errorf("tc %d: key accepted=%v, NIST says %v", tc.TcID, got, *tc.TestPassed)
				}
			case "encapsulation":
				if err != nil {
					t.Fatalf("tc %d: %v", tc.TcID, err)
				}
				k, c, err := mlkemtest.Encapsulate1024(ek, unhex(t, tc.M))
				if err != nil || !bytes.Equal(k, unhex(t, tc.K)) || !bytes.Equal(c, unhex(t, tc.C)) {
					t.Errorf("tc %d: shared key or ciphertext differs from NIST's (%v)", tc.TcID, err)
				}
			default:
				t.Fatalf("unexpected group %q", g.Function)
			}
		}
	}
}
