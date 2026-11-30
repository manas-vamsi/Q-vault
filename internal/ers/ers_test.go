package ers

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	// A minimal stand-in for a TimeStampToken: any DER element works here.
	token, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Class: asn1.ClassUniversal, Bytes: []byte{0x05, 0x00}})
	in := Record{Stamps: []Stamp{
		{
			ReducedHashtree: [][][]byte{{bytes.Repeat([]byte{1}, 48), bytes.Repeat([]byte{2}, 48)}, {bytes.Repeat([]byte{3}, 48)}},
			TimeStamp:       token,
			Seal:            []byte(`{"seq":0}`),
		},
		{ReducedHashtree: [][][]byte{{bytes.Repeat([]byte{4}, 48)}}, TimeStamp: token, Seal: []byte(`{"seq":1}`)},
		{TimeStamp: token}, // a plain renewal: no hash tree, no Q-Vault attribute
	}}
	der, err := Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Unmarshal(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Stamps) != 3 {
		t.Fatalf("want 3 archive timestamps, got %d", len(out.Stamps))
	}
	for i, st := range out.Stamps {
		want := in.Stamps[i]
		if !bytes.Equal(st.TimeStamp, want.TimeStamp) || !bytes.Equal(st.Seal, want.Seal) || len(st.ReducedHashtree) != len(want.ReducedHashtree) {
			t.Fatalf("stamp %d round trip mismatch: %+v", i, st)
		}
	}
	if out.Stamps[2].Seal != nil {
		t.Fatal("missing attribute must decode as nil")
	}

	t.Run("trailing data rejected", func(t *testing.T) {
		if _, err := Unmarshal(append(der, 0)); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("garbage rejected", func(t *testing.T) {
		if _, err := Unmarshal([]byte("not der")); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("timestamp required", func(t *testing.T) {
		if _, err := Marshal(Record{}); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestUUIDOID(t *testing.T) {
	// 2.25.0 and a known small value, checked against hand-computed DER.
	if got := uuidOID("0"); !bytes.Equal(got, []byte{0x06, 0x02, 0x69, 0x00}) {
		t.Fatalf("2.25.0 = % x", got)
	}
	if got := uuidOID("128"); !bytes.Equal(got, []byte{0x06, 0x03, 0x69, 0x81, 0x00}) {
		t.Fatalf("2.25.128 = % x", got)
	}
}

func TestUnmarshalRejectsUnsupported(t *testing.T) {
	token, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: []byte{0x05, 0x00}})
	ats := archiveTimeStamp{
		DigestAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA384},
		ReducedHashtree: [][][]byte{{bytes.Repeat([]byte{1}, 48)}},
		TimeStamp:       asn1.RawValue{FullBytes: token},
	}
	sha256 := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}}
	enc := func(er evidenceRecord) []byte {
		b, err := asn1.Marshal(er)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base := evidenceRecord{Version: 1, DigestAlgorithms: []pkix.AlgorithmIdentifier{ats.DigestAlgorithm}, Sequence: [][]archiveTimeStamp{{ats}}}

	v2 := base
	v2.Version = 2
	v0 := base
	v0.Version = 0
	emptyChain := base
	emptyChain.Sequence = [][]archiveTimeStamp{{}}
	twoChains := base
	twoChains.Sequence = [][]archiveTimeStamp{{ats}, {ats}}
	noChains := base
	noChains.Sequence = [][]archiveTimeStamp{}
	other := ats
	other.DigestAlgorithm = sha256
	wrongHash := base
	wrongHash.Sequence = [][]archiveTimeStamp{{other}}
	twoValues := ats
	twoValues.Attributes = []attribute{{Type: asn1.RawValue{FullBytes: SealAttrOID}, Values: []asn1.RawValue{{FullBytes: []byte{4, 0}}, {FullBytes: []byte{4, 0}}}}}
	dupValues := base
	dupValues.Sequence = [][]archiveTimeStamp{{twoValues}}

	for name, er := range map[string]evidenceRecord{
		"version 2": v2, "version 0": v0, "empty chain": emptyChain, "two chains": twoChains,
		"no chains": noChains, "SHA-256 tree": wrongHash, "attribute with two values": dupValues,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Unmarshal(enc(er)); err == nil {
				t.Fatal("accepted")
			}
		})
	}

	t.Run("plain RFC 4998 record without Q-Vault attribute", func(t *testing.T) {
		r, err := Unmarshal(enc(base))
		if err != nil || len(r.Stamps) != 1 || r.Stamps[0].Seal != nil {
			t.Fatalf("got %+v, %v", r, err)
		}
	})
	t.Run("unknown extra attribute is ignored", func(t *testing.T) {
		extra := ats
		extra.Attributes = []attribute{{Type: asn1.RawValue{FullBytes: []byte{0x06, 0x03, 0x2a, 0x03, 0x04}}, Values: []asn1.RawValue{{FullBytes: []byte{5, 0}}}}}
		er := base
		er.Sequence = [][]archiveTimeStamp{{extra}}
		if _, err := Unmarshal(enc(er)); err != nil {
			t.Fatal(err)
		}
	})
}
