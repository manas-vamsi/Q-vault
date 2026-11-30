package ers

import (
	"bytes"
	"encoding/asn1"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	// A minimal stand-in for a TimeStampToken: any DER element works here.
	token, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Class: asn1.ClassUniversal, Bytes: []byte{0x05, 0x00}})
	in := Record{
		ReducedHashtree: [][][]byte{{bytes.Repeat([]byte{1}, 48), bytes.Repeat([]byte{2}, 48)}, {bytes.Repeat([]byte{3}, 48)}},
		TimeStamp:       token,
		Seal:            []byte(`{"seq":0}`),
	}
	der, err := Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Unmarshal(der)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.TimeStamp, in.TimeStamp) || !bytes.Equal(out.Seal, in.Seal) || len(out.ReducedHashtree) != 2 {
		t.Fatalf("round trip mismatch: %+v", out)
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
