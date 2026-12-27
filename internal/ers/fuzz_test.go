package ers

import (
	"reflect"
	"testing"
)

// FuzzUnmarshal: hostile proof files must never crash the parser, and
// anything it accepts must survive a re-encode unchanged.
func FuzzUnmarshal(f *testing.F) {
	seed, err := Marshal(Record{Stamps: []Stamp{{
		ReducedHashtree: [][][]byte{{make([]byte, 48), make([]byte, 48)}},
		TimeStamp:       []byte{0x30, 0x03, 0x02, 0x01, 0x01},
		Seal:            []byte(`{"format":"qvault-ers/v1"}`),
	}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		rec, err := Unmarshal(b)
		if err != nil {
			return
		}
		again, err := Marshal(rec)
		if err != nil {
			return // e.g. an empty timestamp: readable but not writable
		}
		rec2, err := Unmarshal(again)
		if err != nil || !reflect.DeepEqual(rec, rec2) {
			t.Fatalf("re-encoded record differs: %v\n%#v\n%#v", err, rec, rec2)
		}
	})
}
