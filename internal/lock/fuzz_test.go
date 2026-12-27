package lock

import (
	"bytes"
	"crypto/hpke"
	"io"
	"testing"
)

// FuzzDecrypt feeds tampered locked files to Decrypt. It must never crash,
// and if it opens a file at all, the content must be exactly what was
// locked: nobody without the key can change what the recipient reads.
func FuzzDecrypt(f *testing.F) {
	alice, bob := key(f), key(f)
	pt := []byte("salary slip, March 2026: net pay 1,01,700")
	var locked bytes.Buffer
	if err := encrypt(&locked, bytes.NewReader(pt), []hpke.PublicKey{alice.PublicKey(), bob.PublicKey()}, "payroll/slip.txt", testChunk, nil); err != nil {
		f.Fatal(err)
	}
	f.Add(locked.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		var out bytes.Buffer
		if _, err := Decrypt(&out, bytes.NewReader(b), alice, nil); err == nil && !bytes.Equal(out.Bytes(), pt) {
			t.Fatalf("tampered file opened with different content: %q", out.Bytes())
		}
		Recipients(bytes.NewReader(b)) //nolint:errcheck // only "no crash" matters
		Share(io.Discard, bytes.NewReader(b), alice, bob.PublicKey())
	})
}
