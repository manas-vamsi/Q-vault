package lock

import (
	"bufio"
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testChunk = 64 // small chunks so tests cover many-chunk files

func key(t *testing.T) hpke.PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func lockBytes(t *testing.T, pt []byte, to ...hpke.PublicKey) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := encrypt(&out, bytes.NewReader(pt), to, "payroll/doc.txt", testChunk, nil); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func open(locked []byte, k hpke.PrivateKey) ([]byte, error) {
	var out bytes.Buffer
	_, err := Decrypt(&out, bytes.NewReader(locked), k, nil)
	return out.Bytes(), err
}

func TestRoundTripSizes(t *testing.T) {
	alice := key(t)
	for _, n := range []int{0, 1, testChunk - 1, testChunk, testChunk + 1, 3 * testChunk, 3*testChunk + 7} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			pt := make([]byte, n)
			rand.Read(pt)
			got, err := open(lockBytes(t, pt, alice.PublicKey()), alice)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("round trip failed: %v", err)
			}
		})
	}
}

func TestTamperingFails(t *testing.T) {
	alice, mallory := key(t), key(t)
	pt := bytes.Repeat([]byte("salary slip "), 30) // several chunks
	locked := lockBytes(t, pt, alice.PublicKey())
	hdrLen := len(locked) - (len(pt) + tagSize*((len(pt)+testChunk-1)/testChunk))
	body := locked[hdrLen:]
	chunk := testChunk + tagSize

	tests := []struct {
		name   string
		locked []byte
		key    hpke.PrivateKey
	}{
		{"not a recipient", locked, mallory},
		{"flipped content byte", flip(locked, len(locked)-3), alice},
		{"last chunk cut off", locked[:len(locked)-(len(body)%chunk)], alice},
		{"chunks swapped", append(append(append([]byte{}, locked[:hdrLen]...), body[chunk:2*chunk]...), append(body[:chunk:chunk], body[2*chunk:]...)...), alice},
		{"extra data appended", append(append([]byte{}, locked...), 0), alice},
		{"suite changed", bytes.Replace(locked, []byte(`"chunk_size":64`), []byte(`"chunk_size":65`), 1), alice},
		{"garbage", []byte("hello"), alice},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := open(tc.locked, tc.key); err == nil && bytes.Equal(got, pt) {
				t.Fatal("tampered file opened cleanly")
			}
		})
	}
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

func TestShareAddsRecipient(t *testing.T) {
	alice, bob, carol := key(t), key(t), key(t)
	pt := []byte("Aadhaar: 1234 5678 9012")
	locked := lockBytes(t, pt, alice.PublicKey())

	var shared bytes.Buffer
	if err := Share(&shared, bytes.NewReader(locked), alice, bob.PublicKey()); err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]hpke.PrivateKey{"alice": alice, "bob": bob} {
		if got, err := open(shared.Bytes(), k); err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("%s cannot open shared file: %v", name, err)
		}
	}
	if _, err := open(shared.Bytes(), carol); err == nil {
		t.Fatal("carol opened a file not shared with her")
	}
	if err := Share(&bytes.Buffer{}, bytes.NewReader(locked), carol, carol.PublicKey()); err == nil {
		t.Fatal("non-recipient was able to share the file")
	}
	ids, _ := Recipients(bytes.NewReader(shared.Bytes()))
	if len(ids) != 2 || ids[1] != KeyID(bob.PublicKey()) {
		t.Fatalf("recipients = %v", ids)
	}
}

func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	k := key(t)
	if err := WriteKeyPair(dir, k); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyPair(dir, key(t)); err == nil {
		t.Fatal("existing key overwritten")
	}
	priv, err := LoadPrivateKey(filepath.Join(dir, PrivKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(filepath.Join(dir, PubKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("medical record")
	if got, err := open(lockBytes(t, pt, pub), priv); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("reloaded keys don't work: %v", err)
	}
}

func TestBadKeysAndInputs(t *testing.T) {
	alice := key(t)
	xwing, _ := hpke.MLKEM768X25519().GenerateKey()
	if err := Encrypt(&bytes.Buffer{}, bytes.NewReader([]byte("x")), []hpke.PublicKey{xwing.PublicKey()}, "x", nil); err == nil {
		t.Fatal("key of another KEM type accepted")
	}
	if err := Encrypt(&bytes.Buffer{}, bytes.NewReader([]byte("x")), nil, "x", nil); err == nil {
		t.Fatal("no recipients accepted")
	}
	if _, err := Recipients(bytes.NewReader([]byte("not locked"))); err == nil {
		t.Fatal("Recipients accepted garbage")
	}
	locked := lockBytes(t, []byte("x"), alice.PublicKey())
	huge := bytes.Clone(locked)
	copy(huge[len(magic):], []byte{0x7f, 0xff, 0xff, 0xff}) // header length 2 GiB
	if _, err := open(huge, alice); err == nil {
		t.Fatal("oversized header accepted")
	}

	dir := t.TempDir()
	if err := WriteKeyPair(dir, alice); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, PubKeyFile)
	b, _ := os.ReadFile(pubPath)
	tests := map[string][]byte{
		"key ID mismatch": bytes.Replace(b, []byte(KeyID(alice.PublicKey())), []byte("0000000000000000"), 1),
		"wrong format":    bytes.Replace(b, []byte(pubFormat), []byte("something-else"), 1),
		"not JSON":        []byte("hello"),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bad.pub")
			os.WriteFile(p, content, 0o644)
			if _, err := LoadPublicKey(p); err == nil {
				t.Fatal("bad public key file accepted")
			}
		})
	}
	if _, err := LoadPrivateKey(pubPath); err == nil {
		t.Fatal("public key file accepted as a private key")
	}
	if _, err := LoadPrivateKey(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("missing key file accepted")
	}
}

// failingReader returns n bytes, then an I/O error (a flaky disk or share).
type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n == 0 {
		return 0, errors.New("disk read error")
	}
	k := min(len(p), f.n)
	f.n -= k
	return k, nil
}

func TestReadErrorIsNotTreatedAsEnd(t *testing.T) {
	alice := key(t)
	for _, n := range []int{0, testChunk, 2 * testChunk, testChunk + 5} {
		err := encrypt(&bytes.Buffer{}, &failingReader{n: n}, []hpke.PublicKey{alice.PublicKey()}, "x", testChunk, nil)
		if err == nil {
			t.Fatalf("read error after %d bytes produced a 'valid' shorter file", n)
		}
	}
}

// rewriteHeader parses a locked file's header, lets edit change it, and
// returns the file with the new header and the original content.
func rewriteHeader(t *testing.T, locked []byte, edit func(h *header)) []byte {
	t.Helper()
	br := bufio.NewReader(bytes.NewReader(locked))
	h, _, err := readHeader(br)
	if err != nil {
		t.Fatal(err)
	}
	edit(h)
	var out bytes.Buffer
	if err := writeHeader(&out, h); err != nil {
		t.Fatal(err)
	}
	io.Copy(&out, br)
	return out.Bytes()
}

func TestHeaderAttacks(t *testing.T) {
	alice, bob := key(t), key(t)
	pt := bytes.Repeat([]byte("offer letter "), 20)
	locked := lockBytes(t, pt, alice.PublicKey(), bob.PublicKey())

	t.Run("name is bound and returned", func(t *testing.T) {
		var out bytes.Buffer
		op, err := Decrypt(&out, bytes.NewReader(locked), alice, nil)
		if err != nil || op.Name != "payroll/doc.txt" {
			t.Fatalf("name = %q, %v", op.Name, err)
		}
		renamed := rewriteHeader(t, locked, func(h *header) { h.Fixed.Name = "payroll/nda.txt" })
		if _, err := open(renamed, alice); err == nil {
			t.Fatal("renamed file opened")
		}
	})

	t.Run("bogus entry with my key ID does not hide the real one", func(t *testing.T) {
		bogus := rewriteHeader(t, locked, func(h *header) {
			h.Recipients = append([]Recipient{{KeyID: KeyID(alice.PublicKey()), WrappedKey: []byte("junk")}}, h.Recipients...)
		})
		if got, err := open(bogus, alice); err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("alice blocked by a bogus entry: %v", err)
		}
	})

	t.Run("a different data key for one recipient is rejected", func(t *testing.T) {
		// A malicious locker gives Alice a key that doesn't match the file's
		// commitment (so she would read different content than Bob).
		evil := rewriteHeader(t, locked, func(h *header) {
			other := make([]byte, keySize)
			rand.Read(other)
			rc, _ := wrap(other, alice.PublicKey(), associatedData(&h.Fixed))
			h.Recipients[0] = rc
		})
		if _, err := open(evil, alice); err == nil {
			t.Fatal("data key that does not match the commitment accepted")
		}
		if _, err := open(evil, bob); err != nil {
			t.Fatalf("bob's genuine key rejected: %v", err)
		}
	})

	t.Run("wrapped key moved to another file is rejected", func(t *testing.T) {
		other := lockBytes(t, []byte("different file"), alice.PublicKey())
		var donor *header
		rewriteHeader(t, locked, func(h *header) { donor = h })
		moved := rewriteHeader(t, other, func(h *header) { h.Recipients = donor.Recipients })
		if _, err := open(moved, alice); err == nil {
			t.Fatal("wrapped key from another file accepted")
		}
	})
}

func TestLockEdgeCases(t *testing.T) {
	alice := key(t)

	t.Run("same recipient twice is refused", func(t *testing.T) {
		err := Encrypt(&bytes.Buffer{}, bytes.NewReader([]byte("x")), []hpke.PublicKey{alice.PublicKey(), alice.PublicKey()}, "x", nil)
		if err == nil {
			t.Fatal("duplicate recipient accepted")
		}
	})

	t.Run("default 1 MiB chunks, 3.5 MiB file", func(t *testing.T) {
		pt := make([]byte, 3<<20+1<<19)
		rand.Read(pt)
		var out bytes.Buffer
		if err := Encrypt(&out, bytes.NewReader(pt), []hpke.PublicKey{alice.PublicKey()}, "big.pdf", nil); err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if op, err := Decrypt(&got, &out, alice, nil); err != nil || op.Name != "big.pdf" || !bytes.Equal(got.Bytes(), pt) {
			t.Fatalf("round trip failed: %q %v", op.Name, err)
		}
	})

	t.Run("unicode file name", func(t *testing.T) {
		var out, got bytes.Buffer
		Encrypt(&out, bytes.NewReader([]byte("x")), []hpke.PublicKey{alice.PublicKey()}, "हिंदी/वेतन पर्ची.pdf", nil)
		if op, err := Decrypt(&got, &out, alice, nil); err != nil || op.Name != "हिंदी/वेतन पर्ची.pdf" {
			t.Fatalf("got %q, %v", op.Name, err)
		}
	})

	locked := lockBytes(t, bytes.Repeat([]byte("z"), 200), alice.PublicKey())
	hdrEnd := len(magic) + 4 + int(binary.BigEndian.Uint32(locked[len(magic):]))
	cases := map[string][]byte{
		"header length larger than file": append(append([]byte(magic), 0, 0, 0x10, 0), locked[len(magic)+4:]...),
		"header cut short":               locked[:hdrEnd-5],
		"header only, no content":        locked[:hdrEnd],
		"magic only":                     []byte(magic),
		"empty input":                    {},
		"wrong magic":                    append([]byte("QVLOCK9\n"), locked[len(magic):]...),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := open(b, alice); err == nil {
				t.Fatal("accepted")
			}
		})
	}

	t.Run("share to a key that already has access", func(t *testing.T) {
		if err := Share(&bytes.Buffer{}, bytes.NewReader(locked), alice, alice.PublicKey()); err == nil {
			t.Fatal("re-sharing with the same key accepted")
		}
	})
	t.Run("share a file that is not locked", func(t *testing.T) {
		if err := Share(&bytes.Buffer{}, bytes.NewReader([]byte("plain text")), alice, key(t).PublicKey()); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("file name too long", func(t *testing.T) {
		err := Encrypt(&bytes.Buffer{}, bytes.NewReader(nil), []hpke.PublicKey{alice.PublicKey()}, strings.Repeat("a", maxName+1), nil)
		if err == nil {
			t.Fatal("accepted")
		}
	})
}
