package lock

import (
	"bufio"
	"bytes"
	"crypto/hpke"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/seal"
)

func newTestAuthor(t *testing.T) *seal.PrivateKey {
	t.Helper()
	k, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func lockSigned(t *testing.T, pt []byte, author Author, to ...hpke.PublicKey) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := encrypt(&out, bytes.NewReader(pt), to, "payroll/ravi.txt", testChunk, author); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func openWith(locked []byte, k hpke.PrivateKey, ak AuthorKey) (Opened, []byte, error) {
	var out bytes.Buffer
	op, err := Decrypt(&out, bytes.NewReader(locked), k, ak)
	return op, out.Bytes(), err
}

func TestAuthorSignature(t *testing.T) {
	alice, bob := key(t), key(t)
	hr, mallory := newTestAuthor(t), newTestAuthor(t)
	pt := bytes.Repeat([]byte("salary slip "), 40)
	locked := lockSigned(t, pt, hr, alice.PublicKey())

	t.Run("verified with the author's key", func(t *testing.T) {
		op, got, err := openWith(locked, alice, hr.Public())
		if err != nil || !op.Verified || !bytes.Equal(got, pt) || !bytes.Equal(op.AuthorID, hr.AuthorID()) {
			t.Fatalf("got %+v, %v", op, err)
		}
	})
	t.Run("without a key the author is only a claim", func(t *testing.T) {
		op, got, err := openWith(locked, alice, nil)
		if err != nil || op.Verified || !bytes.Equal(op.AuthorID, hr.AuthorID()) || !bytes.Equal(got, pt) {
			t.Fatalf("got %+v, %v", op, err)
		}
	})
	t.Run("someone else's key fails", func(t *testing.T) {
		if _, _, err := openWith(locked, alice, mallory.Public()); err == nil || !strings.Contains(err.Error(), "different author") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unsigned file fails when an author is required", func(t *testing.T) {
		if _, _, err := openWith(lockBytes(t, pt, alice.PublicKey()), alice, hr.Public()); err == nil {
			t.Fatal("unsigned file accepted as signed")
		}
	})
	t.Run("the signature is hidden from outsiders", func(t *testing.T) {
		if bytes.Contains(locked, hr.AuthorID()) {
			t.Fatal("author ID visible in the locked file")
		}
	})
	t.Run("sharing keeps the signature valid", func(t *testing.T) {
		var shared bytes.Buffer
		if err := Share(&shared, bytes.NewReader(locked), alice, bob.PublicKey()); err != nil {
			t.Fatal(err)
		}
		if op, _, err := openWith(shared.Bytes(), bob, hr.Public()); err != nil || !op.Verified {
			t.Fatalf("got %+v, %v", op, err)
		}
	})
	t.Run("a recipient can't forge new content under the author's name", func(t *testing.T) {
		// Alice holds the data key, so she can encrypt anything under this
		// file's header, but she can't sign as HR.
		forged := reencryptBody(t, locked, alice, func(content, trailer []byte) []byte {
			return append([]byte("salary slip: 9,99,999"), trailer...)
		})
		if _, _, err := openWith(forged, alice, hr.Public()); err == nil {
			t.Fatal("forged content verified as HR's")
		}
		if op, _, err := openWith(forged, alice, nil); err != nil || op.Verified {
			t.Fatalf("without a key it must open but stay unverified: %+v %v", op, err)
		}
	})
	t.Run("a failing signer stops locking", func(t *testing.T) {
		err := encrypt(&bytes.Buffer{}, bytes.NewReader(pt), []hpke.PublicKey{alice.PublicKey()}, "x", testChunk, brokenAuthor{hr})
		if err == nil {
			t.Fatal("locked although signing failed")
		}
	})
}

// reencryptBody decrypts a signed file with k, lets edit build new plaintext
// from (content, trailer), and re-encrypts it under the same header and data
// key, as a malicious recipient could.
func reencryptBody(t *testing.T, locked []byte, k hpke.PrivateKey, edit func(content, trailer []byte) []byte) []byte {
	t.Helper()
	br := bufio.NewReader(bytes.NewReader(locked))
	h, ad, err := readHeader(br)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := unwrap(h, k, ad)
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if _, err := Decrypt(&plain, bytes.NewReader(locked), k, nil); err != nil {
		t.Fatal(err)
	}
	// Decrypt strips the trailer; rebuild the full plaintext stream.
	stream := append(plain.Bytes(), trailerOf(t, locked, k, h.Fixed.SignatureSize)...)
	n := h.Fixed.SignatureSize
	newStream := edit(stream[:len(stream)-n], stream[len(stream)-n:])
	var out bytes.Buffer
	writeHeader(&out, h)
	gcm, _ := newGCM(dek)
	for i := 0; ; i++ {
		end := min(len(newStream), h.Fixed.ChunkSize)
		last := end == len(newStream)
		out.Write(gcm.Seal(nil, nonce(uint64(i), last), newStream[:end], ad))
		newStream = newStream[end:]
		if last {
			return out.Bytes()
		}
	}
}

// trailerOf returns the raw author trailer of a signed file.
func trailerOf(t *testing.T, locked []byte, k hpke.PrivateKey, n int) []byte {
	t.Helper()
	d, err := openLocked(bytes.NewReader(locked), k)
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	d.h.Fixed.SignatureSize = 0 // read the whole stream, trailer included
	if _, err := d.copyTo(&raw, nil); err != nil {
		t.Fatal(err)
	}
	return raw.Bytes()[raw.Len()-n:]
}

type brokenAuthor struct{ *seal.PrivateKey }

func (brokenAuthor) SignAuthor([]byte) ([]byte, error) { return nil, errors.New("HSM unavailable") }

func TestRekeyRemovesAccess(t *testing.T) {
	alice, bob, carol := key(t), key(t), key(t)
	hr := newTestAuthor(t)
	pt := bytes.Repeat([]byte("Aadhaar 1234 5678 9012 "), 30)
	locked := lockSigned(t, pt, hr, alice.PublicKey(), bob.PublicKey())

	var out bytes.Buffer
	orig, err := Rekey(&out, bytes.NewReader(locked), alice, []hpke.PublicKey{alice.PublicKey(), carol.PublicKey()}, hr, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(orig.AuthorID, hr.AuthorID()) || orig.Name != "payroll/ravi.txt" {
		t.Fatalf("original info: %+v", orig)
	}
	rekeyed := out.Bytes()
	for name, k := range map[string]hpke.PrivateKey{"alice": alice, "carol": carol} {
		op, got, err := openWith(rekeyed, k, hr.Public())
		if err != nil || !bytes.Equal(got, pt) || !op.Verified || op.Name != "payroll/ravi.txt" {
			t.Fatalf("%s: %+v %v", name, op, err)
		}
	}
	if _, _, err := openWith(rekeyed, bob, nil); err == nil {
		t.Fatal("removed recipient can still open the file")
	}
	t.Run("old wrapped key does not open the new file", func(t *testing.T) {
		// Bob kept a copy of his old wrapped key; graft it into the new header.
		var bobEntry Recipient
		h, _, _ := readHeader(bufio.NewReader(bytes.NewReader(locked)))
		for _, rc := range h.Recipients {
			if rc.KeyID == KeyID(bob.PublicKey()) {
				bobEntry = rc
			}
		}
		grafted := rewriteHeader(t, rekeyed, func(h *header) { h.Recipients = append(h.Recipients, bobEntry) })
		if _, _, err := openWith(grafted, bob, nil); err == nil {
			t.Fatal("old wrapped key opened the re-encrypted file")
		}
	})
	t.Run("rekey without an author drops the signature", func(t *testing.T) {
		var out bytes.Buffer
		orig, err := Rekey(&out, bytes.NewReader(locked), alice, []hpke.PublicKey{alice.PublicKey()}, nil, nil)
		if err != nil || orig.AuthorID == nil {
			t.Fatalf("got %+v, %v", orig, err)
		}
		if op, _, err := openWith(out.Bytes(), alice, nil); err != nil || op.AuthorID != nil {
			t.Fatalf("got %+v, %v", op, err)
		}
	})
	t.Run("only someone who can open the file can rekey it", func(t *testing.T) {
		if _, err := Rekey(io.Discard, bytes.NewReader(locked), carol, []hpke.PublicKey{carol.PublicKey()}, nil, nil); err == nil {
			t.Fatal("outsider rekeyed the file")
		}
	})
	t.Run("a damaged original stops the rekey", func(t *testing.T) {
		bad := bytes.Clone(locked)
		bad[len(bad)-3] ^= 1
		if _, err := Rekey(io.Discard, bytes.NewReader(bad), alice, []hpke.PublicKey{alice.PublicKey()}, nil, nil); err == nil {
			t.Fatal("rekeyed a damaged file")
		}
	})
	t.Run("re-signing requires the original to verify (no laundering)", func(t *testing.T) {
		// Bob is about to lose access, so he swaps in his own content first.
		var forged bytes.Buffer
		if err := Encrypt(&forged, strings.NewReader("FORGED"), []hpke.PublicKey{alice.PublicKey()}, "payroll/ravi.txt", nil); err != nil {
			t.Fatal(err)
		}
		_, err := Rekey(io.Discard, bytes.NewReader(forged.Bytes()), alice, []hpke.PublicKey{alice.PublicKey()}, hr, hr.Public())
		if err == nil {
			t.Fatal("unsigned replacement content was re-signed as HR's")
		}
		resealed := reencryptBody(t, locked, alice, func(_, trailer []byte) []byte {
			return append([]byte("FORGED"), trailer...)
		})
		if _, err := Rekey(io.Discard, bytes.NewReader(resealed), alice, []hpke.PublicKey{alice.PublicKey()}, hr, hr.Public()); err == nil {
			t.Fatal("content forged under HR's old trailer was re-signed")
		}
		var out bytes.Buffer
		if _, err := Rekey(&out, bytes.NewReader(locked), alice, []hpke.PublicKey{alice.PublicKey()}, hr, hr.Public()); err != nil {
			t.Fatalf("genuine signed file: %v", err)
		}
	})
	t.Run("the real reason is reported when the new file can't be made", func(t *testing.T) {
		_, err := Rekey(io.Discard, bytes.NewReader(locked), alice, []hpke.PublicKey{alice.PublicKey(), alice.PublicKey()}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "listed twice") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no recipients is refused", func(t *testing.T) {
		if _, err := Rekey(io.Discard, bytes.NewReader(locked), alice, nil, nil, nil); err == nil {
			t.Fatal("rekeyed for nobody")
		}
	})
}
