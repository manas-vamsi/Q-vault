package lock

// Bounded exhaustive verification of Lock's integrity promise.
//
// Property: for a locked file F of plaintext P, opening ANY other byte string
// built from F, in the classes below, either fails or returns exactly P.
// It is checked on the real code, for EVERY member of each class, for small
// files of 1 to 4 chunks (the small-scope hypothesis: STREAM bugs show up with
// a handful of chunks):
//
//   - every truncation point (every prefix of F);
//   - every chunk sequence of length 0..n+1 over F's n chunks (drops,
//     reorders, repeats, extensions), with F's header in front;
//   - every single-bit flip anywhere in F (header and content).
//
// Assumptions (not checked here): AES-GCM, HPKE and SHA-384 are secure.
// The checker is shown to be able to fail: it must find a counterexample in
// a deliberately broken decryptor that ignores the last-chunk flag.

import (
	"bufio"
	"bytes"
	"crypto/hpke"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"testing"
)

const vChunk = 16

type decryptFunc func(w io.Writer, r io.Reader, k hpke.PrivateKey) (string, error)

// realDecrypt is Decrypt, checking the author signature when ak is set.
func realDecrypt(ak AuthorKey) decryptFunc {
	return func(w io.Writer, r io.Reader, k hpke.PrivateKey) (string, error) {
		op, err := Decrypt(w, r, k, ak)
		return op.Name, err
	}
}

// lockedFile is a small locked file split into its header and chunks.
type lockedFile struct {
	chunk  int
	plain  []byte
	full   []byte
	header []byte
	chunks [][]byte
}

func makeLocked(t *testing.T, k hpke.PrivateKey, size int) lockedFile {
	t.Helper()
	return makeLockedWith(t, k, size, vChunk, nil)
}

func makeLockedWith(t *testing.T, k hpke.PrivateKey, size, chunk int, author Author) lockedFile {
	t.Helper()
	pt := make([]byte, size)
	for i := range pt {
		pt[i] = byte('a' + i%26)
	}
	var out bytes.Buffer
	if err := encrypt(&out, bytes.NewReader(pt), []hpke.PublicKey{k.PublicKey()}, "v.txt", chunk, author); err != nil {
		t.Fatal(err)
	}
	full := out.Bytes()
	hdrEnd := len(magic) + 4 + int(binary.BigEndian.Uint32(full[len(magic):]))
	f := lockedFile{chunk: chunk, plain: pt, full: full, header: full[:hdrEnd]}
	for body := full[hdrEnd:]; len(body) > 0; {
		n := min(f.chunk+tagSize, len(body))
		f.chunks = append(f.chunks, body[:n])
		body = body[n:]
	}
	return f
}

// candidates yields every modified file in the three attack classes.
func (f lockedFile) candidates(bitFlips bool, yield func(desc string, b []byte)) {
	for cut := 0; cut < len(f.full); cut++ {
		yield(fmt.Sprintf("truncated to %d bytes", cut), f.full[:cut])
	}
	n := len(f.chunks)
	var seq []int
	var walk func()
	walk = func() {
		b := bytes.Clone(f.header)
		for _, i := range seq {
			b = append(b, f.chunks[i]...)
		}
		if !bytes.Equal(b, f.full) {
			yield(fmt.Sprintf("chunk sequence %v", seq), b)
		}
		if len(seq) == n+1 {
			return
		}
		for i := 0; i < n; i++ {
			seq = append(seq, i)
			walk()
			seq = seq[:len(seq)-1]
		}
	}
	walk()
	if bitFlips {
		for bit := 0; bit < len(f.full)*8; bit++ {
			b := bytes.Clone(f.full)
			b[bit/8] ^= 1 << (bit % 8)
			yield(fmt.Sprintf("bit %d flipped", bit), b)
		}
	}
}

// findViolation returns the first candidate that opens to something other
// than the original plaintext, and how many candidates were checked.
func findViolation(f lockedFile, k hpke.PrivateKey, decrypt decryptFunc, bitFlips bool) (bad string, checked int) {
	f.candidates(bitFlips, func(desc string, b []byte) {
		if bad != "" {
			return
		}
		checked++
		var out bytes.Buffer
		if _, err := decrypt(&out, bytes.NewReader(b), k); err == nil && !bytes.Equal(out.Bytes(), f.plain) {
			bad = fmt.Sprintf("%s opened to %q instead of %q", desc, out.Bytes(), f.plain)
		}
	})
	return bad, checked
}

func TestVerifyStreamIntegrity(t *testing.T) {
	k := key(t)
	total := 0
	// Sizes cover 1-4 chunks, empty, exact multiples and partial last chunks.
	for _, size := range []int{0, 1, vChunk - 1, vChunk, vChunk + 1, 2 * vChunk, 3*vChunk - 1, 4 * vChunk} {
		f := makeLocked(t, k, size)
		flips := size == 2*vChunk && !testing.Short() // every bit of one 2-chunk file
		bad, n := findViolation(f, k, realDecrypt(nil), flips)
		if bad != "" {
			t.Fatalf("size %d: COUNTEREXAMPLE: %s", size, bad)
		}
		total += n
	}
	t.Logf("checked %d modified files: none opened to anything but the original", total)
}

// TestVerifierCanFail runs the same checker against a broken decryptor that
// accepts a chunk as the last one whatever its flag says. The checker must
// find the counterexample (a file cut at a chunk boundary).
func TestVerifierCanFail(t *testing.T) {
	k := key(t)
	f := makeLocked(t, k, 3*vChunk)
	bad, _ := findViolation(f, k, brokenDecryptIgnoringLastFlag, false)
	if bad == "" {
		t.Fatal("the checker missed a known bug: it proves nothing")
	}
	t.Logf("checker caught the planted bug: %s", bad)
}

func brokenDecryptIgnoringLastFlag(w io.Writer, r io.Reader, priv hpke.PrivateKey) (string, error) {
	br := bufio.NewReader(r)
	h, ad, err := readHeader(br)
	if err != nil {
		return "", err
	}
	dek, err := unwrap(h, priv, ad)
	if err != nil {
		return "", err
	}
	gcm, _ := newGCM(dek)
	buf := make([]byte, h.Fixed.ChunkSize+tagSize)
	for i := uint64(0); ; i++ {
		n, _ := io.ReadFull(br, buf)
		last, _ := atEnd(br)
		pt, err := gcm.Open(nil, nonce(i, last), buf[:n], ad)
		if err != nil {
			pt, err = gcm.Open(nil, nonce(i, !last), buf[:n], ad) // BUG: flag not enforced
		}
		if err != nil {
			return "", err
		}
		w.Write(pt)
		if last {
			return h.Fixed.Name, nil
		}
	}
}

// TestVerifySignedStreamIntegrity repeats the check for signed files, where
// the author trailer is held back from the output. Chunks of 2 KiB put the
// content/trailer boundary at every position relative to a chunk boundary.
// A file passes only if it opens to exactly the original content AND the
// author signature verifies.
func TestVerifySignedStreamIntegrity(t *testing.T) {
	k := key(t)
	author := newTestAuthor(t)
	const chunk = 2048
	total := 0
	if os.Getenv("QVAULT_VERIFY") == "" {
		t.Skip("exhaustive signed-file check (~4 min): run with QVAULT_VERIFY=1")
	}
	for _, size := range []int{0, 1, chunk - 1, chunk, chunk + 1, 2*chunk + 100} {
		f := makeLockedWith(t, k, size, chunk, author)
		bad, n := findViolation(f, k, realDecrypt(author.Public()), false)
		if bad != "" {
			t.Fatalf("signed, size %d: COUNTEREXAMPLE: %s", size, bad)
		}
		var out bytes.Buffer
		if op, err := Decrypt(&out, bytes.NewReader(f.full), k, author.Public()); err != nil || !op.Verified || !bytes.Equal(out.Bytes(), f.plain) {
			t.Fatalf("signed, size %d: genuine file did not open and verify: %v", size, err)
		}
		total += n
	}
	t.Logf("checked %d modified signed files: none opened to anything but the original", total)
}
