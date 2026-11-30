package lock

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
)

// An author signature sits at the end of the encrypted content, as a trailer
// of author ID followed by signature. Its size is in the authenticated
// header. Only recipients can see who signed, and the signature can't be
// used to test guesses of the plaintext. It covers the header's associated
// data and the content, so it can't be moved to another file or content.
// Adding recipients (Share) does not touch it.

const (
	authorIDSize = 16
	maxTrailer   = authorIDSize + 16384
)

// Author signs locked files (Q-Vault's sealing key implements it).
type Author interface {
	AuthorID() []byte // 16 bytes
	SignAuthor(msg []byte) ([]byte, error)
	AuthorSignatureSize() int
}

// AuthorKey checks author signatures (a sealer's public key implements it).
type AuthorKey interface {
	AuthorID() []byte
	VerifyAuthor(msg, sig []byte) error
}

// signedMessage is what the author signs: the file's associated data and
// the SHA-384 of its content.
func signedMessage(ad, contentHash []byte) []byte {
	return append(append([]byte{}, ad...), contentHash...)
}

// signingReader passes content through while hashing it, then appends the
// author trailer once the content ends.
type signingReader struct {
	r         io.Reader
	h         hash.Hash
	ad        []byte
	author    Author
	size      int
	trailer   []byte
	inTrailer bool
}

func newSigningReader(r io.Reader, ad []byte, author Author, size int) *signingReader {
	return &signingReader{r: r, h: sha512.New384(), ad: ad, author: author, size: size}
}

func (s *signingReader) Read(p []byte) (int, error) {
	if !s.inTrailer {
		n, err := s.r.Read(p)
		s.h.Write(p[:n])
		if err == nil {
			return n, nil
		}
		if !errors.Is(err, io.EOF) {
			return n, err // a read failure must never end the content early
		}
		sig, serr := s.author.SignAuthor(signedMessage(s.ad, s.h.Sum(nil)))
		if serr != nil {
			return n, serr
		}
		s.trailer = append(append([]byte{}, s.author.AuthorID()...), sig...)
		if len(s.trailer) != s.size {
			return n, errors.New("lock: author signature has an unexpected size")
		}
		s.inTrailer = true
		if n > 0 {
			return n, nil
		}
	}
	if len(s.trailer) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.trailer)
	s.trailer = s.trailer[n:]
	return n, nil
}

// holdback writes everything but the last n bytes (the author trailer) and
// hashes what it writes.
type holdback struct {
	w   io.Writer
	n   int
	buf []byte
	h   hash.Hash
}

func newHoldback(w io.Writer, n int) *holdback {
	return &holdback{w: w, n: n, h: sha512.New384()}
}

func (b *holdback) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	if extra := len(b.buf) - b.n; extra > 0 {
		if _, err := b.w.Write(b.buf[:extra]); err != nil {
			return 0, err
		}
		b.h.Write(b.buf[:extra])
		b.buf = append(b.buf[:0], b.buf[extra:]...)
	}
	return len(p), nil
}

// check reads the trailer and, if author is given, verifies the signature.
func (b *holdback) check(op Opened, ad []byte, author AuthorKey) (Opened, error) {
	if len(b.buf) != b.n {
		return op, errors.New("lock: author signature is missing or cut short")
	}
	op.AuthorID = bytes.Clone(b.buf[:authorIDSize])
	if author == nil {
		return op, nil
	}
	if !bytes.Equal(op.AuthorID, author.AuthorID()) {
		return op, fmt.Errorf("lock: signed by a different author (key %s)", hex.EncodeToString(op.AuthorID))
	}
	if err := author.VerifyAuthor(signedMessage(ad, b.h.Sum(nil)), b.buf[authorIDSize:]); err != nil {
		return op, fmt.Errorf("lock: %w", err)
	}
	op.Verified = true
	return op, nil
}
