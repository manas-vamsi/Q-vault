// Package lock encrypts files so only chosen people can read them, now and
// after quantum computers.
//
// Each file gets a fresh random AES-256 data key (DEK). The content is
// encrypted in chunks with AES-256-GCM using the STREAM construction (chunk
// counter and last-chunk flag in the nonce), so chunks can't be changed,
// reordered or cut off. The DEK is wrapped for each recipient with HPKE
// (RFC 9180) using the hybrid KEM ML-KEM-1024 + P-384 (draft-ietf-hpke-pq),
// HKDF-SHA384 and AES-256-GCM: an attacker must break both ML-KEM and ECDH.
//
// The immutable header (format, file ID, chunk size, original name and a
// commitment to the DEK) is encoded in binary and hashed into the associated
// data of every chunk and the HPKE info, so it can't be altered, and a DEK
// that doesn't belong to this file is rejected (key commitment).
//
// Without a signature, Lock gives secrecy, not authorship: anyone with your
// lock.pub can make a file you can open. A locked file can carry an author
// signature (ML-DSA-87, see author.go) inside its encrypted content.
//
// File layout: magic | uint32 header length | header JSON | chunks.
package lock

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	magic        = "QVLOCK1\n"
	format       = "qvault-lock/v1"
	suiteName    = "HPKE(MLKEM1024-P384, HKDF-SHA384, AES-256-GCM) + AES-256-GCM STREAM"
	defaultChunk = 1 << 20
	maxHeader    = 1 << 20
	maxChunk     = 16 << 20
	maxName      = 4096
	keySize      = 32
	tagSize      = 16
	hpkeInfo     = "qvault-lock/v1 data key "
	encSize      = 1568 + 97 // MLKEM1024-P384 encapsulation: ML-KEM ciphertext + P-384 point
	commitLabel  = "qvault-lock/v1 key commitment"
)

var (
	kem  = hpke.MLKEM1024P384()
	kdf  = hpke.HKDFSHA384()
	aead = hpke.AES256GCM()
)

// fixed is the part of the header that never changes.
type fixed struct {
	Format    string `json:"format"`
	Suite     string `json:"suite"`
	FileID    []byte `json:"file_id"`
	ChunkSize int    `json:"chunk_size"`
	Name      string `json:"name"`   // original file name, authenticated
	Commit    []byte `json:"commit"` // HMAC-SHA384(DEK, label || file ID)
	// SignatureSize is the size of the author trailer at the end of the
	// encrypted content (author ID + signature); 0 means unsigned.
	SignatureSize int `json:"signature_size,omitempty"`
}

// Recipient is one person's wrapped copy of the data key.
type Recipient struct {
	KeyID      string `json:"key_id"`
	WrappedKey []byte `json:"wrapped_key"`
}

type header struct {
	Fixed      fixed       `json:"fixed"`
	Recipients []Recipient `json:"recipients"`
}

// KeyID names a public key: 128 bits of SHA-256 of its bytes, in hex.
func KeyID(pub hpke.PublicKey) string {
	h := sha256.Sum256(pub.Bytes())
	return hex.EncodeToString(h[:16])
}

// Encrypt reads plaintext from r and writes a locked file to w that each key
// in to can open. name is the original file name, bound into the file. If
// author is not nil, the file is signed by author (see author.go).
func Encrypt(w io.Writer, r io.Reader, to []hpke.PublicKey, name string, author Author) error {
	return encrypt(w, r, to, name, defaultChunk, author)
}

func encrypt(w io.Writer, r io.Reader, to []hpke.PublicKey, name string, chunkSize int, author Author) error {
	if len(to) == 0 {
		return errors.New("lock: no recipients")
	}
	if len(name) > maxName {
		return errors.New("lock: file name too long")
	}
	dek := make([]byte, keySize)
	fileID := make([]byte, 16)
	rand.Read(dek) // crypto/rand.Read never fails
	rand.Read(fileID)
	h := header{Fixed: fixed{Format: format, Suite: suiteName, FileID: fileID, ChunkSize: chunkSize, Name: name, Commit: commitment(dek, fileID)}}
	if author != nil {
		h.Fixed.SignatureSize = authorIDSize + author.AuthorSignatureSize()
	}
	ad := associatedData(&h.Fixed)
	if author != nil {
		r = newSigningReader(r, ad, author, h.Fixed.SignatureSize)
	}
	seen := map[string]bool{}
	for _, pub := range to {
		if id := KeyID(pub); seen[id] {
			return fmt.Errorf("lock: recipient %s listed twice", id)
		} else {
			seen[id] = true
		}
		rc, err := wrap(dek, pub, ad)
		if err != nil {
			return err
		}
		h.Recipients = append(h.Recipients, rc)
	}
	if err := writeHeader(w, &h); err != nil {
		return err
	}
	gcm, err := newGCM(dek)
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(r, chunkSize)
	buf := make([]byte, chunkSize)
	for i := uint64(0); ; i++ {
		n, err := io.ReadFull(br, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return fmt.Errorf("lock: read input: %w", err)
		}
		last, err := atEnd(br)
		if err != nil {
			return fmt.Errorf("lock: read input: %w", err)
		}
		if _, err := w.Write(gcm.Seal(nil, nonce(i, last), buf[:n], ad)); err != nil {
			return fmt.Errorf("lock: write: %w", err)
		}
		if last {
			return nil
		}
	}
}

// atEnd reports whether r has no more data. Any error other than EOF is
// returned: treating a read failure as the end would silently produce a
// valid but shortened file.
func atEnd(r *bufio.Reader) (bool, error) {
	_, err := r.Peek(1)
	if err == nil {
		return false, nil
	}
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	return false, err
}

// Opened describes a decrypted file.
type Opened struct {
	Name     string // original file name bound into the file
	AuthorID []byte // key ID the file claims as its author; nil if unsigned
	Verified bool   // the author signature was checked against the given key
}

// Decrypt reads a locked file from r, writes the plaintext to w and returns
// what the file says about itself. If author is not nil, the file must carry
// a valid signature by that key. Without it, a signed file's AuthorID is only
// a claim (Verified is false). Output is written chunk by chunk after each
// chunk is authenticated; on error the caller must discard it.
func Decrypt(w io.Writer, r io.Reader, priv hpke.PrivateKey, author AuthorKey) (Opened, error) {
	d, err := openLocked(r, priv)
	if err != nil {
		return Opened{}, err
	}
	return d.copyTo(w, author)
}

// decryptor is an opened locked file whose content has not been read yet.
type decryptor struct {
	br  *bufio.Reader
	h   *header
	ad  []byte
	gcm cipher.AEAD
}

func openLocked(r io.Reader, priv hpke.PrivateKey) (*decryptor, error) {
	br := bufio.NewReader(r)
	h, ad, err := readHeader(br)
	if err != nil {
		return nil, err
	}
	dek, err := unwrap(h, priv, ad)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	return &decryptor{br: br, h: h, ad: ad, gcm: gcm}, nil
}

// copyTo decrypts the content into w, holding back and checking the author
// trailer of a signed file.
func (d *decryptor) copyTo(w io.Writer, author AuthorKey) (Opened, error) {
	op := Opened{Name: d.h.Fixed.Name}
	var hb *holdback
	out := w
	if n := d.h.Fixed.SignatureSize; n > 0 {
		hb = newHoldback(w, n)
		out = hb
	} else if author != nil {
		return op, errors.New("lock: this file has no author signature")
	}
	buf := make([]byte, d.h.Fixed.ChunkSize+tagSize)
	for i := uint64(0); ; i++ {
		n, err := io.ReadFull(d.br, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return op, fmt.Errorf("lock: read: %w", err)
		}
		last, err := atEnd(d.br)
		if err != nil {
			return op, fmt.Errorf("lock: read: %w", err)
		}
		pt, err := d.gcm.Open(nil, nonce(i, last), buf[:n], d.ad)
		if err != nil {
			return op, errors.New("lock: file was altered, cut short or reordered")
		}
		if _, err := out.Write(pt); err != nil {
			return op, fmt.Errorf("lock: write: %w", err)
		}
		if last {
			break
		}
	}
	if hb == nil {
		return op, nil
	}
	return hb.check(op, d.ad, author)
}

// Share adds a recipient to a locked file without re-encrypting its content:
// the owner's key unwraps the data key (checked against the file's key
// commitment), which is wrapped again for to. It reads the file from r and
// writes the updated file to w.
func Share(w io.Writer, r io.Reader, owner hpke.PrivateKey, to hpke.PublicKey) error {
	br := bufio.NewReader(r)
	h, ad, err := readHeader(br)
	if err != nil {
		return err
	}
	dek, err := unwrap(h, owner, ad)
	if err != nil {
		return err
	}
	id := KeyID(to)
	for _, rc := range h.Recipients {
		if rc.KeyID == id {
			return fmt.Errorf("lock: %s can already open this file", id)
		}
	}
	rc, err := wrap(dek, to, ad)
	if err != nil {
		return err
	}
	h.Recipients = append(h.Recipients, rc)
	if err := writeHeader(w, h); err != nil {
		return err
	}
	if _, err := io.Copy(w, br); err != nil {
		return fmt.Errorf("lock: copy content: %w", err)
	}
	return nil
}

// Recipients lists the key IDs that can open a locked file.
func Recipients(r io.Reader) ([]string, error) {
	h, _, err := readHeader(bufio.NewReader(r))
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(h.Recipients))
	for i, rc := range h.Recipients {
		ids[i] = rc.KeyID
	}
	return ids, nil
}

func wrap(dek []byte, pub hpke.PublicKey, ad []byte) (Recipient, error) {
	if pub.KEM().ID() != kem.ID() {
		return Recipient{}, errors.New("lock: recipient key is not an ML-KEM-1024 + P-384 key")
	}
	ct, err := hpke.Seal(pub, kdf, aead, append([]byte(hpkeInfo), ad...), dek)
	if err != nil {
		return Recipient{}, fmt.Errorf("lock: wrap key: %w", err)
	}
	return Recipient{KeyID: KeyID(pub), WrappedKey: ct}, nil
}

// unwrap tries every entry carrying our key ID (the ID is only a hint, so a
// bogus entry with our ID can't hide the real one) and accepts a data key
// only if it matches the file's key commitment.
func unwrap(h *header, priv hpke.PrivateKey, ad []byte) ([]byte, error) {
	id := KeyID(priv.PublicKey())
	found := false
	var keyErr error
	for _, rc := range h.Recipients {
		if rc.KeyID != id {
			continue
		}
		found = true
		if len(rc.WrappedKey) < encSize {
			continue
		}
		// hpke.Open in its two steps, so that a key that could not be used
		// (say, a KMS refusing access) is not reported as a damaged file.
		r, err := hpke.NewRecipient(rc.WrappedKey[:encSize], priv, kdf, aead, append([]byte(hpkeInfo), ad...))
		if err != nil {
			keyErr = err
			continue
		}
		dek, err := r.Open(nil, rc.WrappedKey[encSize:])
		if err == nil && len(dek) == keySize && hmac.Equal(commitment(dek, h.Fixed.FileID), h.Fixed.Commit) {
			return dek, nil
		}
	}
	if keyErr != nil {
		return nil, fmt.Errorf("lock: could not use your key: %w", keyErr)
	}
	if found {
		return nil, errors.New("lock: your wrapped key in this file is damaged or does not belong to it")
	}
	return nil, errors.New("lock: this file was not shared with your key")
}

func commitment(dek, fileID []byte) []byte {
	m := hmac.New(sha512.New384, dek)
	m.Write([]byte(commitLabel))
	m.Write(fileID)
	return m.Sum(nil)
}

func writeHeader(w io.Writer, h *header) error {
	hb, err := json.Marshal(h)
	if err != nil {
		return fmt.Errorf("lock: encode header: %w", err)
	}
	if len(hb) > maxHeader {
		return errors.New("lock: too many recipients")
	}
	pre := append([]byte(magic), binary.BigEndian.AppendUint32(nil, uint32(len(hb)))...)
	if _, err := w.Write(append(pre, hb...)); err != nil {
		return fmt.Errorf("lock: write header: %w", err)
	}
	return nil
}

func readHeader(r io.Reader) (*header, []byte, error) {
	pre := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(r, pre); err != nil || string(pre[:len(magic)]) != magic {
		return nil, nil, errors.New("lock: not a Q-Vault locked file")
	}
	n := binary.BigEndian.Uint32(pre[len(magic):])
	if n > maxHeader {
		return nil, nil, errors.New("lock: header too large")
	}
	hb := make([]byte, n)
	if _, err := io.ReadFull(r, hb); err != nil {
		return nil, nil, errors.New("lock: header cut short")
	}
	var h header
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, nil, fmt.Errorf("lock: header unreadable: %w", err)
	}
	f := h.Fixed
	if f.Format != format || f.Suite != suiteName {
		return nil, nil, fmt.Errorf("lock: unsupported format %q", f.Format)
	}
	if f.ChunkSize <= 0 || f.ChunkSize > maxChunk || len(f.Name) > maxName || len(f.FileID) != 16 ||
		f.SignatureSize < 0 || f.SignatureSize > maxTrailer || (f.SignatureSize > 0 && f.SignatureSize <= authorIDSize) {
		return nil, nil, errors.New("lock: bad header")
	}
	return &h, associatedData(&f), nil
}

// associatedData hashes the immutable header fields in a fixed binary
// encoding (each field length-prefixed), independent of JSON formatting.
func associatedData(f *fixed) []byte {
	h := sha512.New384()
	h.Write([]byte(magic))
	fields := [][]byte{[]byte(f.Format), []byte(f.Suite), f.FileID, binary.BigEndian.AppendUint32(nil, uint32(f.ChunkSize)), []byte(f.Name), f.Commit}
	if f.SignatureSize > 0 { // only signed files have this field, so older unsigned files keep their AD
		fields = append(fields, binary.BigEndian.AppendUint32(nil, uint32(f.SignatureSize)))
	}
	for _, field := range fields {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(field))))
		h.Write(field)
	}
	return h.Sum(nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// nonce is the STREAM nonce: 11-byte chunk counter, then a last-chunk flag.
// Each file has its own random key, so counters never repeat under a key.
func nonce(i uint64, last bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[3:11], i)
	if last {
		n[11] = 1
	}
	return n
}
