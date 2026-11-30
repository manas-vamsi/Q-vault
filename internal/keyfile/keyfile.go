// Package keyfile protects private key files with a passphrase:
// Argon2id (memory-hard, so guessing is slow even on GPUs) derives an
// AES-256-GCM key that encrypts the key file's contents. The KDF parameters
// are stored with the file and authenticated, so they can't be weakened.
package keyfile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const format = "qvault-encrypted-key/v1"

// Cost parameters for new files (OWASP-recommended range for Argon2id).
const (
	defaultTime    = 3
	defaultMemory  = 64 * 1024 // KiB = 64 MiB
	defaultThreads = 4
	// Bounds for files we read: a crafted file must not be able to demand
	// gigabytes of memory, nor be accepted with toy parameters.
	minTime, maxTime     = 1, 10
	minMemory, maxMemory = 19 * 1024, 256 * 1024 // KiB
	maxThreads           = 16
	maxSalt              = 64
	maxFileSize          = 1 << 20 // real key files are a few KB
	minPassphrase        = 12      // characters, not bytes
)

// ErrWrongPassphrase means the passphrase is wrong or the file was altered.
var ErrWrongPassphrase = errors.New("wrong passphrase, or the key file was altered")

type envelope struct {
	Format     string `json:"format"`
	KDF        string `json:"kdf"`
	Salt       []byte `json:"salt"`
	Time       uint32 `json:"time"`
	MemoryKiB  uint32 `json:"memory_kib"`
	Threads    uint8  `json:"threads"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// IsEncrypted reports whether b is a passphrase-protected key file.
func IsEncrypted(b []byte) bool {
	var e struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(b, &e) == nil && e.Format == format
}

// CheckPassphrase rejects passphrases too short to resist guessing.
func CheckPassphrase(pass []byte) error {
	if utf8.RuneCount(bytes.TrimSpace(pass)) < minPassphrase {
		return fmt.Errorf("passphrase must be at least %d characters", minPassphrase)
	}
	return nil
}

// Encrypt protects plain (a key file's contents) with pass.
func Encrypt(plain, pass []byte) ([]byte, error) {
	if err := CheckPassphrase(pass); err != nil {
		return nil, err
	}
	e := envelope{Format: format, KDF: "argon2id", Salt: make([]byte, 16), Time: defaultTime, MemoryKiB: defaultMemory, Threads: defaultThreads, Nonce: make([]byte, 12)}
	rand.Read(e.Salt) // crypto/rand.Read never fails
	rand.Read(e.Nonce)
	gcm, err := e.aead(pass)
	if err != nil {
		return nil, err
	}
	e.Ciphertext = gcm.Seal(nil, e.Nonce, plain, e.ad())
	return json.MarshalIndent(e, "", "  ")
}

// Decrypt returns the key file contents protected by Encrypt.
func Decrypt(b, pass []byte) ([]byte, error) {
	var e envelope
	if err := json.Unmarshal(b, &e); err != nil || e.Format != format {
		return nil, errors.New("not a passphrase-protected key file")
	}
	if e.KDF != "argon2id" || len(e.Salt) < 16 || len(e.Salt) > maxSalt || len(e.Nonce) != 12 ||
		e.Time < minTime || e.Time > maxTime || e.MemoryKiB < minMemory || e.MemoryKiB > maxMemory ||
		e.Threads == 0 || e.Threads > maxThreads {
		return nil, errors.New("key file has unsupported or unsafe protection parameters")
	}
	gcm, err := e.aead(pass)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, e.Nonce, e.Ciphertext, e.ad())
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return plain, nil
}

func (e *envelope) aead(pass []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(pass, e.Salt, e.Time, e.MemoryKiB, e.Threads, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ad binds the format and every KDF parameter to the ciphertext.
func (e *envelope) ad() []byte {
	var b bytes.Buffer
	b.WriteString(format)
	b.WriteString("\x00argon2id\x00")
	b.Write(e.Salt)
	binary.Write(&b, binary.BigEndian, e.Time)
	binary.Write(&b, binary.BigEndian, e.MemoryKiB)
	b.WriteByte(e.Threads)
	return b.Bytes()
}

// ErrPassphraseNeeded means the key file is protected and no passphrase was given.
var ErrPassphraseNeeded = errors.New("key file is passphrase-protected")

// Protect returns plain encrypted with pass, or plain unchanged if pass is nil.
func Protect(plain, pass []byte) ([]byte, error) {
	if pass == nil {
		return plain, nil
	}
	return Encrypt(plain, pass)
}

// ReadPrivate reads a private key file, decrypting it if it is protected.
// A protected file with a nil pass returns ErrPassphraseNeeded.
func ReadPrivate(path string, pass []byte) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", path, err)
	}
	if st.Size() > maxFileSize {
		return nil, fmt.Errorf("%s is too large to be a key file", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", path, err)
	}
	if !IsEncrypted(b) {
		return b, nil
	}
	if pass == nil {
		return nil, fmt.Errorf("%s: %w", path, ErrPassphraseNeeded)
	}
	plain, err := Decrypt(b, pass)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return plain, nil
}
