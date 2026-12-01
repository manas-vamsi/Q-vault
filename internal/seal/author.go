package seal

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"fmt"
)

// authorContext separates author signatures on locked files from seal
// signatures made with the same key.
const authorContext = "qvault-lock-author/v1"

// AuthorID names the key that signs locked files: 16 bytes of SHA-256 of
// the ML-DSA-87 public key.
func (k *PublicKey) AuthorID() []byte {
	h := sha256.Sum256(k.mldsa.Bytes())
	return h[:16]
}

// AuthorID is the ID of the key's public half.
func (k *PrivateKey) AuthorID() []byte { return k.Public().AuthorID() }

// SignAuthor signs msg as the author of a locked file (ML-DSA-87 only:
// per-file signing must be fast, and Lock's content integrity already rests
// on AES-GCM and the key commitment). With a KMS or HSM key this is one
// remote signature per file.
func (k *PrivateKey) SignAuthor(msg []byte) ([]byte, error) {
	sig, err := k.signMLDSA(context.Background(), msg, authorContext)
	if err != nil {
		return nil, fmt.Errorf("author signature: %w", err)
	}
	return sig, nil
}

// AuthorSignatureSize is the fixed size of an author signature.
func (k *PrivateKey) AuthorSignatureSize() int { return mldsa.MLDSA87SignatureSize }

// VerifyAuthor checks an author signature made by SignAuthor.
func (k *PublicKey) VerifyAuthor(msg, sig []byte) error {
	if err := mldsa.Verify(k.mldsa, msg, sig, &mldsa.Options{Context: authorContext}); err != nil {
		return fmt.Errorf("author signature invalid: %w", err)
	}
	return nil
}
