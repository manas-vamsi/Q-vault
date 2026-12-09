package seal

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// Remote is a key held in a KMS or HSM, as a Connector returns it. It
// implements the signing interfaces its provider offers: MuSigner or
// ContextSigner for an ML-DSA-87 key, MessageSigner for an SLH-DSA key.
type Remote = any

// MuSigner signs with an ML-DSA-87 private key that stays inside a KMS. It
// is given μ, the 64-byte message representative of FIPS 204 (the
// "external mu" interface, RFC 9881), and returns an ordinary ML-DSA-87
// signature. AWS KMS (EXTERNAL_MU) and Google Cloud KMS offer this.
type MuSigner interface {
	SignMu(ctx context.Context, mu []byte) ([]byte, error)
}

// ContextSigner signs a whole message with a pure ML-DSA-87 key under a
// FIPS 204 signing context, as PKCS#11 3.2 HSMs do (CKM_ML_DSA). It is
// used when a provider offers it, ahead of MuSigner.
type ContextSigner interface {
	SignWithContext(ctx context.Context, msg []byte, sigContext string) ([]byte, error)
}

// MessageSigner signs whole messages with a pure SLH-DSA key (empty
// context) that stays inside a KMS or HSM, as Google Cloud KMS and
// PKCS#11 3.2 HSMs (CKM_SLH_DSA) do for SLH-DSA-SHA2-128s.
type MessageSigner interface {
	SignMessage(ctx context.Context, msg []byte) ([]byte, error)
}

// RemoteKey names a key held by a provider.
type RemoteKey struct {
	Provider string `json:"provider"` // e.g. "aws-kms"
	KeyID    string `json:"key_id"`
}

// Connector opens the signer for a remote key reference.
type Connector func(ctx context.Context, ref RemoteKey) (Remote, error)

// keyCheckContext is the signing context of the self-check signature made
// when a remote key is set up or loaded. It is never a seal or author context,
// so a check signature can't be passed off as either.
const keyCheckContext = "qvault-key-check/v1"

// keyCheckMessage is what remote SLH-DSA halves sign to prove they hold the
// key. SLH-DSA seals have an empty context, so the check is told apart from
// a seal statement by its first line instead.
const keyCheckMessage = keyCheckContext + "\nQ-Vault key check"

// NewRemoteKey builds a sealing key whose ML-DSA-87 half is held by signer
// (mldsaPub is its public key) and whose SLH-DSA half is generated here.
// It makes one check signature to prove signer really holds that key.
func NewRemoteKey(ctx context.Context, ref RemoteKey, mldsaPub []byte, signer Remote) (*PrivateKey, error) {
	_, slh, err := slhdsa.GenerateKey(rand.Reader, slhParam)
	if err != nil {
		return nil, fmt.Errorf("generate SLH-DSA key: %w", err)
	}
	k, err := remoteKey(ctx, ref, mldsaPub, signer)
	if err != nil {
		return nil, err
	}
	k.slh, k.slhPub = slh, slh.PublicKey()
	return k, nil
}

// remoteKey builds the ML-DSA-87 part of a key held by signer and checks it;
// the caller adds the SLH-DSA half.
func remoteKey(ctx context.Context, ref RemoteKey, mldsaPub []byte, signer Remote) (*PrivateKey, error) {
	if ref.Provider == "" || ref.KeyID == "" || signer == nil {
		return nil, errors.New("remote key needs a provider, a key ID and a signer")
	}
	_, isCtx := signer.(ContextSigner)
	if _, isMu := signer.(MuSigner); !isCtx && !isMu {
		return nil, fmt.Errorf("key provider %s cannot hold ML-DSA-87 keys", ref.Provider)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mldsaPub)
	if err != nil {
		return nil, fmt.Errorf("remote key's ML-DSA-87 public key: %w", err)
	}
	k := &PrivateKey{mldsaPub: pub, remote: signer, ref: ref}
	if _, err := k.signMLDSA(ctx, []byte("Q-Vault key check"), keyCheckContext); err != nil {
		return nil, fmt.Errorf("%s key %s: %w", ref.Provider, ref.KeyID, err)
	}
	return k, nil
}

// NewRemoteKeySLHDSA builds a sealing key whose two halves are both held
// remotely: ML-DSA-87 by signer, SLH-DSA (public key slhPub) by slhSigner.
// Each half makes one check signature.
func NewRemoteKeySLHDSA(ctx context.Context, ref RemoteKey, mldsaPub []byte, signer Remote, slhRef RemoteKey, slhPub []byte, slhSigner MessageSigner) (*PrivateKey, error) {
	if slhRef.Provider == "" || slhRef.KeyID == "" || slhSigner == nil {
		return nil, errors.New("remote SLH-DSA key needs a provider, a key ID and a signer")
	}
	pub := slhdsa.PublicKey{ID: slhParam}
	if err := pub.UnmarshalBinary(slhPub); err != nil {
		return nil, fmt.Errorf("remote key's SLH-DSA public key is not %s: %w", slhParam, err)
	}
	k, err := remoteKey(ctx, ref, mldsaPub, signer)
	if err != nil {
		return nil, err
	}
	k.slhPub, k.slhRemote, k.slhRef = pub, slhSigner, slhRef
	if _, err := k.signSLHDSA(ctx, []byte(keyCheckMessage)); err != nil {
		return nil, fmt.Errorf("%s key %s: %w", slhRef.Provider, slhRef.KeyID, err)
	}
	return k, nil
}

// signSLHDSA returns a pure SLH-DSA signature of msg with an empty context
// (seal format v5), made locally or by the remote signer. A remote
// signature must verify under the pinned public key before it is used.
func (k *PrivateKey) signSLHDSA(ctx context.Context, msg []byte) ([]byte, error) {
	if k.slhRemote == nil {
		return slhdsa.SignRandomized(&k.slh, rand.Reader, slhdsa.NewMessage(msg), nil)
	}
	sig, err := k.slhRemote.SignMessage(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("remote signing failed: %w", err)
	}
	if !slhdsa.Verify(&k.slhPub, slhdsa.NewMessage(msg), sig, nil) {
		return nil, errors.New("the remote SLH-DSA key returned a signature that does not verify under this key's public key (wrong key, or the reply was altered)")
	}
	return sig, nil
}

// signMLDSA returns a pure ML-DSA-87 signature of msg under sigContext, made
// by the local key or by the remote signer. A remote signature is never
// trusted as returned: it must verify under the pinned public key, so a
// swapped key, a tampered reply or a wrong μ can't end up in a seal.
func (k *PrivateKey) signMLDSA(ctx context.Context, msg []byte, sigContext string) ([]byte, error) {
	opts := &mldsa.Options{Context: sigContext}
	if k.remote == nil {
		return k.mldsa.Sign(rand.Reader, msg, opts)
	}
	var sig []byte
	var err error
	switch r := k.remote.(type) {
	case ContextSigner:
		sig, err = r.SignWithContext(ctx, msg, sigContext)
	case MuSigner:
		var mu []byte
		if mu, err = externalMu(k.mldsaPub.Bytes(), sigContext, msg); err != nil {
			return nil, err
		}
		sig, err = r.SignMu(ctx, mu)
	}
	if err != nil {
		return nil, fmt.Errorf("remote signing failed: %w", err)
	}
	if err := mldsa.Verify(k.mldsaPub, msg, sig, opts); err != nil {
		return nil, errors.New("the remote key returned a signature that does not verify under this key's public key (wrong key, a signing context the provider ignored, or the reply was altered)")
	}
	return sig, nil
}

// externalMu computes the FIPS 204 message representative for pure ML-DSA:
//
//	μ = SHAKE256( SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || msg, 64 )
//
// (Algorithm 2 line 10 and Algorithm 7 line 6; RFC 9881 section 8.) Signing
// μ with the "external mu" operation gives the same signature as signing msg
// with context ctx, which is why verifiers need nothing new.
func externalMu(pub []byte, sigContext string, msg []byte) ([]byte, error) {
	if len(sigContext) > 255 {
		return nil, errors.New("signing context longer than 255 bytes")
	}
	h := sha3.NewSHAKE256()
	h.Write(sha3.SumSHAKE256(pub, 64))
	h.Write([]byte{0, byte(len(sigContext))})
	h.Write([]byte(sigContext))
	h.Write(msg)
	mu := make([]byte, 64)
	h.Read(mu)
	return mu, nil
}
