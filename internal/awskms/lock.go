package awskms

// A Q-Vault Lock key (hybrid ML-KEM-1024 + P-384) kept in AWS KMS as two
// keys that never leave KMS's FIPS 140-3 Level 3 hardware: an ML_KEM_1024
// key (ENCAPSULATE_DECAPSULATE) and an ECC_NIST_P384 key (KEY_AGREEMENT).
// KMS returns each half's shared secret; Go's crypto/hpke combines them
// exactly as for a local key, so people locking files see no difference.
//
// IAM permissions: kms:Decapsulate and kms:DeriveSharedSecret to open files,
// plus kms:GetPublicKey once, when the Q-Vault key file is created.

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// oidMLKEM1024 is id-alg-ml-kem-1024 (NIST CSOR), used in SubjectPublicKeyInfo.
var oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

// LockKey names the two KMS keys of a Lock key, with their public halves.
type LockKey struct {
	MLKEMKey string // ARN of the ML_KEM_1024 key
	ECDHKey  string // ARN of the ECC_NIST_P384 key
	MLKEMPub []byte // raw ML-KEM-1024 encapsulation key (1568 bytes)
	ECDHPub  []byte // uncompressed P-384 point (97 bytes)
}

// OpenLock looks up both keys, checks their key spec and usage, pins their
// ARNs and returns them with their public halves. Used once, at keygen.
func OpenLock(ctx context.Context, mlkemID, ecdhID string) (LockKey, error) {
	var k LockKey
	arn, der, err := lookUp(ctx, mlkemID, types.KeySpecMlKem1024, types.KeyUsageTypeEncapsulateDecapsulate)
	if err != nil {
		return k, err
	}
	if k.MLKEMPub, err = parseMLKEM1024(der); err != nil {
		return k, fmt.Errorf("AWS KMS key %s: %w", mlkemID, err)
	}
	k.MLKEMKey = arn
	if arn, der, err = lookUp(ctx, ecdhID, types.KeySpecEccNistP384, types.KeyUsageTypeKeyAgreement); err != nil {
		return k, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	pub, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return k, fmt.Errorf("AWS KMS key %s: public key is not P-384", ecdhID)
	}
	ep, err := pub.ECDH()
	if err != nil || ep.Curve() != ecdh.P384() {
		return k, fmt.Errorf("AWS KMS key %s: public key is not P-384", ecdhID)
	}
	k.ECDHKey, k.ECDHPub = arn, ep.Bytes()
	return k, nil
}

// ConnectLock builds the hpke private key without calling KMS, so opening
// files needs only kms:Decapsulate and kms:DeriveSharedSecret.
func ConnectLock(ctx context.Context, k LockKey) (hpke.PrivateKey, error) {
	ek, err := mlkem.NewEncapsulationKey1024(k.MLKEMPub)
	if err != nil {
		return nil, fmt.Errorf("Lock key: ML-KEM-1024 public key: %w", err)
	}
	ep, err := ecdh.P384().NewPublicKey(k.ECDHPub)
	if err != nil {
		return nil, fmt.Errorf("Lock key: P-384 public key: %w", err)
	}
	mc, err := Connect(ctx, k.MLKEMKey)
	if err != nil {
		return nil, err
	}
	ec, err := Connect(ctx, k.ECDHKey)
	if err != nil {
		return nil, err
	}
	return hpke.NewHybridPrivateKey(
		&decapsulator{client: mc.client, arn: k.MLKEMKey, pub: ek},
		&keyExchanger{client: ec.client, arn: k.ECDHKey, pub: ep},
	)
}

// lookUp calls GetPublicKey and returns the key's ARN and DER public key,
// refusing keys of the wrong spec or usage.
func lookUp(ctx context.Context, keyID string, spec types.KeySpec, usage types.KeyUsageType) (string, []byte, error) {
	s, err := Connect(ctx, keyID)
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := s.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(s.arn)})
	if err != nil {
		return "", nil, fmt.Errorf("AWS KMS GetPublicKey %s: %w", keyID, err)
	}
	if out.KeySpec != spec || out.KeyUsage != usage {
		return "", nil, fmt.Errorf("AWS KMS key %s has key spec %s and usage %s; Q-Vault needs %s with %s",
			keyID, out.KeySpec, out.KeyUsage, spec, usage)
	}
	arn, err := pinnedARN(keyID, aws.ToString(out.KeyId))
	if err != nil {
		return "", nil, err
	}
	return arn, out.PublicKey, nil
}

// parseMLKEM1024 reads an ML-KEM-1024 SubjectPublicKeyInfo (RFC 9935),
// which crypto/x509 does not parse yet.
func parseMLKEM1024(der []byte) ([]byte, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil || len(rest) != 0 || !spki.Algorithm.Algorithm.Equal(oidMLKEM1024) ||
		len(spki.Algorithm.Parameters.FullBytes) != 0 || spki.PublicKey.BitLength%8 != 0 {
		return nil, fmt.Errorf("public key is not ML-KEM-1024")
	}
	if _, err := mlkem.NewEncapsulationKey1024(spki.PublicKey.Bytes); err != nil {
		return nil, fmt.Errorf("public key is not a valid ML-KEM-1024 key: %w", err)
	}
	return spki.PublicKey.Bytes, nil
}

// decapsulator is the ML-KEM-1024 half: a crypto.Decapsulator backed by KMS.
type decapsulator struct {
	client *kms.Client
	arn    string
	pub    *mlkem.EncapsulationKey1024
}

func (d *decapsulator) Encapsulator() crypto.Encapsulator { return d.pub }

func (d *decapsulator) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != mlkem.CiphertextSize1024 {
		return nil, fmt.Errorf("ML-KEM-1024 ciphertext is %d bytes, want %d", len(ciphertext), mlkem.CiphertextSize1024)
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	out, err := d.client.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      aws.String(d.arn),
		EncapsulationAlgorithm:     types.EncapsulationAlgorithmSpecMlKem,
		SharedSecretCiphertextBlob: ciphertext,
	})
	if err != nil {
		return nil, fmt.Errorf("AWS KMS Decapsulate %s: %w", d.arn, err)
	}
	if len(out.SharedSecret) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("AWS KMS Decapsulate %s: shared secret is %d bytes, want %d", d.arn, len(out.SharedSecret), mlkem.SharedKeySize)
	}
	return out.SharedSecret, nil
}

// keyExchanger is the P-384 half: an ecdh.KeyExchanger backed by KMS.
type keyExchanger struct {
	client *kms.Client
	arn    string
	pub    *ecdh.PublicKey
}

func (k *keyExchanger) PublicKey() *ecdh.PublicKey { return k.pub }
func (k *keyExchanger) Curve() ecdh.Curve          { return ecdh.P384() }

func (k *keyExchanger) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	if peer.Curve() != ecdh.P384() {
		return nil, fmt.Errorf("ECDH peer key is not P-384")
	}
	der, err := x509.MarshalPKIXPublicKey(peer)
	if err != nil {
		return nil, fmt.Errorf("encode ECDH peer key: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	out, err := k.client.DeriveSharedSecret(ctx, &kms.DeriveSharedSecretInput{
		KeyId:                 aws.String(k.arn),
		KeyAgreementAlgorithm: types.KeyAgreementAlgorithmSpecEcdh,
		PublicKey:             der,
	})
	if err != nil {
		return nil, fmt.Errorf("AWS KMS DeriveSharedSecret %s: %w", k.arn, err)
	}
	if len(out.SharedSecret) != 48 { // the P-384 x-coordinate, as crypto/ecdh returns it
		return nil, fmt.Errorf("AWS KMS DeriveSharedSecret %s: shared secret is %d bytes, want 48", k.arn, len(out.SharedSecret))
	}
	return out.SharedSecret, nil
}
