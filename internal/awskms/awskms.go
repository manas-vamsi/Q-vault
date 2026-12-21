// Package awskms signs with an ML-DSA-87 key held in AWS KMS, where it is
// generated and used inside FIPS 140-3 Level 3 hardware and can't be
// exported. Q-Vault sends only μ, the 64-byte message representative
// (MessageType EXTERNAL_MU), never documents or their hashes.
//
// Credentials and region come from the standard AWS chain: environment,
// shared config and SSO profiles, or the instance/container role.
// IAM permissions needed: kms:Sign for daily use, plus kms:GetPublicKey once
// when the Q-Vault key file is created.
package awskms

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// Provider is the name stored in Q-Vault key files for AWS KMS keys.
const Provider = "aws-kms"

// callTimeout bounds one KMS call (the SDK retries inside it).
const callTimeout = 30 * time.Second

// Signer signs with one ML-DSA-87 key in AWS KMS.
type Signer struct {
	client *kms.Client
	arn    string
	pub    []byte
}

// Open looks up keyID (a key ID, key ARN, alias name or alias ARN), checks
// that it is an ML-DSA-87 signing key, and returns a signer pinned to the
// key's ARN, with its public key. Used once, when a key file is created.
func Open(ctx context.Context, keyID string) (*Signer, error) {
	keyID = strings.TrimSpace(keyID)
	s, err := Connect(ctx, keyID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := s.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("AWS KMS GetPublicKey %s: %w", keyID, err)
	}
	if out.KeySpec != types.KeySpecMlDsa87 || out.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("AWS KMS key %s has key spec %s and usage %s; Q-Vault needs ML_DSA_87 with SIGN_VERIFY",
			keyID, out.KeySpec, out.KeyUsage)
	}
	parsed, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("AWS KMS key %s: unreadable public key: %w", keyID, err)
	}
	pub, ok := parsed.(*mldsa.PublicKey)
	if !ok || len(pub.Bytes()) != mldsa.MLDSA87PublicKeySize {
		return nil, fmt.Errorf("AWS KMS key %s: public key is not ML-DSA-87", keyID)
	}
	arn, err := pinnedARN(keyID, aws.ToString(out.KeyId))
	if err != nil {
		return nil, err
	}
	s.pub, s.arn = pub.Bytes(), arn
	return s, nil
}

// pinnedARN checks that GetPublicKey named the key by its full ARN. Key
// files store that ARN: an alias can be pointed at another key later.
func pinnedARN(keyID, arn string) (string, error) {
	if regionOf(arn) == "" || !strings.Contains(arn, ":key/") {
		return "", fmt.Errorf("AWS KMS key %s: GetPublicKey did not return the key's ARN (got %q)", keyID, arn)
	}
	return arn, nil
}

// Connect returns a signer for a key without calling KMS, so signing needs
// only the kms:Sign permission. If keyID is an ARN, its region is used.
func Connect(ctx context.Context, keyID string) (*Signer, error) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return nil, errors.New("AWS KMS key ID is empty")
	}
	var opts []func(*config.LoadOptions) error
	if region := regionOf(keyID); region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("AWS configuration: %w", err)
	}
	return &Signer{client: kms.NewFromConfig(cfg), arn: keyID}, nil
}

// KeyARN is the key this signer is pinned to.
func (s *Signer) KeyARN() string { return s.arn }

// PublicKey is the raw ML-DSA-87 public key (set by Open only).
func (s *Signer) PublicKey() []byte { return s.pub }

// SignMu asks KMS for an ML-DSA-87 signature over the 64-byte μ.
func (s *Signer) SignMu(ctx context.Context, mu []byte) ([]byte, error) {
	if len(mu) != 64 {
		return nil, fmt.Errorf("awskms: mu must be 64 bytes, got %d", len(mu))
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := s.client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.arn),
		Message:          mu,
		MessageType:      types.MessageTypeExternalMu,
		SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	})
	if err != nil {
		return nil, fmt.Errorf("AWS KMS Sign %s: %w", s.arn, err)
	}
	return out.Signature, nil
}

// regionOf returns the region of a KMS ARN, or "" for other key IDs.
func regionOf(keyID string) string {
	parts := strings.Split(keyID, ":")
	if len(parts) >= 6 && parts[0] == "arn" && parts[2] == "kms" {
		return parts[3]
	}
	return ""
}
