package main

import (
	"context"
	"fmt"

	"github.com/manas-vamsi/Q-vault/internal/awskms"
	"github.com/manas-vamsi/Q-vault/internal/gcpkms"
	"github.com/manas-vamsi/Q-vault/internal/seal"
)

// connectRemote opens the KMS or HSM that holds a key's ML-DSA-87 half.
// A new provider (a PKCS#11 HSM) is one more case here.
func connectRemote(ctx context.Context, ref seal.RemoteKey) (seal.MuSigner, error) {
	switch ref.Provider {
	case awskms.Provider:
		return awskms.Connect(ctx, ref.KeyID)
	case gcpkms.Provider:
		return gcpkms.Connect(ctx, ref.KeyID)
	}
	return nil, fmt.Errorf("this version of qvault does not support key provider %q", ref.Provider)
}

// newAWSKey builds a sealing key whose ML-DSA-87 half is an existing AWS
// KMS key (key ID, ARN or alias). The KMS key must already exist, so its
// policy, region and audit logging stay under the customer's control.
func newAWSKey(ctx context.Context, keyID string) (*seal.PrivateKey, error) {
	s, err := awskms.Open(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return seal.NewRemoteKey(ctx, seal.RemoteKey{Provider: awskms.Provider, KeyID: s.KeyARN()}, s.PublicKey(), s)
}

// newGCPKey builds a sealing key whose ML-DSA-87 half is an existing Google
// Cloud KMS key version (algorithm PQ_SIGN_ML_DSA_87_EXTERNAL_MU).
func newGCPKey(ctx context.Context, name string) (*seal.PrivateKey, error) {
	s, err := gcpkms.Open(ctx, name)
	if err != nil {
		return nil, err
	}
	return seal.NewRemoteKey(ctx, seal.RemoteKey{Provider: gcpkms.Provider, KeyID: s.KeyName()}, s.PublicKey(), s)
}
