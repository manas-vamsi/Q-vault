package main

import (
	"context"
	"crypto/hpke"
	"fmt"
	"path/filepath"

	"github.com/manas-vamsi/Q-vault/internal/awskms"
	"github.com/manas-vamsi/Q-vault/internal/gcpkms"
	"github.com/manas-vamsi/Q-vault/internal/lock"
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

// newRemoteSealKey builds a sealing key whose ML-DSA-87 half is an existing
// AWS KMS key (awsKey: key ID, ARN or alias) or Google Cloud KMS key
// version (gcpKey, PQ_SIGN_ML_DSA_87_EXTERNAL_MU). Its SLH-DSA half is an
// existing Google Cloud KMS key version (gcpSLH, PQ_SIGN_SLH_DSA_SHA2_128S),
// or else generated into the key file. The KMS keys must already exist, so
// their policy, region and audit logging stay under the customer's control.
func newRemoteSealKey(ctx context.Context, awsKey, gcpKey, gcpSLH string) (*seal.PrivateKey, error) {
	var ref seal.RemoteKey
	var pub []byte
	var signer seal.MuSigner
	switch {
	case awsKey != "":
		s, err := awskms.Open(ctx, awsKey)
		if err != nil {
			return nil, err
		}
		ref, pub, signer = seal.RemoteKey{Provider: awskms.Provider, KeyID: s.KeyARN()}, s.PublicKey(), s
	case gcpKey != "":
		s, err := gcpkms.Open(ctx, gcpKey)
		if err != nil {
			return nil, err
		}
		ref, pub, signer = seal.RemoteKey{Provider: gcpkms.Provider, KeyID: s.KeyName()}, s.PublicKey(), s
	}
	if gcpSLH == "" {
		return seal.NewRemoteKey(ctx, ref, pub, signer)
	}
	s, err := gcpkms.OpenSLHDSA(ctx, gcpSLH)
	if err != nil {
		return nil, err
	}
	return seal.NewRemoteKeySLHDSA(ctx, ref, pub, signer, seal.RemoteKey{Provider: gcpkms.Provider, KeyID: s.KeyName()}, s.PublicKey(), s)
}

// connectRemoteLock opens a Lock key whose halves live in a KMS or HSM.
func connectRemoteLock(r lock.RemoteKey) (hpke.PrivateKey, error) {
	switch r.Provider {
	case awskms.Provider:
		return awskms.ConnectLock(context.Background(), awskms.LockKey{
			MLKEMKey: r.MLKEMKey, ECDHKey: r.ECDHKey, MLKEMPub: r.MLKEMPub, ECDHPub: r.ECDHPub,
		})
	}
	return nil, fmt.Errorf("this version of qvault does not support key provider %q", r.Provider)
}

// lockKeygenAWS writes a Lock key whose halves are two existing AWS KMS
// keys, after proving KMS can open a file locked to it.
func lockKeygenAWS(dir, mlkemID, ecdhID string) error {
	ref, err := awskms.OpenLock(context.Background(), mlkemID, ecdhID)
	if err != nil {
		return err
	}
	r := lock.RemoteKey{Provider: awskms.Provider, MLKEMKey: ref.MLKEMKey, ECDHKey: ref.ECDHKey, MLKEMPub: ref.MLKEMPub, ECDHPub: ref.ECDHPub}
	k, err := connectRemoteLock(r)
	if err != nil {
		return err
	}
	// Lock a test message and open it through KMS now, so a missing
	// permission shows up today rather than when a file must be opened.
	if err := lock.SelfTest(k); err != nil {
		return fmt.Errorf("AWS KMS could not open a test file locked to this key: %w", err)
	}
	if err := lock.WriteRemoteKeyPair(dir, k, r); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (names the AWS KMS keys; no secret inside) and %s (give to people who send you locked files). Key ID %s\n",
		filepath.Join(dir, lock.PrivKeyFile), filepath.Join(dir, lock.PubKeyFile), lock.KeyID(k.PublicKey()))
	return nil
}
