package main

import (
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/manas-vamsi/Q-vault/internal/awskms"
	"github.com/manas-vamsi/Q-vault/internal/gcpkms"
	"github.com/manas-vamsi/Q-vault/internal/lock"
	"github.com/manas-vamsi/Q-vault/internal/pkcs11"
	"github.com/manas-vamsi/Q-vault/internal/seal"
)

// connectRemote opens the KMS or HSM that holds a key's ML-DSA-87 half.
// A new provider is one more case here.
func connectRemote(ctx context.Context, ref seal.RemoteKey) (seal.Remote, error) {
	switch ref.Provider {
	case awskms.Provider:
		return awskms.Connect(ctx, ref.KeyID)
	case gcpkms.Provider:
		return gcpkms.Connect(ctx, ref.KeyID)
	case pkcs11.Provider:
		return openPKCS11(ref.KeyID, "")
	}
	return nil, fmt.Errorf("this version of qvault does not support key provider %q", ref.Provider)
}

// remoteHalves names where each half of a new sealing key lives. Empty
// means not there; at most one ML-DSA-87 and one SLH-DSA place is set.
type remoteHalves struct {
	aws, gcp, p11  string // ML-DSA-87: AWS KMS key, Google key version, PKCS#11 URI
	gcpSLH, p11SLH string // SLH-DSA: Google key version, PKCS#11 URI
}

func (h remoteHalves) check() error {
	if count(h.aws, h.gcp, h.p11) > 1 {
		return errors.New("choose one of -aws-kms, -gcp-kms and -pkcs11")
	}
	if count(h.gcpSLH, h.p11SLH) > 1 {
		return errors.New("choose one of -gcp-kms-slhdsa and -pkcs11-slhdsa")
	}
	if count(h.gcpSLH, h.p11SLH) == 1 && count(h.aws, h.gcp, h.p11) == 0 {
		return errors.New("an SLH-DSA half in a KMS or HSM needs the ML-DSA-87 half there too: add -aws-kms, -gcp-kms or -pkcs11")
	}
	return nil
}

func (h remoteHalves) any() bool { return count(h.aws, h.gcp, h.p11) > 0 }

func count(s ...string) (n int) {
	for _, v := range s {
		if v != "" {
			n++
		}
	}
	return n
}

// newRemoteSealKey builds a sealing key from existing keys: the ML-DSA-87
// half in AWS KMS, Google Cloud KMS or a PKCS#11 HSM; the SLH-DSA half in
// Google Cloud KMS, an HSM, or else generated into the key file. The keys
// must already exist, so their policy and audit logging stay under the
// customer's control.
func newRemoteSealKey(ctx context.Context, h remoteHalves) (*seal.PrivateKey, error) {
	var ref seal.RemoteKey
	var pub []byte
	var signer seal.Remote
	switch {
	case h.aws != "":
		s, err := awskms.Open(ctx, h.aws)
		if err != nil {
			return nil, err
		}
		ref, pub, signer = seal.RemoteKey{Provider: awskms.Provider, KeyID: s.KeyARN()}, s.PublicKey(), s
	case h.gcp != "":
		s, err := gcpkms.Open(ctx, h.gcp)
		if err != nil {
			return nil, err
		}
		ref, pub, signer = seal.RemoteKey{Provider: gcpkms.Provider, KeyID: s.KeyName()}, s.PublicKey(), s
	case h.p11 != "":
		k, err := openPKCS11(h.p11, pkcs11.MLDSA87)
		if err != nil {
			return nil, err
		}
		ref, pub, signer = seal.RemoteKey{Provider: pkcs11.Provider, KeyID: k.URI()}, k.PublicKey(), k
	}
	switch {
	case h.gcpSLH != "":
		s, err := gcpkms.OpenSLHDSA(ctx, h.gcpSLH)
		if err != nil {
			return nil, err
		}
		return seal.NewRemoteKeySLHDSA(ctx, ref, pub, signer, seal.RemoteKey{Provider: gcpkms.Provider, KeyID: s.KeyName()}, s.PublicKey(), s)
	case h.p11SLH != "":
		k, err := openPKCS11(h.p11SLH, pkcs11.SLHDSA128s)
		if err != nil {
			return nil, err
		}
		return seal.NewRemoteKeySLHDSA(ctx, ref, pub, signer, seal.RemoteKey{Provider: pkcs11.Provider, KeyID: k.URI()}, k.PublicKey(), k)
	}
	return seal.NewRemoteKey(ctx, ref, pub, signer)
}

// pkcs11PINEnv holds the HSM user PIN for unattended use.
const pkcs11PINEnv = "QVAULT_PKCS11_PIN"

// openPKCS11 opens a key on an HSM through the library named by
// QVAULT_PKCS11_MODULE, asking for the token PIN unless QVAULT_PKCS11_PIN
// is set.
func openPKCS11(uri string, want pkcs11.Algorithm) (*pkcs11.Key, error) {
	k, err := pkcs11.Open(uri, os.Getenv(pkcs11.ModuleEnv), askPIN)
	if err != nil {
		return nil, err
	}
	if want != "" && k.Algorithm() != want {
		return nil, fmt.Errorf("PKCS#11 key %s is %s; this half needs %s", k.URI(), k.Algorithm(), want)
	}
	return k, nil
}

// askPIN never falls back to QVAULT_PASSPHRASE: a key passphrase sent as
// a PIN would be disclosed to the HSM and burn the token's PIN retries.
func askPIN(token string) ([]byte, error) {
	return readSecret(fmt.Sprintf("PIN for HSM token %q: ", token), pkcs11PINEnv, "PIN", false)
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
