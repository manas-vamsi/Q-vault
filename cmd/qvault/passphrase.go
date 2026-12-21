package main

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/manas-vamsi/Q-vault/internal/keyfile"
	"github.com/manas-vamsi/Q-vault/internal/lock"
	"github.com/manas-vamsi/Q-vault/internal/seal"
)

// passphraseEnv lets scripts supply the key passphrase. Prefer typing it:
// environment variables can leak (process listings, shell history, logs).
const passphraseEnv = "QVAULT_PASSPHRASE"

// readPassphrase gets a passphrase from QVAULT_PASSPHRASE or by asking on
// the terminal without echo. With confirm (new keys) it asks twice.
func readPassphrase(prompt string, confirm bool) ([]byte, error) {
	return readSecret(prompt, passphraseEnv, "passphrase", confirm)
}

// readSecret reads env, or else asks on the terminal without echo.
func readSecret(prompt, env, what string, confirm bool) ([]byte, error) {
	if v := os.Getenv(env); v != "" {
		return []byte(v), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, fmt.Errorf("a %s is needed: type it in a terminal, or set %s", what, env)
	}
	fmt.Fprint(os.Stderr, prompt)
	p, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Type it again: ")
		again, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(p, again) {
			return nil, fmt.Errorf("the two %ss do not match", what)
		}
	}
	return p, nil
}

// newKeyPassphrase returns the passphrase to protect a new private key, or
// nil if noPassphrase is set (the key file is then readable by anyone who
// can read the file).
func newKeyPassphrase(noPassphrase bool) ([]byte, error) {
	if noPassphrase {
		fmt.Fprintln(os.Stderr, "WARNING: the private key is NOT passphrase-protected; anyone who copies the file can use it.")
		return nil, nil
	}
	p, err := readPassphrase("Passphrase to protect the new private key (12+ characters): ", true)
	if err != nil {
		return nil, err
	}
	return p, keyfile.CheckPassphrase(p)
}

// warnIfPlain says so when a private key file is not passphrase-protected:
// someone could have swapped in their own unprotected key.
func warnIfPlain(path string) {
	if b, err := os.ReadFile(path); err == nil && !keyfile.IsEncrypted(b) && !lock.IsRemoteKeyFile(b) && !seal.HoldsNoSecret(b) {
		fmt.Fprintf(os.Stderr, "WARNING: %s is not passphrase-protected (run: qvault protect-key %s)\n", path, path)
	}
}

// loadSealPrivate loads a sealing key, asking for its passphrase if needed
// and connecting to the KMS or HSM that holds its ML-DSA-87 half, if any.
func loadSealPrivate(path string) (*seal.PrivateKey, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	k, err := seal.LoadPrivateKeyWith(ctx, path, nil, connectRemote)
	if err == nil {
		warnIfPlain(path)
	}
	if !errors.Is(err, keyfile.ErrPassphraseNeeded) {
		return k, err
	}
	p, err := readPassphrase("Passphrase for "+path+": ", false)
	if err != nil {
		return nil, err
	}
	return seal.LoadPrivateKeyWith(ctx, path, p, connectRemote)
}

// loadLockPrivate loads a Lock key, asking for its passphrase if needed.
func loadLockPrivate(path string) (hpke.PrivateKey, error) {
	k, err := lock.LoadPrivateKeyWith(path, nil, connectRemoteLock)
	if err == nil {
		warnIfPlain(path)
	}
	if !errors.Is(err, keyfile.ErrPassphraseNeeded) {
		return k, err
	}
	p, err := readPassphrase("Passphrase for "+path+": ", false)
	if err != nil {
		return nil, err
	}
	return lock.LoadPrivateKeyWith(path, p, connectRemoteLock)
}

// protectKeyCmd adds passphrase protection to an existing private key file.
func protectKeyCmd(args []string) error {
	fs := flag.NewFlagSet("protect-key", flag.ExitOnError)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("protect-key needs one private key file (qvault.key or lock.key)")
	}
	path := fs.Arg(0)
	// A symlink would be replaced by the new file while its target kept
	// the unprotected key, so work on real files only.
	if st, err := os.Lstat(path); err != nil {
		return err
	} else if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a link; run protect-key on the real file it points to", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if keyfile.IsEncrypted(b) {
		return fmt.Errorf("%s is already passphrase-protected", path)
	}
	if lock.IsRemoteKeyFile(b) || seal.HoldsNoSecret(b) {
		return fmt.Errorf("%s holds no secret (its private halves live in a KMS), so there is nothing to protect", path)
	}
	var kf struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(b, &kf) != nil || (kf.Format != "qvault-key/v1" && kf.Format != seal.RemotePrivFormat && kf.Format != "qvault-lock-key/v1") {
		return fmt.Errorf("%s is not a Q-Vault private key file", path)
	}
	p, err := newKeyPassphrase(false)
	if err != nil {
		return err
	}
	enc, err := keyfile.Encrypt(b, p)
	if err != nil {
		return err
	}
	// This replaces the only copy of the key: prove the new file opens to
	// exactly the old key, and that nobody changed the key meanwhile.
	if back, err := keyfile.Decrypt(enc, p); err != nil || !bytes.Equal(back, b) {
		return errors.New("internal check failed: protected key does not decrypt to the original; key left unchanged")
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, b) {
		return fmt.Errorf("%s changed while protecting it; key left unchanged, run protect-key again", path)
	}
	if err := writeAtomic(path, 0o600, false, func(w io.Writer) error { _, err := w.Write(enc); return err }, nil); err != nil {
		return err
	}
	fmt.Printf("%s is now passphrase-protected.\n", path)
	fmt.Println("The old unprotected bytes may still be recoverable from the disk, and old copies or backups are still readable: delete them, and consider making a fresh key for high-value use.")
	return nil
}
