package main

import (
	"crypto/hpke"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/manas-vamsi/Q-vault/internal/audit"
	"github.com/manas-vamsi/Q-vault/internal/lock"
	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/seal"
)

const lockExt = ".qvlock"

func lockKeygen(args []string) error {
	fs := flag.NewFlagSet("lock-keygen", flag.ExitOnError)
	dir := fs.String("dir", ".", "where to write lock.key and lock.pub")
	noPass := fs.Bool("no-passphrase", false, "do not protect lock.key with a passphrase (not recommended)")
	awsMLKEM := fs.String("aws-kms-mlkem", "", "keep the key in AWS KMS: an existing ML_KEM_1024 key (use with -aws-kms-p384)")
	awsECDH := fs.String("aws-kms-p384", "", "keep the key in AWS KMS: an existing ECC_NIST_P384 KEY_AGREEMENT key (use with -aws-kms-mlkem)")
	fs.Parse(args)
	if (*awsMLKEM == "") != (*awsECDH == "") {
		return errors.New("a Lock key in AWS KMS needs both -aws-kms-mlkem and -aws-kms-p384")
	}
	if *awsMLKEM != "" {
		return lockKeygenAWS(*dir, *awsMLKEM, *awsECDH)
	}
	pass, err := newKeyPassphrase(*noPass)
	if err != nil {
		return err
	}
	k, err := lock.GenerateKey()
	if err != nil {
		return err
	}
	if err := lock.WriteKeyPairProtected(*dir, k, pass); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (keep secret) and %s (give to people who send you locked files). Key ID %s\n",
		filepath.Join(*dir, lock.PrivKeyFile), filepath.Join(*dir, lock.PubKeyFile), lock.KeyID(k.PublicKey()))
	return nil
}

func lockCmd(args []string) error {
	fs := flag.NewFlagSet("lock", flag.ExitOnError)
	to := fs.String("to", lock.PubKeyFile, "comma-separated lock.pub files of the people who may open the files")
	out := fs.String("out", "qvault-locked", "folder for locked files")
	sign := fs.String("sign", "", "sign the files as their author with this sealing key (qvault.key)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("lock needs one file or folder")
	}
	pubs, err := loadLockPubs(*to)
	if err != nil {
		return err
	}
	author, err := loadAuthor(*sign)
	if err != nil {
		return err
	}
	var n, skipped atomic.Int64
	err = eachFile(fs.Arg(0), *out, true, func(src, rel string) error {
		if strings.HasSuffix(rel, lockExt) {
			skipped.Add(1) // already locked: never lock a locked file again
			return nil
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		n.Add(1)
		return writeNewAtomic(filepath.Join(*out, filepath.FromSlash(rel)+lockExt), func(w io.Writer) error {
			return lock.Encrypt(w, in, pubs, rel, author)
		})
	})
	if err != nil {
		return err
	}
	if n.Load() == 0 {
		return fmt.Errorf("no files to lock in %s", fs.Arg(0))
	}
	if skipped.Load() > 0 {
		fmt.Printf("Skipped %d already-locked %s files.\n", skipped.Load(), lockExt)
	}
	fmt.Printf("Locked %d files into %s. They can be opened by these key IDs:\n", n.Load(), *out)
	for _, k := range pubs {
		fmt.Printf("  %s\n", lock.KeyID(k))
	}
	fmt.Println("Check these IDs with each person (e.g. by phone) so nobody slipped you a fake lock.pub.")
	if author != nil {
		fmt.Printf("Signed as author key %s: recipients can check it with your qvault.pub (unlock -author).\n", author.(*seal.PrivateKey).Public().KeyID()) // loadAuthor only returns sealing keys
	}
	fmt.Println("The originals are untouched: delete them yourself once you have checked the locked copies.")
	return nil
}

func unlockCmd(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ExitOnError)
	keyPath := fs.String("key", lock.PrivKeyFile, "your lock.key")
	out := fs.String("out", "qvault-unlocked", "folder for opened files")
	authorPub := fs.String("author", "", "require every file to be signed by the owner of this qvault.pub")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("unlock needs one .qvlock file or folder")
	}
	k, err := loadLockPrivate(*keyPath)
	if err != nil {
		return err
	}
	var ak lock.AuthorKey // stays a nil interface unless -author is given
	var authorID string
	if *authorPub != "" {
		pub, err := seal.LoadPublicKey(*authorPub)
		if err != nil {
			return err
		}
		ak, authorID = pub, pub.KeyID()
	}
	keyID := lock.KeyID(k.PublicKey())
	var unchecked atomic.Int64 // files with an author signature nobody checked
	var n atomic.Int64
	err = eachFile(fs.Arg(0), *out, true, func(src, rel string) error {
		if !strings.HasSuffix(rel, lockExt) {
			return nil
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		n.Add(1)
		rel = strings.TrimSuffix(rel, lockExt)
		err = writeNewAtomic(filepath.Join(*out, filepath.FromSlash(rel)), func(w io.Writer) error {
			op, err := lock.Decrypt(w, in, k, ak)
			if err != nil {
				return err
			}
			// The original name is sealed inside the file: a renamed or
			// swapped .qvlock file must not open under the wrong name.
			if path.Base(op.Name) != path.Base(rel) {
				return fmt.Errorf("this file was locked as %q but is named %q (renamed or swapped?)", pdfcheck.Clean(op.Name), pdfcheck.Clean(path.Base(rel)))
			}
			if op.AuthorID != nil && !op.Verified {
				unchecked.Add(1)
			}
			// On disk before the opened file becomes visible: no log, no access.
			return auditEvent(audit.Event{Action: "unlock-file", Target: rel, Result: audit.OK, Key: keyID})
		})
		if err != nil {
			auditEvent(audit.Event{Action: "unlock-file", Target: rel, Result: audit.Fail, Detail: pdfcheck.Clean(err.Error()), Key: keyID}) //nolint:errcheck // already failing
			return fmt.Errorf("%s: %w", pdfcheck.Clean(rel), err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if n.Load() == 0 {
		return fmt.Errorf("no locked files (%s) in %s", lockExt, fs.Arg(0))
	}
	fmt.Printf("Opened %d files into %s\n", n.Load(), *out)
	if ak != nil {
		fmt.Printf("All %d files are signed by author key %s (verified).\n", n.Load(), authorID)
	}
	if unchecked.Load() > 0 {
		fmt.Printf("%d file(s) carry an author signature that was NOT checked: add -author <their qvault.pub> to verify.\n", unchecked.Load())
	}
	return nil
}

// revokeCmd re-encrypts locked files under a new key for exactly the -keep
// list, so everyone else loses access to these files from now on.
//
// Safety rules (from the security review):
//   - The people losing access hold the old file key and may have swapped in
//     their own content. So with -sign, each original must carry a valid
//     author signature by the signing key itself, unless -trust-content.
//   - A signed original is never silently turned unsigned: without -sign,
//     -drop-signature is required.
//   - Removing your own key is refused unless -force.
//   - A failure on one file does not stop the others; failures are listed.
func revokeCmd(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	keyPath := fs.String("key", lock.PrivKeyFile, "your lock.key (you must be able to open the files)")
	keep := fs.String("keep", "", "comma-separated lock.pub files of everyone who keeps access")
	sign := fs.String("sign", "", "sign the re-encrypted files with this sealing key (originals must be validly signed by it)")
	trust := fs.Bool("trust-content", false, "with -sign: re-sign even originals that are not validly signed by that key")
	drop := fs.Bool("drop-signature", false, "without -sign: allow removing an original author signature")
	force := fs.Bool("force", false, "allow removing your own access")
	fs.Parse(args)
	if fs.NArg() != 1 || *keep == "" {
		return errors.New("revoke needs -keep <lock.pub,...> and one .qvlock file or folder")
	}
	k, err := loadLockPrivate(*keyPath)
	if err != nil {
		return err
	}
	pubs, err := loadLockPubs(*keep)
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, p := range pubs {
		kept[lock.KeyID(p)] = true
	}
	ownKept := kept[lock.KeyID(k.PublicKey())]
	if !ownKept && !*force {
		return errors.New("your own key is not in -keep, so you would lose access to these files; add your lock.pub to -keep, or pass -force")
	}
	sealKey, err := loadSealKey(*sign)
	if err != nil {
		return err
	}
	var author lock.Author
	var verify lock.AuthorKey // stays a nil interface unless set below
	if sealKey != nil {
		author = sealKey
		if !*trust {
			verify = sealKey.Public()
		}
	}

	n := 0
	removed := map[string]bool{}
	var failed []string
	err = eachFile(fs.Arg(0), filepath.Join(fs.Arg(0), ".none"), false, func(src, rel string) error {
		if !strings.HasSuffix(rel, lockExt) {
			return nil
		}
		gone, err := revokeOne(src, k, pubs, kept, author, verify, *drop)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", pdfcheck.Clean(rel), err))
			return nil
		}
		n++
		for _, id := range gone {
			removed[id] = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	if n == 0 && len(failed) == 0 {
		return fmt.Errorf("no locked files (%s) in %s", lockExt, fs.Arg(0))
	}
	fmt.Printf("Re-encrypted %d file(s) under new keys. Access removed for %d key ID(s):\n", n, len(removed))
	for id := range removed {
		fmt.Printf("  %s\n", id)
	}
	if !ownKept {
		fmt.Println("WARNING: your own key is not in -keep (-force), so you can no longer open these files.")
	}
	fmt.Println("Copies the removed people already opened or saved are not affected.")
	if len(failed) > 0 {
		fmt.Printf("NOT revoked (%d), the old recipients can still open these:\n", len(failed))
		for _, f := range failed {
			fmt.Printf("  %s\n", f)
		}
		return fmt.Errorf("%d file(s) not revoked", len(failed))
	}
	return nil
}

// revokeOne re-encrypts one locked file in place, only if every safety rule
// holds; otherwise the file is left unchanged. It returns the key IDs that
// lost access.
func revokeOne(src string, k hpke.PrivateKey, pubs []hpke.PublicKey, kept map[string]bool, author lock.Author, verify lock.AuthorKey, drop bool) ([]string, error) {
	f, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	ids, err := lock.Recipients(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	err = writeAtomic(src, st.Mode().Perm(), false, func(w io.Writer) error {
		orig, err := lock.Rekey(w, in, k, pubs, author, verify)
		if err != nil {
			if verify != nil {
				return fmt.Errorf("%w (to re-sign content you have not verified, pass -trust-content)", err)
			}
			return err
		}
		if orig.AuthorID != nil && author == nil && !drop {
			return errors.New("this file is signed by its author; re-sign it with -sign, or pass -drop-signature")
		}
		return nil
	}, func() { in.Close() })
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, id := range ids {
		if !kept[id] {
			gone = append(gone, id)
		}
	}
	return gone, nil
}

// loadSealKey loads a sealing key, or returns nil for "".
func loadSealKey(path string) (*seal.PrivateKey, error) {
	if path == "" {
		return nil, nil
	}
	return loadSealPrivate(path)
}

func loadLockPubs(list string) ([]hpke.PublicKey, error) {
	var pubs []hpke.PublicKey
	for _, p := range strings.Split(list, ",") {
		k, err := lock.LoadPublicKey(strings.TrimSpace(p))
		if err != nil {
			return nil, err
		}
		pubs = append(pubs, k)
	}
	return pubs, nil
}

// loadAuthor loads a sealing key for author signatures; "" means none
// (a nil interface, not a nil pointer).
func loadAuthor(path string) (lock.Author, error) {
	if path == "" {
		return nil, nil
	}
	k, err := loadSealPrivate(path)
	if err != nil {
		return nil, err
	}
	return k, nil
}

func shareCmd(args []string) error {
	fs := flag.NewFlagSet("share", flag.ExitOnError)
	keyPath := fs.String("key", lock.PrivKeyFile, "your lock.key (you must be able to open the file)")
	to := fs.String("to", "", "lock.pub of the person to share with")
	fs.Parse(args)
	if fs.NArg() != 1 || *to == "" {
		return errors.New("share needs -to <their lock.pub> and one .qvlock file")
	}
	k, err := loadLockPrivate(*keyPath)
	if err != nil {
		return err
	}
	pub, err := lock.LoadPublicKey(*to)
	if err != nil {
		return err
	}
	p := fs.Arg(0)
	st, err := os.Stat(p)
	if err != nil {
		return err
	}
	in, err := os.Open(p)
	if err != nil {
		return err
	}
	// ponytail: two shares of the same file at the same moment can lose one;
	// add a lock file if people share concurrently.
	// Close the original before the rename: Windows can't replace an open file.
	err = writeAtomic(p, st.Mode().Perm(), false, func(w io.Writer) error { return lock.Share(w, in, k, pub) }, func() { in.Close() })
	if err != nil {
		return err
	}
	fmt.Printf("Shared %s with key ID %s (the content was not re-encrypted)\n", pdfcheck.Clean(p), lock.KeyID(pub))
	return nil
}

// eachFile calls fn for a single file, or for every file under a folder
// (skipping outDir), with a slash-separated name relative to the folder.
// With parallel, files are handled concurrently (fn must be safe for that):
// syncing each written file to disk dominates, so one at a time is slow.
func eachFile(src, outDir string, parallel bool, fn func(path, rel string) error) error {
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fn(src, filepath.Base(src))
	}
	files, err := seal.ListFiles(src, outDir)
	if err != nil {
		return err
	}
	one := func(i int) error { return fn(filepath.Join(src, filepath.FromSlash(files[i])), files[i]) }
	if parallel {
		return seal.Parallel(len(files), one)
	}
	for i := range files {
		if err := one(i); err != nil {
			return err
		}
	}
	return nil
}

// writeNewAtomic writes a new file dst (never replacing an existing one) via
// a temp file, so a failed decrypt never leaves partial plaintext behind.
func writeNewAtomic(dst string, fn func(io.Writer) error) error {
	return writeAtomic(dst, 0o600, true, fn, nil)
}

// writeAtomic writes dst via a synced temp file in the same folder, made
// visible only if fn succeeds. With mustBeNew it fails if dst exists (a hard
// link, so no race with a file appearing meanwhile); otherwise it replaces
// dst. beforeRename (optional) runs first, e.g. to close a file being
// replaced.
func writeAtomic(dst string, perm os.FileMode, mustBeNew bool, fn func(io.Writer) error, beforeRename func()) (err error) {
	if beforeRename != nil {
		defer func() {
			if beforeRename != nil {
				beforeRename()
			}
		}()
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".qvault-tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if rerr := os.Remove(tmp.Name()); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "warning: could not delete temporary file %s: %v\n", tmp.Name(), rerr)
		}
	}()
	err = fn(tmp)
	if err == nil {
		err = tmp.Sync() // data on disk before it becomes visible
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), perm)
	}
	if err != nil {
		return err
	}
	if beforeRename != nil {
		beforeRename()
		beforeRename = nil
	}
	if !mustBeNew {
		return os.Rename(tmp.Name(), dst)
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s already exists, refusing to overwrite", dst)
	}
	if err := os.Link(tmp.Name(), dst); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists, refusing to overwrite", dst)
		}
		// ponytail: file systems without hard links (FAT/exFAT): plain rename,
		// with a small check-then-rename window.
		return os.Rename(tmp.Name(), dst)
	}
	return nil
}
