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

	"github.com/manas-vamsi/Q-vault/internal/lock"
	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/seal"
)

const lockExt = ".qvlock"

func lockKeygen(args []string) error {
	fs := flag.NewFlagSet("lock-keygen", flag.ExitOnError)
	dir := fs.String("dir", ".", "where to write lock.key and lock.pub")
	fs.Parse(args)
	k, err := lock.GenerateKey()
	if err != nil {
		return err
	}
	if err := lock.WriteKeyPair(*dir, k); err != nil {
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
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("lock needs one file or folder")
	}
	var pubs []hpke.PublicKey
	for _, p := range strings.Split(*to, ",") {
		k, err := lock.LoadPublicKey(strings.TrimSpace(p))
		if err != nil {
			return err
		}
		pubs = append(pubs, k)
	}
	n := 0
	skipped := 0
	err := eachFile(fs.Arg(0), *out, func(src, rel string) error {
		if strings.HasSuffix(rel, lockExt) {
			skipped++ // already locked: never lock a locked file again
			return nil
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		n++
		return writeNewAtomic(filepath.Join(*out, filepath.FromSlash(rel)+lockExt), func(w io.Writer) error {
			return lock.Encrypt(w, in, pubs, rel)
		})
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no files to lock in %s", fs.Arg(0))
	}
	if skipped > 0 {
		fmt.Printf("Skipped %d already-locked %s files.\n", skipped, lockExt)
	}
	fmt.Printf("Locked %d files into %s. They can be opened by these key IDs:\n", n, *out)
	for _, k := range pubs {
		fmt.Printf("  %s\n", lock.KeyID(k))
	}
	fmt.Println("Check these IDs with each person (e.g. by phone) so nobody slipped you a fake lock.pub.")
	fmt.Println("The originals are untouched: delete them yourself once you have checked the locked copies.")
	return nil
}

func unlockCmd(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ExitOnError)
	keyPath := fs.String("key", lock.PrivKeyFile, "your lock.key")
	out := fs.String("out", "qvault-unlocked", "folder for opened files")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("unlock needs one .qvlock file or folder")
	}
	k, err := lock.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	n := 0
	err = eachFile(fs.Arg(0), *out, func(src, rel string) error {
		if !strings.HasSuffix(rel, lockExt) {
			return nil
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		n++
		rel = strings.TrimSuffix(rel, lockExt)
		err = writeNewAtomic(filepath.Join(*out, filepath.FromSlash(rel)), func(w io.Writer) error {
			name, err := lock.Decrypt(w, in, k)
			if err != nil {
				return err
			}
			// The original name is sealed inside the file: a renamed or
			// swapped .qvlock file must not open under the wrong name.
			if path.Base(name) != path.Base(rel) {
				return fmt.Errorf("this file was locked as %q but is named %q (renamed or swapped?)", pdfcheck.Clean(name), pdfcheck.Clean(path.Base(rel)))
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("%s: %w", pdfcheck.Clean(rel), err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no locked files (%s) in %s", lockExt, fs.Arg(0))
	}
	fmt.Printf("Opened %d files into %s\n", n, *out)
	return nil
}

func shareCmd(args []string) error {
	fs := flag.NewFlagSet("share", flag.ExitOnError)
	keyPath := fs.String("key", lock.PrivKeyFile, "your lock.key (you must be able to open the file)")
	to := fs.String("to", "", "lock.pub of the person to share with")
	fs.Parse(args)
	if fs.NArg() != 1 || *to == "" {
		return errors.New("share needs -to <their lock.pub> and one .qvlock file")
	}
	k, err := lock.LoadPrivateKey(*keyPath)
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
func eachFile(src, outDir string, fn func(path, rel string) error) error {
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
	for _, rel := range files {
		if err := fn(filepath.Join(src, filepath.FromSlash(rel)), rel); err != nil {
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
