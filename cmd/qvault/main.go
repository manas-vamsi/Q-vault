// Command qvault seals documents with hybrid post-quantum signatures and
// verifies the resulting evidence.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/manas-vamsi/Q-vault/seal"
)

const usage = `qvault: quantum-safe document evidence

  qvault keygen [--pub qvault.pub] [--key qvault.key]
  qvault seal   [--key qvault.key] [--out evidence] <folder>
  qvault verify [--pub qvault.pub] <file> <evidence.json>
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "seal":
		err = sealCmd(os.Args[2:])
	case "verify":
		err = verifyCmd(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fl := flag.NewFlagSet("keygen", flag.ExitOnError)
	pub := fl.String("pub", "qvault.pub", "public key file (share it with verifiers)")
	key := fl.String("key", "qvault.key", "private key file (keep secret)")
	fl.Parse(args)
	k, err := seal.GenerateKeys()
	if err != nil {
		return err
	}
	if err := k.Save(*pub, *key); err != nil {
		return fmt.Errorf("save keys: %w", err)
	}
	id, err := k.KeyID()
	if err != nil {
		return err
	}
	fmt.Printf("key id %s\npublic  %s\nprivate %s (keep secret)\n", id, *pub, *key)
	return nil
}

func sealCmd(args []string) error {
	fl := flag.NewFlagSet("seal", flag.ExitOnError)
	key := fl.String("key", "qvault.key", "private key file")
	out := fl.String("out", "evidence", "folder to write evidence files into")
	fl.Parse(args)
	if fl.NArg() != 1 {
		return errors.New("seal needs exactly one folder")
	}
	root, err := filepath.EvalSymlinks(fl.Arg(0))
	if err != nil {
		return err
	}
	k, err := seal.LoadPrivate(*key)
	if err != nil {
		return err
	}
	keyInfo, err := os.Stat(*key)
	if err != nil {
		return err
	}
	// A fresh output folder per run: old evidence is never overwritten, and
	// since it doesn't exist yet it can't end up inside the walk below.
	// ponytail: renewal (re-sealing into existing evidence) is its own feature later.
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists; pick a new --out so earlier evidence is kept", *out)
	}

	var names []string
	var hashes [][]byte
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			// Fail loudly: silently skipping would let users think it was sealed.
			return fmt.Errorf("%s is not a regular file (symlink?); seal its target directly", p)
		}
		if info, err := d.Info(); err == nil && os.SameFile(info, keyInfo) {
			fmt.Fprintf(os.Stderr, "skipping %s: it is the private key\n", p)
			return nil
		}
		h, err := seal.HashFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		names = append(names, filepath.ToSlash(rel))
		hashes = append(hashes, h)
		return nil
	})
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return fmt.Errorf("no files found in %s", root)
	}

	evs, err := seal.Seal(k, names, hashes, time.Now())
	if err != nil {
		return err
	}
	for _, ev := range evs {
		dst := filepath.Join(*out, filepath.FromSlash(ev.Document)+".qvault.json")
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		b, err := json.MarshalIndent(ev, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("sealed %d documents under one hybrid signature -> %s\n", len(evs), *out)
	return nil
}

func verifyCmd(args []string) error {
	fl := flag.NewFlagSet("verify", flag.ExitOnError)
	pub := fl.String("pub", "qvault.pub", "trusted public key file of the sealer")
	fl.Parse(args)
	if fl.NArg() != 2 {
		return errors.New("verify needs <file> <evidence.json>")
	}
	k, err := seal.LoadPublic(*pub)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(fl.Arg(1))
	if err != nil {
		return err
	}
	var ev seal.Evidence
	if err := json.Unmarshal(b, &ev); err != nil {
		return fmt.Errorf("read evidence: %w", err)
	}
	h, err := seal.HashFile(fl.Arg(0))
	if err != nil {
		return err
	}
	st, err := seal.Verify(k, h, &ev)
	if err != nil {
		fmt.Println("INVALID:", err)
		os.Exit(1)
	}
	fmt.Printf("VALID\n  sealed at  %s\n  key id     %s\n  algorithms %s (both verified)\n",
		st.SealedAt, st.KeyID, strings.Join(st.SigAlgs, " + "))
	return nil
}
