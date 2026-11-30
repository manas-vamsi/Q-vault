package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/seal"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
)

// renewCmd adds a fresh trusted timestamp over the newest timestamp of each
// proof (RFC 4998 timestamp renewal), in one batch.
func renewCmd(args []string) error {
	fs := flag.NewFlagSet("renew", flag.ExitOnError)
	key := fs.String("key", seal.PrivKeyFile, "private key file (the one the proofs were sealed with)")
	tsaURL := fs.String("tsa", "", "RFC 3161 Time-Stamp Authority URL for the new timestamp")
	tsaRoots := fs.String("tsa-roots", "", "folder of trusted timestamp-authority root certificates (default: system trust store)")
	chain := fs.String("chain", "", "chain log (default: qvault.chain next to the key)")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("renew needs one or more .ers proof files or folders")
	}
	if *tsaURL == "" {
		return errors.New("renew needs -tsa <url>, e.g. -tsa http://timestamp.digicert.com")
	}
	if *chain == "" {
		*chain = filepath.Join(filepath.Dir(*key), chainFile)
	}
	k, err := seal.LoadPrivateKey(*key)
	if err != nil {
		return err
	}
	roots, err := tsa.LoadRoots(*tsaRoots)
	if err != nil {
		return err
	}
	var paths []string
	for _, arg := range fs.Args() {
		found, err := proofFiles(arg)
		if err != nil {
			return err
		}
		paths = append(paths, found...)
	}
	if len(paths) == 0 {
		return fmt.Errorf("no %s proof files found", seal.ProofExt)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	res, err := seal.Renew(ctx, k, paths, roots, seal.Options{TSA: tsa.Client{URL: *tsaURL, Roots: roots}, ChainFile: *chain})
	if err != nil {
		return err
	}
	next := res[0].RenewBy
	for _, r := range res {
		fmt.Printf("  %s: renewal %d, renew again before %s\n", pdfcheck.Clean(r.File), r.Renewals, r.RenewBy.Format("2006-01-02"))
		if r.RenewBy.Before(next) {
			next = r.RenewBy
		}
	}
	fmt.Printf("Renewed %d proofs. Batch added to chain %s. Next renewal due before %s.\n", len(res), *chain, next.Format("2006-01-02"))
	return nil
}

// proofFiles returns arg itself if it is a file, or every .ers file under it.
func proofFiles(arg string) ([]string, error) {
	st, err := os.Stat(arg)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{arg}, nil
	}
	files, err := seal.ListFiles(arg, filepath.Join(arg, ".none"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rel := range files {
		if strings.HasSuffix(rel, seal.ProofExt) {
			out = append(out, filepath.Join(arg, filepath.FromSlash(rel)))
		}
	}
	return out, nil
}
