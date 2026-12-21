package main

import (
	"context"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/manas-vamsi/Q-vault/internal/intake"
	"github.com/manas-vamsi/Q-vault/internal/lock"
	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
)

// scanCmd: qvault scan [-lock-to lock.pub] [-out qvault-locked] [-json] <folder>
// Reads every file locally, says what it is and what personal data it
// holds, and (with -lock-to) locks the sensitive ones.
func scanCmd(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	lockTo := fs.String("lock-to", "", "also lock the sensitive files for these comma-separated lock.pub files")
	out := fs.String("out", "qvault-locked", "folder for locked files (with -lock-to)")
	asJSON := fs.Bool("json", false, "print results as JSON (for other software)")
	py := fs.String("python", envOr("QVAULT_PYTHON", "python"), "Python with pypdf installed, to read PDFs")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("scan needs one file or folder")
	}
	m, err := intake.Builtin()
	if err != nil {
		return fmt.Errorf("load document model: %w", err)
	}
	var pubs []hpke.PublicKey
	if *lockTo != "" {
		if pubs, err = loadLockPubs(*lockTo); err != nil {
			return err
		}
	}
	pdfs, err := pdfTexts(fs.Arg(0), *out, *py)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var results []intake.Result
	err = eachFile(fs.Arg(0), *out, true, func(src, rel string) error {
		if strings.HasSuffix(rel, lockExt) {
			return nil // already locked
		}
		var r intake.Result
		if p, ok := pdfs[src]; ok {
			var perr error
			if p.Error != "" {
				perr = errors.New(p.Error)
			}
			r = m.Judge(rel, p.Text, perr)
		} else {
			r = m.Scan(src, rel)
		}
		if r.Lock && pubs != nil {
			if err := lockOne(src, rel, *out, pubs); err != nil {
				return fmt.Errorf("%s: %w", pdfcheck.Clean(rel), err)
			}
		}
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(results, func(i, j int) bool { return results[i].File < results[j].File })
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(results)
	}
	printScan(results, pubs != nil, *out)
	return nil
}

// pdfTexts reads the text of every PDF under src in one helper run. If
// the helper can't run (no Python or pypdf), PDFs are reported unreadable
// and so get locked, with one warning instead of one per file.
func pdfTexts(src, out, python string) (map[string]intake.PDFText, error) {
	var paths []string
	err := eachFile(src, out, false, func(p, rel string) error {
		if strings.EqualFold(filepath.Ext(rel), ".pdf") {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	texts, err := intake.PDFTexts(context.Background(), python, paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: can't read PDF text: %v\nThe %d PDFs will be treated as unreadable and protected.\n", err, len(paths))
		texts = map[string]intake.PDFText{}
		for _, p := range paths {
			texts[p] = intake.PDFText{Error: "PDF text not available (" + err.Error() + ")"}
		}
	}
	return texts, nil
}

func lockOne(src, rel, out string, pubs []hpke.PublicKey) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeNewAtomic(filepath.Join(out, filepath.FromSlash(rel)+lockExt), func(w io.Writer) error {
		return lock.Encrypt(w, in, pubs, rel, nil)
	})
}

func printScan(results []intake.Result, locked bool, out string) {
	toLock := 0
	types := map[string]int{}
	for _, r := range results {
		action := "seal"
		if r.Lock {
			action = "LOCK"
			toLock++
		}
		types[r.Type]++
		kind := r.Type
		if r.Confidence > 0 {
			kind = fmt.Sprintf("%s (%.0f%%)", r.Type, 100*r.Confidence)
		}
		personal := intake.Summary(r.Personal)
		if personal == "" {
			personal = "-"
		}
		fmt.Printf("%-4s  %-28s %-32s %s  [%s]\n", action, kind, pdfcheck.Clean(r.File), personal, r.Reason)
	}
	fmt.Printf("\n%d files: %d sensitive (lock), %d to seal only.\n", len(results), toLock, len(results)-toLock)
	var names []string
	for t := range types {
		names = append(names, t)
	}
	sort.Strings(names)
	for _, t := range names {
		fmt.Printf("  %-20s %d\n", t, types[t])
	}
	if locked {
		fmt.Printf("Locked the %d sensitive files into %s. The originals are untouched.\n", toLock, out)
	} else if toLock > 0 {
		fmt.Println("Add -lock-to lock.pub to lock the sensitive files.")
	}
	fmt.Println("Everything was read on this machine; nothing was sent anywhere. Seal all files with qvault seal.")
	fmt.Println("Document types come from a trained model and can be wrong; personal data is found by exact rules.")
}
