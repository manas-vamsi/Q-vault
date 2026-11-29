// Command qvault seals documents with quantum-safe signatures and verifies them.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/seal"
)

const usage = `qvault - quantum-safe document sealing

  qvault keygen [-dir .]                                create a sealing key pair
  qvault seal   [-key qvault.key] [-out qvault-proofs] [-trust certs/] [-python python] [-no-pdf-check] <folder>
  qvault verify [-pub qvault.pub] <file> <proof>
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
		err = verify(os.Args[2:])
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
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := fs.String("dir", ".", "where to write qvault.key and qvault.pub")
	fs.Parse(args)
	k, err := seal.GenerateKey()
	if err != nil {
		return err
	}
	if err := seal.WriteKeyPair(*dir, k); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (keep secret) and %s (share freely)\n",
		filepath.Join(*dir, seal.PrivKeyFile), filepath.Join(*dir, seal.PubKeyFile))
	return nil
}

func sealCmd(args []string) error {
	fs := flag.NewFlagSet("seal", flag.ExitOnError)
	key := fs.String("key", seal.PrivKeyFile, "private key file")
	out := fs.String("out", "qvault-proofs", "folder for proof files")
	trust := fs.String("trust", "", "folder of trusted root certificates for PDF signatures (e.g. CCA India roots)")
	py := fs.String("python", envOr("QVAULT_PYTHON", "python"), "Python with pyHanko installed")
	noPDF := fs.Bool("no-pdf-check", false, "seal PDFs without checking their signatures")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("seal needs exactly one folder")
	}
	k, err := seal.LoadPrivateKey(*key)
	if err != nil {
		return err
	}
	var checker seal.PDFChecker
	if !*noPDF {
		checker = pdfcheck.Checker{Python: *py, TrustDir: *trust}
	}
	res, err := seal.SealDir(context.Background(), k, fs.Arg(0), *out, checker)
	if err != nil {
		return err
	}
	for _, r := range res {
		if r.Validation != nil {
			fmt.Printf("  %s: %s\n", r.File, r.Validation.Short())
		}
	}
	fmt.Printf("Sealed %d files. Proofs in %s\n", len(res), *out)
	return nil
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubPath := fs.String("pub", seal.PubKeyFile, "sealer's public key file")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return fmt.Errorf("verify needs <file> <proof>")
	}
	pub, err := seal.LoadPublicKey(*pubPath)
	if err != nil {
		return err
	}
	p, err := seal.VerifyFile(pub, fs.Arg(0), fs.Arg(1))
	if err != nil {
		fmt.Println("INVALID:", err)
		os.Exit(1)
	}
	fmt.Printf("VALID: file is unchanged since %s (sealer's clock); quantum-safe seal is genuine\n", p.Seal.SealedAt)
	if v := p.Validation; v != nil {
		fmt.Printf("PDF signatures when sealed (%s, %s): %s\n", v.Tool, v.CheckedAt, v.Short())
	}
	return nil
}
