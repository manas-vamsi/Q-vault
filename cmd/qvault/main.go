// Command qvault seals documents with quantum-safe signatures and verifies them.
package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/pkcs11"
	"github.com/manas-vamsi/Q-vault/internal/rekor"
	"github.com/manas-vamsi/Q-vault/internal/seal"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
)

// version is set by release builds: -ldflags "-X main.version=v1.2.3".
var version = "dev"

const usage = `qvault - quantum-safe document sealing

  qvault keygen [-dir .] [-no-passphrase] [-aws-kms KEY | -gcp-kms KEY_VERSION | -pkcs11 URI]
                [-gcp-kms-slhdsa KEY_VERSION | -pkcs11-slhdsa URI]
                                                       create a sealing key pair (passphrase-protected;
                                                       -aws-kms / -gcp-kms / -pkcs11 keep the ML-DSA-87 half
                                                       in a cloud KMS or HSM, -*-slhdsa the SLH-DSA half too)
  qvault protect-key <qvault.key|lock.key>             add passphrase protection to an existing key
  qvault seal   [-key qvault.key] [-out qvault-proofs] [-trust certs/] [-python python] [-no-pdf-check] -tsa URL
                [-chain qvault.chain] <folder>
  qvault verify [-pub qvault.pub] [-tsa-roots certs/] <file> <proof>
  qvault verify-chain [-pub qvault.pub] [-tsa-roots certs/] [-chain qvault.chain] [-anchors qvault.anchors]
  qvault publish [-chain qvault.chain] [-anchors qvault.anchors] [-log https://rekor.sigstore.dev]
  qvault renew  [-key qvault.key] -tsa URL [-tsa-roots certs/] [-chain qvault.chain] <proof.ers|folder>...

  Lock (quantum-safe encryption):
  qvault lock-keygen [-dir .] [-no-passphrase] [-aws-kms-mlkem KEY -aws-kms-p384 KEY]
                                                       (-aws-kms-* keep both private halves in AWS KMS)
  qvault scan   [-lock-to lock.pub[,other.pub]] [-out qvault-locked] [-json] <file|folder>
                                                       find each file's type and personal data (read locally),
                                                       and with -lock-to lock the sensitive ones
  qvault lock   [-to lock.pub[,other.pub]] [-out qvault-locked] <file|folder>
  qvault unlock [-key lock.key] [-out qvault-unlocked] <file.qvlock|folder>
  qvault share  [-key lock.key] -to their.pub <file.qvlock>
  qvault revoke [-key lock.key] -keep a.pub[,b.pub] [-sign qvault.key] <file.qvlock|folder>
  (lock also takes -sign qvault.key; unlock takes -author qvault.pub)

  Activity log (on when QVAULT_AUDIT_DIR is set: every run records who, where, what):
  qvault audit verify [-dir D] [-pub qvault.pub] [-tsa-roots certs/] [-chain qvault-audit.chain]
                                                       check no log line or file was edited, cut or deleted
  qvault audit checkpoint [-dir D] [-key qvault.key] -tsa URL
                                                       seal how far every log file has got (run regularly)
  qvault audit alerts [-dir D] [-since 24h] [-hours 8-20] [-fail-burst 5] [-unlock-burst 100] [-json]
                                                       suspicious patterns; exits 1 if there are any

  qvault version                                       print the version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := startAudit(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "seal":
		err = sealCmd(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "verify-chain":
		err = verifyChain(os.Args[2:])
	case "publish":
		err = publish(os.Args[2:])
	case "renew":
		err = renewCmd(os.Args[2:])
	case "lock-keygen":
		err = lockKeygen(os.Args[2:])
	case "lock":
		err = lockCmd(os.Args[2:])
	case "scan":
		err = scanCmd(os.Args[2:])
	case "unlock":
		err = unlockCmd(os.Args[2:])
	case "protect-key":
		err = protectKeyCmd(os.Args[2:])
	case "revoke":
		err = revokeCmd(os.Args[2:])
	case "share":
		err = shareCmd(os.Args[2:])
	case "audit":
		err = auditCmd(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println("qvault", version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	finishAudit(os.Args[1], err)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := fs.String("dir", ".", "where to write qvault.key and qvault.pub")
	noPass := fs.Bool("no-passphrase", false, "do not protect qvault.key with a passphrase (not recommended)")
	awsKey := fs.String("aws-kms", "", "keep the ML-DSA-87 half in AWS KMS: key ID, ARN or alias of an existing ML_DSA_87 signing key")
	gcpKey := fs.String("gcp-kms", "", "keep the ML-DSA-87 half in Google Cloud KMS: full key version name of an existing PQ_SIGN_ML_DSA_87_EXTERNAL_MU key")
	p11 := fs.String("pkcs11", "", "keep the ML-DSA-87 half in an HSM: pkcs11: URI of an existing ML-DSA-87 key (library from "+pkcs11.ModuleEnv+")")
	gcpSLH := fs.String("gcp-kms-slhdsa", "", "keep the SLH-DSA half in Google Cloud KMS too: full key version name of an existing PQ_SIGN_SLH_DSA_SHA2_128S key")
	p11SLH := fs.String("pkcs11-slhdsa", "", "keep the SLH-DSA half in an HSM too: pkcs11: URI of an existing SLH-DSA-SHA2-128s key")
	fs.Parse(args)
	halves := remoteHalves{aws: *awsKey, gcp: *gcpKey, p11: *p11, gcpSLH: *gcpSLH, p11SLH: *p11SLH}
	if err := halves.check(); err != nil {
		return err
	}
	// Reach the KMS before asking for a passphrase, so a wrong key name or
	// missing permission fails at once.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var k *seal.PrivateKey
	var err error
	if halves.any() {
		k, err = newRemoteSealKey(ctx, halves)
	} else {
		k, err = seal.GenerateKey()
	}
	if err != nil {
		return err
	}
	var pass []byte
	if _, slhRemote := k.SLHDSARemote(); !slhRemote { // otherwise the file holds no secret
		if pass, err = newKeyPassphrase(*noPass); err != nil {
			return err
		}
	}
	if err := seal.WriteKeyPairProtected(*dir, k, pass); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (keep secret) and %s (share freely)\n",
		filepath.Join(*dir, seal.PrivKeyFile), filepath.Join(*dir, seal.PubKeyFile))
	fmt.Printf("Key ID %s: tell it to people who check your signatures (by phone or in person), so they know %s is really yours.\n",
		k.Public().KeyID(), seal.PubKeyFile)
	if ref, ok := k.Remote(); ok {
		fmt.Printf("ML-DSA-87 half: %s key %s (it never leaves the provider).\n", ref.Provider, ref.KeyID)
		if slh, ok := k.SLHDSARemote(); ok {
			fmt.Printf("SLH-DSA half: %s key %s (it never leaves the provider). %s holds no secret, only these names.\n", slh.Provider, slh.KeyID, seal.PrivKeyFile)
		} else {
			fmt.Printf("SLH-DSA half: inside %s. A seal needs both, so neither half alone can forge one.\n", seal.PrivKeyFile)
		}
	}
	return nil
}

func sealCmd(args []string) error {
	fs := flag.NewFlagSet("seal", flag.ExitOnError)
	key := fs.String("key", seal.PrivKeyFile, "private key file")
	out := fs.String("out", "qvault-proofs", "folder for proof files")
	trust := fs.String("trust", "", "folder of trusted root certificates for PDF signatures (e.g. CCA India roots)")
	py := fs.String("python", envOr("QVAULT_PYTHON", "python"), "Python with pyHanko installed")
	noPDF := fs.Bool("no-pdf-check", false, "seal PDFs without checking their signatures")
	tsaURL := fs.String("tsa", "", "RFC 3161 Time-Stamp Authority URL for a trusted seal date (only a hash is sent)")
	tsaRoots := fs.String("tsa-roots", "", "folder of trusted timestamp-authority root certificates (default: system trust store)")
	chain := fs.String("chain", "", "chain log linking every batch (default: qvault.chain next to the key)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("seal needs exactly one folder")
	}
	if *chain == "" {
		*chain = filepath.Join(filepath.Dir(*key), chainFile)
	}
	for _, f := range []string{*key, *chain} {
		if inside(f, fs.Arg(0)) {
			return fmt.Errorf("%s is inside the folder being sealed; keep keys and the chain outside it", f)
		}
	}
	k, err := loadSealPrivate(*key)
	if err != nil {
		return err
	}
	opts := seal.Options{ChainFile: *chain}
	if !*noPDF {
		opts.PDF = pdfcheck.Checker{Python: *py, TrustDir: *trust}
	}
	if *tsaURL == "" {
		return fmt.Errorf("seal needs -tsa <url> (a trusted timestamp is part of every RFC 4998 proof), e.g. -tsa http://timestamp.digicert.com")
	}
	roots, err := tsa.LoadRoots(*tsaRoots)
	if err != nil {
		return err
	}
	opts.TSA = tsa.Client{URL: *tsaURL, Roots: roots}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	res, err := seal.SealDir(ctx, k, fs.Arg(0), *out, opts)
	if err != nil {
		return err
	}
	for _, r := range res {
		if r.Validation != nil {
			fmt.Printf("  %s: %s\n", pdfcheck.Clean(r.File), r.Validation.Short())
		}
	}
	fmt.Printf("Sealed %d files. Proofs in %s. Batch added to chain %s\n", len(res), *out, *chain)
	return nil
}

const chainFile = "qvault.chain"

func verifyChain(args []string) error {
	fs := flag.NewFlagSet("verify-chain", flag.ExitOnError)
	pubPath := fs.String("pub", seal.PubKeyFile, "sealer's public key file")
	tsaRoots := fs.String("tsa-roots", "", "folder of trusted timestamp-authority root certificates (default: system trust store)")
	chain := fs.String("chain", chainFile, "chain log to check")
	anchors := fs.String("anchors", "", "public-log receipts (default: .anchors next to the chain)")
	requireLog := fs.Bool("require-public-log", false, "fail if the chain head has no public-log receipt")
	fs.Parse(args)
	if *anchors == "" {
		*anchors = anchorsFor(*chain)
	}
	pub, err := seal.LoadPublicKey(*pubPath)
	if err != nil {
		return err
	}
	roots, err := tsa.LoadRoots(*tsaRoots)
	if err != nil {
		return err
	}
	rep, err := seal.VerifyChain(pub, *chain, roots)
	if err != nil {
		failExit("CHAIN BROKEN:", err)
	}
	fmt.Printf("CHAIN OK: %d batches, all linked and signed (%d with trusted timestamps)\n", rep.Seals, rep.Timestamps)
	fmt.Printf("Chain head: %x\n", rep.Head)
	if _, err := os.Stat(*anchors); err != nil {
		fmt.Println("WARNING: no public-log receipts found, so this chain is not publicly fixed (run: qvault publish)")
		if *requireLog {
			return fmt.Errorf("chain is not fully published in the public log (-require-public-log)")
		}
		return nil
	}
	ar, err := seal.VerifyAnchors(*chain, *anchors, rekor.PublicKey())
	if err != nil {
		failExit("CHAIN BROKEN:", err)
	}
	fmt.Printf("Public log: OK, %d receipts; batches #0-#%d were fixed in the public log by %s\n",
		ar.Anchors, ar.LastSeq, ar.LastTime.Format(time.RFC3339))
	if uint64(rep.Seals-1) > ar.LastSeq {
		fmt.Printf("WARNING: batches after #%d are not published yet (run: qvault publish)\n", ar.LastSeq)
		if *requireLog {
			return fmt.Errorf("chain is not fully published in the public log (-require-public-log)")
		}
	}
	fmt.Println("Tip: keep a copy of the anchors file or chain head somewhere else (e.g. with an auditor).")
	return nil
}

// inside reports whether path is in (or is) folder dir.
func inside(path, dir string) bool {
	ap, err1 := filepath.Abs(path)
	ad, err2 := filepath.Abs(dir)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(ad, ap)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func anchorsFor(chain string) string {
	return strings.TrimSuffix(chain, filepath.Ext(chain)) + ".anchors"
}

func publish(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	chain := fs.String("chain", chainFile, "chain log whose head to publish")
	anchors := fs.String("anchors", "", "where to save the receipt (default: .anchors next to the chain)")
	logURL := fs.String("log", rekor.DefaultURL, "public transparency log (Rekor)")
	fs.Parse(args)
	if *anchors == "" {
		*anchors = anchorsFor(*chain)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	a, err := seal.PublishHead(ctx, *chain, *anchors, *logURL, rekor.Client{URL: *logURL})
	if err != nil {
		return err
	}
	fmt.Printf("Published chain head (batch #%d) to %s: log index %d. Receipt saved in %s\n",
		a.Seq, *logURL, a.Entry.LogIndex, *anchors)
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
	tsaRoots := fs.String("tsa-roots", "", "folder of trusted timestamp-authority root certificates (default: system trust store)")
	chain := fs.String("chain", chainFile, "seal chain to check the proof against")
	anchors := fs.String("anchors", "", "public-log receipts (default: .anchors next to the chain)")
	fs.Parse(args)
	if *anchors == "" {
		*anchors = anchorsFor(*chain)
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("verify needs <file> <proof>")
	}
	pub, err := seal.LoadPublicKey(*pubPath)
	if err != nil {
		return err
	}
	roots, err := tsa.LoadRoots(*tsaRoots)
	if err != nil {
		return err
	}
	p, ts, err := seal.VerifyFile(pub, fs.Arg(0), fs.Arg(1), roots)
	if err != nil {
		failExit("INVALID:", err)
	}
	fmt.Printf("VALID: file is unchanged since %s (trusted timestamp by %s); quantum-safe seal is genuine\n",
		ts.Time.Format(time.RFC3339), ts.TSA)
	fmt.Printf("Sealed as: %s\n", pdfcheck.Clean(p.File))
	fmt.Printf("Sealed by key %s (compare it with the ID the sealer gave you)\n", pub.KeyID())
	if n := len(p.Renewals); n > 0 {
		last := p.Stamps[n]
		fmt.Printf("Renewed %d time(s); latest renewal %s by %s\n", n, last.Time.Format(time.RFC3339), last.TSA)
	}
	fmt.Printf("Renew this proof before %s (when its newest timestamp's certificate expires)\n", p.RenewBy().Format("2006-01-02"))
	checkInChain(pub, roots, p, *chain, *anchors)
	if v := p.Validation; v != nil {
		fmt.Printf("PDF signatures when sealed (%s, %s): %s\n", v.Tool, v.CheckedAt, v.Short())
	}
	return nil
}

// checkInChain reports whether the proof's batch is in a valid chain and when
// the public log fixed it. A proof whose batch isn't in the chain is INVALID;
// with no chain file at hand the check is reported as skipped.
func checkInChain(pub *seal.PublicKey, roots *x509.CertPool, p *seal.Proof, chain, anchors string) {
	if _, err := os.Stat(chain); err != nil {
		fmt.Printf("Batch #%d (not checked against a chain: %s not found; use -chain)\n", p.Seal.Seq, chain)
		return
	}
	if _, err := seal.VerifyChain(pub, chain, roots); err != nil {
		failExit("INVALID: chain broken:", err)
	}
	if err := seal.ChainHas(chain, &p.Seal); err != nil {
		failExit("INVALID:", err)
	}
	if _, err := os.Stat(anchors); err != nil {
		fmt.Printf("Batch #%d is in the chain (no public-log receipts found)\n", p.Seal.Seq)
		return
	}
	ar, err := seal.VerifyAnchors(chain, anchors, rekor.PublicKey())
	if err != nil {
		failExit("INVALID: chain broken:", err)
	}
	if at, ok := ar.PublicSince(p.Seal.Seq); ok {
		fmt.Printf("Batch #%d is in the chain and was fixed in the public log by %s\n", p.Seal.Seq, at.Format(time.RFC3339))
	} else {
		fmt.Printf("Batch #%d is in the chain (not published to the public log yet)\n", p.Seal.Seq)
	}
}
