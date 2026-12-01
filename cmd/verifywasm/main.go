//go:build js && wasm

// Command verifywasm exposes seal.VerifyEvidence to the browser verifier
// page, so the page runs the exact same verification code as the CLI.
package main

import (
	"crypto/sha512"
	_ "embed"
	"errors"
	"syscall/js"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/seal"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
)

// defaultRoots trusts DigiCert's timestamp service when the user gives no
// roots. Source: https://cacerts.digicert.com/DigiCertTrustedRootG4.crt,
// SHA-256 552F7BDC...0AC89988 (matches DigiCert's published fingerprint).
//
//go:embed digicert-trusted-root-g4.pem
var defaultRoots []byte

func main() {
	// qvaultVerify(doc: Uint8Array, proof: Uint8Array, pubKeyText: string, rootsText: string)
	//   -> {ok, error?, sealedAt, tsa, document, batch, pdf, keyId}
	js.Global().Set("qvaultVerify", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 4 {
			return fail(errors.New("internal: qvaultVerify needs 4 arguments"))
		}
		// ponytail: the whole file is copied into wasm memory; stream or use
		// WebCrypto hashing if very large (>~500 MB) documents need verifying.
		return verify(bytesOf(args[0]), bytesOf(args[1]), args[2].String(), args[3].String())
	}))
	select {} // keep the Go runtime alive for later calls
}

func bytesOf(v js.Value) []byte {
	b := make([]byte, v.Get("length").Int())
	js.CopyBytesToGo(b, v)
	return b
}

func verify(doc, proof []byte, pubText, rootsText string) map[string]any {
	k, err := seal.ParsePublicKey([]byte(pubText))
	if err != nil {
		return fail(err)
	}
	rootsPEM := defaultRoots
	if rootsText != "" {
		rootsPEM = []byte(rootsText)
	}
	roots, err := tsa.ParseRoots(rootsPEM)
	if err != nil {
		return fail(errors.New("timestamp authority roots: " + err.Error()))
	}
	h := sha512.Sum384(doc)
	p, ts, err := seal.VerifyEvidence(k, h[:], proof, roots)
	if err != nil {
		return fail(err)
	}
	pdf := ""
	if p.Validation != nil {
		pdf = p.Validation.Short()
	}
	return map[string]any{
		"ok":       true,
		"sealedAt": ts.Time.Format(time.RFC3339),
		"tsa":      pdfcheck.Clean(ts.TSA),
		"document": pdfcheck.Clean(p.File),
		"batch":    int(p.Seal.Seq),
		"pdf":      pdf,
		"renewals": len(p.Renewals),
		"renewBy":  p.RenewBy().Format(time.RFC3339),
		"keyId":    k.KeyID(),
	}
}

func fail(err error) map[string]any {
	return map[string]any{"ok": false, "error": pdfcheck.Clean(err.Error())}
}
