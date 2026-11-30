//go:build js && wasm

// Command verifywasm exposes seal.Verify to the browser verifier page, so the
// page runs the exact same verification code as the CLI.
package main

import (
	"crypto/sha512"
	"encoding/json"
	"errors"
	"strings"
	"syscall/js"

	"github.com/manas-vamsi/Q-vault/seal"
)

func main() {
	// qvaultVerify(docBytes: Uint8Array, evidenceText: string, pubKeyText: string)
	//   -> {ok: bool, error?: string, sealedAt, keyId, algs, document}
	js.Global().Set("qvaultVerify", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 3 {
			return fail(errors.New("internal: qvaultVerify needs 3 arguments"))
		}
		// ponytail: the whole file is copied into wasm memory; stream or use
		// WebCrypto hashing if very large (>~500 MB) documents need verifying.
		doc := make([]byte, args[0].Get("length").Int())
		js.CopyBytesToGo(doc, args[0])
		return verify(doc, args[1].String(), args[2].String())
	}))
	select {} // keep the Go runtime alive for later calls
}

func verify(doc []byte, evidenceText, pubText string) map[string]any {
	k, err := seal.ParsePublic([]byte(pubText))
	if err != nil {
		return fail(err)
	}
	var ev seal.Evidence
	if err := json.Unmarshal([]byte(evidenceText), &ev); err != nil {
		return fail(errors.New("not a Q-Vault proof file"))
	}
	h := sha512.Sum384(doc)
	st, err := seal.Verify(k, h[:], &ev)
	if err != nil {
		return fail(err)
	}
	return map[string]any{
		"ok":       true,
		"sealedAt": st.SealedAt,
		"keyId":    st.KeyID,
		"algs":     strings.Join(st.SigAlgs, " + "),
		"document": ev.Document,
	}
}

func fail(err error) map[string]any {
	return map[string]any{"ok": false, "error": err.Error()}
}
