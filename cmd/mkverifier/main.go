// Command mkverifier builds dist/qvault-verifier.html: one self-contained page
// that verifies Q-Vault proofs offline in any modern browser. The Go verifier
// is compiled to WebAssembly, gzipped and inlined, so the page works from
// file://, can be emailed, and never uploads anything.
//
// Usage: go run ./cmd/mkverifier [-o dist/qvault-verifier.html]
package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed verifier.html
var page string

func main() {
	out := flag.String("o", "dist/qvault-verifier.html", "output file")
	flag.Parse()
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, "mkverifier:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	tmp, err := os.MkdirTemp("", "qvault-wasm")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	wasmPath := filepath.Join(tmp, "verify.wasm")
	build := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", wasmPath, "./cmd/verifywasm")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		return fmt.Errorf("build wasm: %w", err)
	}
	wasm, err := os.ReadFile(wasmPath)
	if err != nil {
		return err
	}

	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return fmt.Errorf("go env GOROOT: %w", err)
	}
	execJS, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		return fmt.Errorf("read wasm_exec.js: %w", err)
	}
	if bytes.Contains(bytes.ToLower(execJS), []byte("</script")) {
		return fmt.Errorf("wasm_exec.js contains </script>; cannot inline safely")
	}

	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if _, err := zw.Write(wasm); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}

	html := strings.Replace(page, "/*WASM_EXEC_JS*/", string(execJS), 1)
	html = strings.Replace(html, "__WASM_GZ_B64__", base64.StdEncoding.EncodeToString(gz.Bytes()), 1)

	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(out, []byte(html), 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%.1f MB; wasm %.1f MB, gzipped %.1f MB)\n", out,
		float64(len(html))/1e6, float64(len(wasm))/1e6, float64(gz.Len())/1e6)
	return nil
}
