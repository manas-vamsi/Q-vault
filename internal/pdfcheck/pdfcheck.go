// Package pdfcheck validates existing PDF signatures by running the embedded
// pyHanko helper (validate.py). The binary carries the script; only Python
// with pyHanko installed is needed at runtime.
package pdfcheck

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

//go:embed validate.py
var script []byte

// Signature is what pyHanko found about one signature in a PDF.
type Signature struct {
	Field        string `json:"field"`
	Signer       string `json:"signer,omitempty"`
	SigningTime  string `json:"signing_time,omitempty"` // as claimed by the signer
	Intact       bool   `json:"intact"`                 // signed bytes unchanged
	Valid        bool   `json:"valid"`                  // cryptographically valid
	Trusted      bool   `json:"trusted"`                // chains to a given trust root
	Revoked      bool   `json:"revoked,omitempty"`
	TrustProblem string `json:"trust_problem,omitempty"` // pyHanko's AdES reason when not trusted
	Coverage     string `json:"coverage,omitempty"`
	Modification string `json:"modification,omitempty"`
	Digest       string `json:"digest,omitempty"`
	Summary      string `json:"summary,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Result is the validation evidence for one PDF, sealed together with it.
type Result struct {
	Tool       string      `json:"tool"`
	CheckedAt  string      `json:"checked_at"`
	Signatures []Signature `json:"signatures"`
	Error      string      `json:"error,omitempty"`
}

// Checker runs the helper. Python is the interpreter with pyHanko installed;
// TrustDir (optional) holds root certificates (.pem/.cer/.crt/.der).
type Checker struct {
	Python   string
	TrustDir string
}

const (
	batchTimeout   = 30 * time.Second // plus perFileBudget per PDF
	perFileBudget  = 5 * time.Second
	perFileTimeout = 60 * time.Second // when re-checking one PDF alone
	maxStdout      = 64 << 20
	maxStderr      = 64 << 10
)

// Check validates all given PDFs, keyed by input path. It first checks them
// in one helper run; if that run crashes or times out (e.g. one hostile PDF),
// each PDF is re-checked alone so a bad file only affects its own result.
func (c Checker) Check(ctx context.Context, paths []string) (map[string]*Result, error) {
	trust, err := trustFiles(c.TrustDir)
	if err != nil {
		return nil, err
	}
	// A private (0700) directory: Python puts the script's folder first on
	// its import path, so a shared temp folder would let other users plant
	// modules. -I below also ignores PYTHONPATH and user site-packages.
	dir, err := os.MkdirTemp("", "qvault-pdfcheck-")
	if err != nil {
		return nil, fmt.Errorf("PDF helper dir: %w", err)
	}
	defer os.RemoveAll(dir)
	scriptPath := filepath.Join(dir, "validate.py")
	if err := os.WriteFile(scriptPath, script, 0o600); err != nil {
		return nil, fmt.Errorf("write PDF helper: %w", err)
	}

	out, batchErr := c.run(ctx, scriptPath, paths, trust, batchTimeout+time.Duration(len(paths))*perFileBudget)
	if batchErr == nil {
		return out, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	out = make(map[string]*Result, len(paths))
	failed := 0
	for _, p := range paths {
		r, err := c.run(ctx, scriptPath, []string{p}, trust, perFileTimeout)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			failed++
			out[p] = &Result{
				Tool: "pyHanko", CheckedAt: time.Now().UTC().Format(time.RFC3339),
				Signatures: []Signature{}, Error: "PDF check failed or timed out for this file",
			}
			continue
		}
		out[p] = r[p]
	}
	if failed == len(paths) {
		return nil, batchErr // nothing worked: an environment problem, not a bad PDF
	}
	return out, nil
}

// WithoutSecrets drops qvault's secret environment variables (key
// passphrase, HSM PIN), which Python helpers never need.
func WithoutSecrets(env []string) []string {
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if k := strings.ToUpper(k); k == "QVAULT_PASSPHRASE" || k == "QVAULT_PKCS11_PIN" {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// run executes the helper once with a timeout and bounded output.
func (c Checker) run(ctx context.Context, scriptPath string, paths, trust []string, timeout time.Duration) (map[string]*Result, error) {
	req, err := json.Marshal(map[string][]string{"files": paths, "trust": trust})
	if err != nil {
		return nil, fmt.Errorf("encode PDF check request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Python, "-I", scriptPath)
	cmd.Stdin = bytes.NewReader(req)
	cmd.Env = WithoutSecrets(os.Environ())
	cmd.WaitDelay = 5 * time.Second
	stdout, stderr := &capped{max: maxStdout}, &capped{max: maxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("PDF signature check failed (is pyHanko installed for %q?): %w\n%s",
			c.Python, err, strings.TrimSpace(stderr.String()))
	}
	var out map[string]*Result
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return nil, fmt.Errorf("parse PDF check output: %w", err)
	}
	for _, p := range paths {
		if out[p] == nil {
			return nil, fmt.Errorf("PDF check returned no result for %s", p)
		}
	}
	return out, nil
}

// capped is a buffer that fails once more than max bytes are written.
type capped struct {
	bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > c.max {
		return 0, errors.New("PDF helper output too large")
	}
	return c.Buffer.Write(p)
}

func trustFiles(dir string) ([]string, error) {
	if dir == "" {
		return []string{}, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read trust folder: %w", err)
	}
	var files []string
	for _, e := range entries {
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".pem", ".cer", ".crt", ".der":
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no certificates (.pem/.cer/.crt/.der) in %s", dir)
	}
	return files, nil
}

// Short is a one-line human summary of a result.
func (r *Result) Short() string {
	if r.Error != "" {
		return Clean(r.Error)
	}
	if len(r.Signatures) == 0 {
		return "no signatures"
	}
	parts := make([]string, len(r.Signatures))
	for i, s := range r.Signatures {
		state := "BROKEN"
		switch {
		case s.Intact && s.Valid && s.Trusted && !s.Revoked:
			state = "valid, trusted"
		case s.Intact && s.Valid:
			state = "valid, NOT trusted (" + trustReason(s) + ")"
		}
		who := s.Signer
		if cn, ok := strings.CutPrefix(who, "Common Name: "); ok {
			who, _, _ = strings.Cut(cn, ",") // the full subject is in the proof
		}
		if who == "" {
			who = s.Field
		}
		parts[i] = fmt.Sprintf("%s: %s", Clean(who), state)
	}
	return strings.Join(parts, "; ")
}

// trustReason explains in plain words why a sound signature isn't trusted.
func trustReason(s Signature) string {
	switch {
	case s.Revoked || strings.HasPrefix(s.TrustProblem, "REVOKED"):
		return "signer's certificate was revoked"
	case s.TrustProblem == "OUT_OF_BOUNDS_NO_POE" || s.TrustProblem == "EXPIRED":
		return "signer's certificate has expired and the PDF has no timestamp proving when it was signed"
	case s.TrustProblem == "NOT_YET_VALID":
		return "signer's certificate is not valid yet"
	case s.TrustProblem == "NO_CERTIFICATE_CHAIN_FOUND" || s.TrustProblem == "":
		return "signer's CA not in trust list"
	}
	return "certificate check: " + Clean(s.TrustProblem)
}

// Clean makes untrusted text (from PDFs or proof files) safe to print: control
// characters, which could fake extra output lines or terminal escapes, become '?'.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}
