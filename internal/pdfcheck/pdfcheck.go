// Package pdfcheck validates existing PDF signatures by running the embedded
// pyHanko helper (validate.py). The binary carries the script; only Python
// with pyHanko installed is needed at runtime.
package pdfcheck

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// Check validates all given PDFs in one helper run, keyed by input path.
func (c Checker) Check(ctx context.Context, paths []string) (map[string]*Result, error) {
	trust, err := trustFiles(c.TrustDir)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp("", "qvault-validate-*.py")
	if err != nil {
		return nil, fmt.Errorf("write PDF helper: %w", err)
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(script)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("write PDF helper: %w", err)
	}

	req, err := json.Marshal(map[string][]string{"files": paths, "trust": trust})
	if err != nil {
		return nil, fmt.Errorf("encode PDF check request: %w", err)
	}
	cmd := exec.CommandContext(ctx, c.Python, tmp.Name())
	cmd.Stdin = bytes.NewReader(req)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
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
		return r.Error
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
			state = "valid, NOT trusted (signer's CA not in trust list)"
		}
		who := s.Signer
		if who == "" {
			who = s.Field
		}
		parts[i] = fmt.Sprintf("%s: %s", who, state)
	}
	return strings.Join(parts, "; ")
}
