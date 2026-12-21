package intake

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
	"time"

	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
)

//go:embed pdftext.py
var pdfScript []byte

const (
	pdfBaseTimeout = 30 * time.Second
	pdfPerFile     = 3 * time.Second
)

// PDFText is one PDF's extracted text, or why it couldn't be read.
type PDFText struct {
	Text  string `json:"text"`
	Error string `json:"error"`
}

// PDFTexts extracts the text of many PDFs in one run of the embedded
// pypdf helper, keyed by path. Like the PDF signature checker it runs in a
// private folder with python -I, without qvault's secret environment
// variables, and with a time limit.
func PDFTexts(ctx context.Context, python string, paths []string) (map[string]PDFText, error) {
	if len(paths) == 0 {
		return map[string]PDFText{}, nil
	}
	dir, err := os.MkdirTemp("", "qvault-scan-")
	if err != nil {
		return nil, fmt.Errorf("PDF helper dir: %w", err)
	}
	defer os.RemoveAll(dir)
	script := filepath.Join(dir, "pdftext.py")
	if err := os.WriteFile(script, pdfScript, 0o600); err != nil {
		return nil, fmt.Errorf("write PDF helper: %w", err)
	}
	req, err := json.Marshal(map[string][]string{"files": paths})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, pdfBaseTimeout+time.Duration(len(paths))*pdfPerFile)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", script)
	cmd.Stdin = bytes.NewReader(req)
	cmd.Env = pdfcheck.WithoutSecrets(os.Environ())
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "No module named 'pypdf'") {
			return nil, fmt.Errorf("pypdf is not installed for %q (pip install pypdf)", python)
		}
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:] // last line of a Python traceback
		}
		return nil, fmt.Errorf("PDF text helper failed (%q): %w %s", python, err, msg)
	}
	var out map[string]PDFText
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return nil, fmt.Errorf("parse PDF text helper output: %w", err)
	}
	return out, nil
}
