package intake

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// sensitive document types hold salary, health, identity or bank details.
var sensitive = map[string]bool{
	"offer_letter": true, "appointment_letter": true, "payslip": true, "form16": true,
	"pf_nomination": true, "esop_grant": true, "medical_record": true, "bank_statement": true,
	"kyc_id": true,
}

// strongPersonal kinds make a document sensitive whatever its type. A
// mobile number or email alone does not (every letterhead has them).
var strongPersonal = map[Kind]bool{Aadhaar: true, PAN: true, UAN: true, Account: true, Passport: true}

// ShouldLock decides whether a document should be locked, and why.
// When unsure of the type, it protects: a needless lock costs little, a
// missed one can leak someone's salary or health record.
func ShouldLock(docType string, found []Finding) (bool, string) {
	for _, f := range found {
		if strongPersonal[f.Kind] {
			return true, "contains " + string(f.Kind)
		}
	}
	switch {
	case sensitive[docType]:
		return true, strings.ReplaceAll(docType, "_", " ") + " (sensitive type)"
	case docType == Unknown:
		return true, "type unclear: protected to be safe"
	}
	return false, "no personal data found"
}

// Result is what scanning one file found.
type Result struct {
	File       string    `json:"file"`
	Type       string    `json:"type"`
	Confidence float64   `json:"confidence"`
	Personal   []Finding `json:"personal,omitempty"`
	Lock       bool      `json:"lock"`
	Reason     string    `json:"reason"`
	Error      string    `json:"error,omitempty"`
}

// ErrUnreadable means the file's text can't be read locally yet (PDFs,
// images, old .doc files).
var ErrUnreadable = errors.New("can't read text from this file type yet")

// maxRead caps how much of a file is read for classification.
const maxRead = 8 << 20

// Scan classifies one file and finds its personal data.
func (m *Model) Scan(path, rel string) Result {
	text, err := Text(path)
	return m.Judge(rel, text, err)
}

// Judge classifies text read from rel (or the error reading it).
func (m *Model) Judge(rel, text string, err error) Result {
	r := Result{File: rel}
	if err == nil && strings.TrimSpace(text) == "" {
		err = errors.New("no text found (a scanned image?)")
	}
	if err != nil {
		// Unreadable files are protected: we can't tell what is inside.
		r.Type, r.Lock, r.Error = Unknown, true, err.Error()
		r.Reason = "can't read it: protected to be safe"
		return r
	}
	r.Type, r.Confidence = m.Classify(text)
	r.Personal = FindPersonal(text)
	r.Lock, r.Reason = ShouldLock(r.Type, r.Personal)
	return r
}

var tagRE = regexp.MustCompile(`<[^>]*>`)

// Text extracts plain text from a file: text formats directly, .docx from
// its XML. Nothing leaves the machine.
func Text(path string) (string, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".txt", ".md", ".csv", ".tsv", ".json", ".log", "":
		return readCapped(path, false)
	case ".html", ".htm", ".xml":
		return readCapped(path, true)
	case ".docx":
		return docxText(path)
	}
	return "", ErrUnreadable
}

func readCapped(path string, stripTags bool) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRead))
	if err != nil {
		return "", err
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return "", ErrUnreadable // binary data, not text
	}
	if stripTags {
		b = tagRE.ReplaceAll(b, []byte(" "))
	}
	return string(b), nil
}

// docxText reads word/document.xml from a .docx (a zip), one line per paragraph.
func docxText(path string) (string, error) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return "", err
	}
	defer z.Close()
	for _, f := range z.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, maxRead))
		if err != nil {
			return "", err
		}
		b = bytes.ReplaceAll(b, []byte("</w:p>"), []byte("\n"))
		return tagRE.ReplaceAllString(string(b), ""), nil
	}
	return "", errors.New("not a Word document (no word/document.xml)")
}
