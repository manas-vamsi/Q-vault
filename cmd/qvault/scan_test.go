package main

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/intake"
)

// writeDocx makes a minimal Word file with one paragraph per line.
func writeDocx(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z := zip.NewWriter(f)
	w, _ := z.Create("word/document.xml")
	body := ""
	for _, l := range lines {
		body += "<w:p><w:r><w:t>" + l + "</w:t></w:r></w:p>"
	}
	w.Write([]byte(`<?xml version="1.0"?><w:document><w:body>` + body + `</w:body></w:document>`))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	hr := filepath.Join(dir, "hr")
	write(t, filepath.Join(hr, "payroll", "ravi-march.txt"), `Acme Infotech Pvt Ltd
Salary slip for the month of March 2026
Employee name: Ravi Kumar   Employee ID: AC10234
Earnings: Basic 45,000  HRA 18,000  Special allowance 12,000
Deductions: Provident fund 5,400  Professional tax 200  TDS 4,100
Net pay 65,300 credited to bank account 50100234567812`)
	write(t, filepath.Join(hr, "notices", "cafeteria.txt"), `Reminder: the annual sports day will be held on Friday at the city stadium.
Register your team with the events committee by Wednesday. Snacks and water will be provided.
Bring comfortable shoes and your team jersey.`)
	write(t, filepath.Join(hr, "kyc", "ravi-pan.txt"), "Copy of PAN card submitted: ABCPK1234F, name Ravi Kumar")
	writeDocx(t, filepath.Join(hr, "offers", "priya-offer.docx"),
		"Dear Priya Sharma,",
		"We are pleased to offer you the position of Data Scientist at our Hyderabad office.",
		"Your annual cost to company (CTC) will be Rs 18,00,000 per annum.",
		"Please confirm your acceptance of this offer by signing and returning a copy.",
		"Your expected date of joining is 1 April 2026.")
	write(t, filepath.Join(hr, "scans", "deed.pdf"), "%PDF-1.7 binary")

	// JSON output: the machine-readable contract.
	out, code := runEnv(t, dir, nil, "scan", "-json", "hr")
	if code != 0 {
		t.Fatalf("scan failed:\n%s", out)
	}
	var res []intake.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, out)
	}
	got := map[string]intake.Result{}
	for _, r := range res {
		got[r.File] = r
	}
	for file, want := range map[string]struct {
		typ  string
		lock bool
	}{
		"payroll/ravi-march.txt":  {"payslip", true},
		"notices/cafeteria.txt":   {"other", false},
		"offers/priya-offer.docx": {"offer_letter", true},
		"kyc/ravi-pan.txt":        {"", true}, // locked for its PAN, whatever the type
		"scans/deed.pdf":          {intake.Unknown, true},
	} {
		r, ok := got[file]
		if !ok {
			t.Fatalf("%s missing from %v", file, res)
		}
		if (want.typ != "" && r.Type != want.typ) || r.Lock != want.lock {
			t.Errorf("%s: type %s lock %v (%s), want %s lock %v", file, r.Type, r.Lock, r.Reason, want.typ, want.lock)
		}
	}
	if strings.Contains(out, "ABCPK1234F") || strings.Contains(out, "50100234567812") {
		t.Fatalf("scan output repeats personal data:\n%s", out)
	}

	// -lock-to locks exactly the sensitive files, and they open again.
	if out, code := run(t, dir, "lock-keygen", "-no-passphrase", "-dir", mkdir(t, dir, "keys")); code != 0 {
		t.Fatal(out)
	}
	out, code = runEnv(t, dir, nil, "scan", "-lock-to", filepath.Join("keys", "lock.pub"), "-out", "locked", "hr")
	if code != 0 || !strings.Contains(out, "Locked the 4 sensitive files") {
		t.Fatalf("scan -lock-to:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "locked", "payroll", "ravi-march.txt.qvlock")); err != nil {
		t.Fatal("payslip not locked")
	}
	if _, err := os.Stat(filepath.Join(dir, "locked", "notices", "cafeteria.txt.qvlock")); err == nil {
		t.Fatal("a non-sensitive memo was locked")
	}
	if out, code := run(t, dir, "unlock", "-key", filepath.Join("keys", "lock.key"), "-out", "opened", "locked"); code != 0 {
		t.Fatal(out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "opened", "payroll", "ravi-march.txt"))
	if err != nil || !strings.Contains(string(b), "Net pay 65,300") {
		t.Fatalf("unlocked payslip: %q, %v", b, err)
	}
}
