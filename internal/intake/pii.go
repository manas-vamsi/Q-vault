// Package intake reads documents locally and says what they are and what
// personal data they hold, so Q-Vault can seal everything and lock what is
// sensitive. Nothing leaves the machine. Personal data is detected by exact
// rules (formats and checksums); the document type comes from a small text
// classifier trained on example documents (see classify.go).
package intake

import (
	"regexp"
	"sort"
	"strings"
)

// Kind is a kind of personal data.
type Kind string

const (
	Aadhaar  Kind = "Aadhaar"
	PAN      Kind = "PAN"
	UAN      Kind = "UAN"
	Account  Kind = "bank account"
	IFSC     Kind = "IFSC"
	Passport Kind = "passport"
	Mobile   Kind = "mobile"
	Email    Kind = "email"
)

// Finding is one piece of personal data, masked so reports never repeat it.
type Finding struct {
	Kind   Kind   `json:"kind"`
	Masked string `json:"masked"`
}

var (
	aadhaarRE  = regexp.MustCompile(`\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`)
	panRE      = regexp.MustCompile(`\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b`)
	ifscRE     = regexp.MustCompile(`\b[A-Z]{4}0[A-Z0-9]{6}\b`)
	uanRE      = regexp.MustCompile(`(?i)\bUAN\b[^0-9\n]{0,20}(\d{12})\b`)
	accountRE  = regexp.MustCompile(`(?i)\b(?:a/c|acct|account)\b[^0-9\n]{0,20}(\d{9,18})\b`)
	passportRE = regexp.MustCompile(`(?i)\bpassport\b(?:\s*(?:no\.?|number|#))?\s*[:-]?\s*([A-Z][0-9]{7})\b`)
	mobileRE   = regexp.MustCompile(`(?:\+91[ -]?|\b)([6-9]\d{4}[ -]?\d{5})\b`)
	emailRE    = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
)

// FindPersonal lists the personal data in text, each value once.
func FindPersonal(text string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(k Kind, value, masked string) {
		if !seen[string(k)+value] {
			seen[string(k)+value] = true
			out = append(out, Finding{k, masked})
		}
	}
	aadhaar := map[string]bool{}
	for _, m := range aadhaarRE.FindAllString(text, -1) {
		d := digits(m)
		if verhoeffValid(d) {
			aadhaar[d] = true
			add(Aadhaar, d, "XXXX XXXX "+d[8:])
		}
	}
	for _, m := range panRE.FindAllString(text, -1) {
		add(PAN, m, "XXXXX"+m[5:9]+"X")
	}
	for _, m := range ifscRE.FindAllString(text, -1) {
		add(IFSC, m, m) // a bank branch code, not secret on its own
	}
	for _, re := range []struct {
		re   *regexp.Regexp
		kind Kind
	}{{uanRE, UAN}, {accountRE, Account}} {
		for _, m := range re.re.FindAllStringSubmatch(text, -1) {
			if !aadhaar[m[1]] {
				add(re.kind, m[1], "XXXX"+m[1][len(m[1])-4:])
			}
		}
	}
	for _, m := range passportRE.FindAllStringSubmatch(text, -1) {
		add(Passport, strings.ToUpper(m[1]), "XXXXX"+m[1][5:])
	}
	for _, m := range mobileRE.FindAllStringSubmatch(text, -1) {
		d := digits(m[1])
		add(Mobile, d, "XXXXXX"+d[6:])
	}
	for _, m := range emailRE.FindAllString(text, -1) {
		user, domain, _ := strings.Cut(m, "@")
		add(Email, strings.ToLower(m), user[:1]+"***@"+domain)
	}
	return out
}

// Summary counts findings by kind, e.g. "Aadhaar x2, PAN x1".
func Summary(f []Finding) string {
	n := map[Kind]int{}
	for _, x := range f {
		n[x.Kind]++
	}
	var parts []string
	for k, c := range n {
		parts = append(parts, string(k)+" x"+itoa(c))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

func digits(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// Verhoeff checksum tables (the check digit scheme Aadhaar numbers use).
var (
	vD = [10][10]byte{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6}, {3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4}, {9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	vP = [8][10]byte{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2}, {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

func verhoeffValid(num string) bool {
	if len(num) != 12 {
		return false
	}
	var c byte
	for i := 0; i < len(num); i++ {
		c = vD[c][vP[i%8][num[len(num)-1-i]-'0']]
	}
	return c == 0
}
