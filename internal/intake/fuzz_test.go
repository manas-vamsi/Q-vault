package intake

import (
	"strings"
	"testing"
	"unicode"
)

// FuzzFindPersonal: any text, however odd, must not crash the rules, and a
// finding must never show more than four digits of the number it found
// (IFSC codes, public branch codes, and email domains are shown in full).
func FuzzFindPersonal(f *testing.F) {
	f.Add("Aadhaar 4987 1234 5679, PAN ABCPK1234F, UAN 100123456789")
	f.Add("A/c 50100234567812 IFSC HDFC0001234 mobile +91 98765 43210 ravi@example.com")
	f.Add("Passport no: K1234567")
	m, err := Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, fd := range FindPersonal(text) {
			shown := fd.Masked
			switch fd.Kind {
			case IFSC:
				continue
			case Email:
				shown, _, _ = strings.Cut(shown, "@") // the domain is shown on purpose
			}
			digits := strings.Count(strings.Map(func(r rune) rune {
				if unicode.IsDigit(r) {
					return 'd'
				}
				return -1
			}, shown), "d")
			if digits > 4 {
				t.Fatalf("%s shown with %d digits: %q", fd.Kind, digits, fd.Masked)
			}
		}
		m.Classify(text)
	})
}
