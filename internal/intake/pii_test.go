package intake

import (
	"strings"
	"testing"
)

// verhoeffDigit computes the check digit for a number without one.
func verhoeffDigit(num string) byte {
	var c byte
	for i := 0; i < len(num); i++ {
		c = vD[c][vP[(i+1)%8][num[len(num)-1-i]-'0']]
	}
	inv := [10]byte{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
	return '0' + inv[c]
}

func TestVerhoeff(t *testing.T) {
	// Published example: 236 -> check digit 3.
	if d := verhoeffDigit("236"); d != '3' {
		t.Fatalf("check digit of 236 = %c, want 3", d)
	}
	n := "23456789012"
	full := n + string(verhoeffDigit(n))
	if !verhoeffValid(full) {
		t.Fatalf("%s should be valid", full)
	}
	for i := range full { // every single-digit typo is caught
		for d := byte('0'); d <= '9'; d++ {
			if d == full[i] {
				continue
			}
			b := []byte(full)
			b[i] = d
			if verhoeffValid(string(b)) {
				t.Fatalf("typo %s passed the checksum", b)
			}
		}
	}
}

func TestFindPersonal(t *testing.T) {
	base := "49871234567"
	aadhaar := base + string(verhoeffDigit(base))
	spaced := aadhaar[:4] + " " + aadhaar[4:8] + " " + aadhaar[8:]
	text := strings.Join([]string{
		"Employee: Ravi Kumar, Aadhaar " + spaced + " (again: " + aadhaar + ")",
		"PAN: ABCPK1234F   UAN: 100234567891",
		"Salary credited to A/c No. 50100234567812, IFSC HDFC0001234",
		"Passport No: K1234567. Mobile +91 98765 43210, ravi.kumar@example.com",
		"Not personal: invoice 4987 1234 5670, PIN code 560001, ABCDE12345, year 2026",
	}, "\n")
	got := map[Kind][]string{}
	for _, f := range FindPersonal(text) {
		got[f.Kind] = append(got[f.Kind], f.Masked)
		if strings.Contains(text, f.Masked) && f.Kind != IFSC {
			t.Errorf("%s shown unmasked: %s", f.Kind, f.Masked)
		}
	}
	want := map[Kind]string{
		Aadhaar: "XXXX XXXX " + aadhaar[8:], PAN: "XXXXX1234X", UAN: "XXXX7891",
		Account: "XXXX7812", IFSC: "HDFC0001234", Passport: "XXXXX567",
		Mobile: "XXXXXX3210", Email: "r***@example.com",
	}
	for k, w := range want {
		if len(got[k]) != 1 || got[k][0] != w {
			t.Errorf("%s: got %q, want [%q]", k, got[k], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected kinds: %v", got)
	}
	if s := Summary(FindPersonal(text)); !strings.Contains(s, "Aadhaar x1") {
		t.Errorf("summary %q", s)
	}
}
