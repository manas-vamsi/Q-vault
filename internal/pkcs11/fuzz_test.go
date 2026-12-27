package pkcs11

import (
	"strings"
	"testing"
)

// FuzzParseURI: a hostile key address must be refused cleanly, and an
// accepted one never smuggles in a module path or PIN.
func FuzzParseURI(f *testing.F) {
	f.Add("pkcs11:token=qvault-ci;object=seal-mldsa")
	f.Add("pkcs11:token=a%20b;id=%01%02;object=x")
	f.Add("pkcs11:token=t;object=o?pin-value=1234")
	f.Fuzz(func(t *testing.T, s string) {
		if _, err := ParseURI(s); err == nil && strings.ContainsAny(s, "?#") {
			t.Fatalf("accepted a URI with a query or fragment: %q", s)
		}
	})
}
