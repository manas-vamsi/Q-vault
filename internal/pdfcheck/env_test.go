package pdfcheck

import (
	"slices"
	"testing"
)

func TestWithoutSecrets(t *testing.T) {
	got := withoutSecrets([]string{"PATH=/bin", "QVAULT_PASSPHRASE=x", "qvault_pkcs11_pin=1234", "QVAULT_PKCS11_MODULE=/lib.so"})
	if !slices.Equal(got, []string{"PATH=/bin", "QVAULT_PKCS11_MODULE=/lib.so"}) {
		t.Fatalf("got %q", got)
	}
}
