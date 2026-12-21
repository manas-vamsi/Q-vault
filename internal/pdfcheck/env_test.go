package pdfcheck

import (
	"slices"
	"testing"
)

func TestWithoutSecrets(t *testing.T) {
	got := WithoutSecrets([]string{"PATH=/bin", "QVAULT_PASSPHRASE=x", "qvault_pkcs11_pin=1234", "QVAULT_PKCS11_MODULE=/lib.so"})
	if !slices.Equal(got, []string{"PATH=/bin", "QVAULT_PKCS11_MODULE=/lib.so"}) {
		t.Fatalf("got %q", got)
	}
}

func TestShortExplainsTrust(t *testing.T) {
	r := &Result{Signatures: []Signature{
		{Signer: "Common Name: GORAKHA NATH, Serial Number: X", Intact: true, Valid: true, TrustProblem: "OUT_OF_BOUNDS_NO_POE"},
		{Signer: "B", Intact: true, Valid: true, TrustProblem: "NO_CERTIFICATE_CHAIN_FOUND"},
		{Signer: "C", Intact: true, Valid: true, Revoked: true},
		{Signer: "D", Intact: true, Valid: true, Trusted: true},
		{Signer: "E"},
	}}
	want := "GORAKHA NATH: valid, NOT trusted (signer's certificate has expired and the PDF has no timestamp proving when it was signed); " +
		"B: valid, NOT trusted (signer's CA not in trust list); C: valid, NOT trusted (signer's certificate was revoked); " +
		"D: valid, trusted; E: BROKEN"
	if got := r.Short(); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
