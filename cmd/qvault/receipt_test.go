package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// TestReceiptFlow: a signed receipt is the receiver sealing what they opened
// with their own key. The sender can then prove "Ravi held exactly this
// letter on date X" with nothing but Ravi's qvault.pub.
func TestReceiptFlow(t *testing.T) {
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	write(t, filepath.Join(dir, "hr", "offer.txt"), "offer letter: Ravi Kumar, salary 85,000")
	write(t, filepath.Join(dir, "hr-edited", "offer.txt"), "offer letter: Ravi Kumar, salary 58,000")
	hrPub, raviPub := filepath.Join("hrseal", "qvault.pub"), filepath.Join("raviseal", "qvault.pub")

	ok(t, dir, "keep secret", "keygen", "-dir", mkdir(t, dir, "hrseal"))
	ok(t, dir, "Key ID", "lock-keygen", "-dir", mkdir(t, dir, "ravilock"))
	raviID := keyID(t, ok(t, dir, "keep secret", "keygen", "-dir", mkdir(t, dir, "raviseal")))

	// HR locks and signs the letter; Ravi opens it and checks HR's signature.
	ok(t, dir, "Locked 1 files", "lock", "-to", filepath.Join("ravilock", "lock.pub"),
		"-sign", filepath.Join("hrseal", "qvault.key"), "-out", "locked", "hr")
	ok(t, dir, "(verified)", "unlock", "-key", filepath.Join("ravilock", "lock.key"), "-author", hrPub, "-out", "opened", "locked")

	// Ravi's receipt: he seals what he opened with his own key and sends HR the proof.
	ok(t, dir, "Sealed 1 files", "seal", "-key", filepath.Join("raviseal", "qvault.key"), "-no-pdf-check",
		"-tsa", srv.URL, "-tsa-roots", "tsa-roots", "-out", "receipts", "opened")
	m, _ := filepath.Glob(filepath.Join(dir, "receipts", "offer.txt.*.ers"))
	if len(m) != 1 {
		t.Fatalf("want one receipt, got %v", m)
	}
	verify := func(pub, file string) []string {
		return []string{"verify", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", filepath.Join("raviseal", "qvault.chain"), file, m[0]}
	}

	// HR checks the receipt against its own original, with Ravi's public key.
	out := ok(t, dir, "VALID", verify(raviPub, filepath.Join("hr", "offer.txt"))...)
	if !strings.Contains(out, "Sealed by key "+raviID) {
		t.Fatalf("receipt does not show Ravi's key ID %s:\n%s", raviID, out)
	}
	t.Run("a receipt does not cover a different letter", func(t *testing.T) {
		fails(t, dir, "INVALID", verify(raviPub, filepath.Join("hr-edited", "offer.txt"))...)
	})
	t.Run("a receipt checks only under the receiver's key", func(t *testing.T) {
		fails(t, dir, "INVALID", verify(hrPub, filepath.Join("hr", "offer.txt"))...)
	})
}
