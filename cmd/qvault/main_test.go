package main

// End-to-end tests: build the real qvault binary and run it the way a user
// would, checking exit codes, messages and files on disk.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "qvault-e2e")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(dir, "qvault")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		panic("build qvault: " + err.Error() + "\n" + string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// run executes qvault in dir and returns its combined output and exit code.
func run(t *testing.T, dir string, args ...string) (string, int) {
	t.Helper()
	return runEnv(t, dir, []string{passphraseEnv + "=" + testPassphrase}, args...)
}

// testPassphrase protects every key the tests create.
const testPassphrase = "test passphrase, not secret"

// runEnv is run with extra environment variables (and none of the test
// passphrase unless given).
func runEnv(t *testing.T, dir string, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(withoutPassphrase(os.Environ()), env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run %v: %v", args, err)
	}
	return string(out), code
}

// ok runs qvault and fails the test unless it exits 0 and prints want.
func ok(t *testing.T, dir, want string, args ...string) string {
	t.Helper()
	out, code := run(t, dir, args...)
	if code != 0 || !strings.Contains(out, want) {
		t.Fatalf("qvault %v: exit %d, want %q in:\n%s", args, code, want, out)
	}
	return out
}

// fails runs qvault and fails the test unless it exits non-zero and prints want.
func fails(t *testing.T, dir, want string, args ...string) {
	t.Helper()
	out, code := run(t, dir, args...)
	if code == 0 || !strings.Contains(out, want) {
		t.Fatalf("qvault %v: exit %d, want failure with %q in:\n%s", args, code, want, out)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func proofOf(t *testing.T, dir, rel string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "qvault-proofs", filepath.FromSlash(rel)+".*.ers"))
	if len(m) != 1 {
		t.Fatalf("want one proof for %s, got %v", rel, m)
	}
	return m[0]
}

// keyID returns the key ID that keygen printed.
func keyID(t *testing.T, out string) string {
	t.Helper()
	m := regexp.MustCompile(`Key ID ([0-9a-f]{32})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no key ID in:\n%s", out)
	}
	return m[1]
}

func TestSealVerifyFlow(t *testing.T) {
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	write(t, filepath.Join(dir, "docs", "deed.txt"), "sale deed, plot 42")
	write(t, filepath.Join(dir, "docs", "hr", "offer.txt"), "offer letter")
	key, pub := filepath.Join("keys", "qvault.key"), filepath.Join("keys", "qvault.pub")
	os.Mkdir(filepath.Join(dir, "keys"), 0o755)
	seal := []string{"seal", "-key", key, "-no-pdf-check", "-tsa", srv.URL, "-tsa-roots", "tsa-roots", "docs"}
	verify := func(file string) []string {
		return []string{"verify", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", filepath.Join("keys", "qvault.chain"), file, proofOf(t, dir, filepath.Base(file))}
	}

	id := keyID(t, ok(t, dir, "keep secret", "keygen", "-dir", "keys"))
	fails(t, dir, "already exists", "keygen", "-dir", "keys")
	fails(t, dir, "needs -tsa", "seal", "-key", key, "-no-pdf-check", "docs")
	fails(t, dir, "inside the folder being sealed", "seal", "-key", key, "-no-pdf-check", "-tsa", srv.URL, ".")

	ok(t, dir, "Sealed 2 files", seal...)
	out := ok(t, dir, "VALID", verify(filepath.Join("docs", "deed.txt"))...)
	for _, want := range []string{"Sealed as: deed.txt", "Sealed by key " + id, "Batch #0 is in the chain"} {
		if !strings.Contains(out, want) {
			t.Fatalf("verify output lacks %q:\n%s", want, out)
		}
	}

	ok(t, dir, "Sealed 2 files", seal...) // second batch, chained to the first
	ok(t, dir, "CHAIN OK: 2 batches", "verify-chain", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", filepath.Join("keys", "qvault.chain"))
	fails(t, dir, "no public-log receipts", "verify-chain", "-pub", pub, "-tsa-roots", "tsa-roots",
		"-chain", filepath.Join("keys", "qvault.chain"), "-require-public-log")

	t.Run("edited document is INVALID", func(t *testing.T) {
		write(t, filepath.Join(dir, "docs", "deed.txt"), "sale deed, plot 43")
		m, _ := filepath.Glob(filepath.Join(dir, "qvault-proofs", "deed.txt.*.ers"))
		fails(t, dir, "INVALID", "verify", "-pub", pub, "-tsa-roots", "tsa-roots", filepath.Join("docs", "deed.txt"), m[0])
	})

	t.Run("untrusted timestamp authority is INVALID", func(t *testing.T) {
		other := tsatest.New(t)
		write(t, filepath.Join(dir, "other-roots", "root.pem"), string(other.RootPEM))
		m, _ := filepath.Glob(filepath.Join(dir, "qvault-proofs", "hr", "offer.txt.*.ers"))
		fails(t, dir, "INVALID", "verify", "-pub", pub, "-tsa-roots", "other-roots", filepath.Join("docs", "hr", "offer.txt"), m[0])
	})

	t.Run("cut chain is caught by verify-chain", func(t *testing.T) {
		chain := filepath.Join(dir, "keys", "qvault.chain")
		b, _ := os.ReadFile(chain)
		lines := bytes.SplitAfter(b, []byte("\n"))
		write(t, filepath.Join(dir, "cut.chain"), string(lines[1]))
		fails(t, dir, "CHAIN BROKEN", "verify-chain", "-pub", pub, "-tsa-roots", "tsa-roots", "-chain", "cut.chain")
	})
}

func TestLockFlow(t *testing.T) {
	dir := t.TempDir()
	secret := "Ravi Kumar | Aadhaar 1234 5678 9012 | salary 85,000"
	write(t, filepath.Join(dir, "hr", "payroll", "ravi.txt"), secret)
	write(t, filepath.Join(dir, "hr", "payroll", "empty.txt"), "")
	for _, who := range []string{"hr", "auditor", "outsider"} {
		ok(t, dir, "Key ID", "lock-keygen", "-dir", mkdir(t, dir, filepath.Join("keys", who)))
	}
	k := func(who, f string) string { return filepath.Join("keys", who, f) }
	locked := filepath.Join("qvault-locked", "payroll", "ravi.txt.qvlock")

	ok(t, dir, "Locked 2 files", "lock", "-to", k("hr", "lock.pub"), "hr")
	if b, _ := os.ReadFile(filepath.Join(dir, locked)); bytes.Contains(b, []byte("Aadhaar")) {
		t.Fatal("locked file contains the plaintext")
	}
	fails(t, dir, "already exists", "lock", "-to", k("hr", "lock.pub"), "hr")

	ok(t, dir, "Opened 2 files", "unlock", "-key", k("hr", "lock.key"), "-out", "opened", "qvault-locked")
	if b, _ := os.ReadFile(filepath.Join(dir, "opened", "payroll", "ravi.txt")); string(b) != secret {
		t.Fatalf("unlocked content = %q", b)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "opened", "payroll", "empty.txt")); err != nil || len(b) != 0 {
		t.Fatalf("empty file did not round-trip: %v", err)
	}
	fails(t, dir, "already exists", "unlock", "-key", k("hr", "lock.key"), "-out", "opened", "qvault-locked")

	fails(t, dir, "not shared with your key", "unlock", "-key", k("outsider", "lock.key"), "-out", "stolen", locked)
	if files := countFiles(t, filepath.Join(dir, "stolen")); files != 0 {
		t.Fatalf("outsider got %d files", files)
	}

	ok(t, dir, "Shared", "share", "-key", k("hr", "lock.key"), "-to", k("auditor", "lock.pub"), locked)
	fails(t, dir, "can already open", "share", "-key", k("hr", "lock.key"), "-to", k("auditor", "lock.pub"), locked)
	fails(t, dir, "not shared with your key", "share", "-key", k("outsider", "lock.key"), "-to", k("outsider", "lock.pub"), locked)
	ok(t, dir, "Opened 1 files", "unlock", "-key", k("auditor", "lock.key"), "-out", "audit", locked)
	ok(t, dir, "Opened 1 files", "unlock", "-key", k("hr", "lock.key"), "-out", "hr-again", locked)

	t.Run("tampered locked file leaves no plaintext", func(t *testing.T) {
		b, _ := os.ReadFile(filepath.Join(dir, locked))
		b[len(b)-2] ^= 1
		write(t, filepath.Join(dir, "bad", "ravi.txt.qvlock"), string(b))
		fails(t, dir, "altered", "unlock", "-key", k("hr", "lock.key"), "-out", "bad-out", filepath.Join("bad", "ravi.txt.qvlock"))
		if files := countFiles(t, filepath.Join(dir, "bad-out")); files != 0 {
			t.Fatalf("partial plaintext left behind: %d files", files)
		}
	})
}

func TestUsage(t *testing.T) {
	out, code := run(t, t.TempDir())
	if code != 2 || !strings.Contains(out, "qvault lock") {
		t.Fatalf("usage: exit %d\n%s", code, out)
	}
}

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "-version", "--version"} {
		out, code := run(t, t.TempDir(), arg)
		if code != 0 || strings.TrimSpace(out) != "qvault dev" {
			t.Fatalf("%s: exit %d, %q", arg, code, out)
		}
	}
}

func mkdir(t *testing.T, base, rel string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(base, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	return rel
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

func TestLockSwappedFilesRefused(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "hr", "offer.txt"), "offer: 10 lakh")
	write(t, filepath.Join(dir, "hr", "nda.txt"), "nda terms")
	ok(t, dir, "Key ID", "lock-keygen", "-dir", mkdir(t, dir, "keys"))
	ok(t, dir, "Locked 2 files", "lock", "-to", filepath.Join("keys", "lock.pub"), "hr")
	offer := filepath.Join(dir, "qvault-locked", "offer.txt.qvlock")
	nda := filepath.Join(dir, "qvault-locked", "nda.txt.qvlock")
	a, _ := os.ReadFile(offer)
	b, _ := os.ReadFile(nda)
	os.WriteFile(offer, b, 0o644) // attacker swaps the two locked files
	os.WriteFile(nda, a, 0o644)
	fails(t, dir, "renamed or swapped", "unlock", "-key", filepath.Join("keys", "lock.key"), "-out", "opened", "qvault-locked")
	if n := countFiles(t, filepath.Join(dir, "opened")); n != 0 {
		t.Fatalf("%d files opened under the wrong name", n)
	}
}

func TestCLIEdgeCases(t *testing.T) {
	dir := t.TempDir()
	ok(t, dir, "Key ID", "lock-keygen", "-dir", mkdir(t, dir, "keys"))
	ok(t, dir, "keep secret", "keygen", "-dir", mkdir(t, dir, "sealkeys"))
	pub, priv := filepath.Join("keys", "lock.pub"), filepath.Join("keys", "lock.key")
	mkdir(t, dir, "empty")
	write(t, filepath.Join(dir, "docs", "हिंदी", "वेतन पर्ची.txt"), "salary slip")
	write(t, filepath.Join(dir, "docs", "readme.txt"), "not locked")

	fails(t, dir, "no files", "lock", "-to", pub, "empty")
	fails(t, dir, "no locked files", "unlock", "-key", priv, "empty")
	fails(t, dir, "listed twice", "lock", "-to", pub+","+pub, "docs")
	fails(t, dir, "", "lock", "-to", pub, "missing-folder")
	fails(t, dir, "", "lock", "-to", filepath.Join("keys", "nope.pub"), "docs")
	fails(t, dir, "", "unlock", "-key", filepath.Join("sealkeys", "qvault.key"), "docs") // a sealing key is not a Lock key
	fails(t, dir, "", "share", "-key", priv, "-to", pub)                                 // no file given
	fails(t, dir, "", "verify", "-pub", filepath.Join("sealkeys", "qvault.pub"), "docs/readme.txt")
	fails(t, dir, "", "nosuchcommand")

	t.Run("unicode names round-trip", func(t *testing.T) {
		ok(t, dir, "Locked 2 files", "lock", "-to", pub, "-out", "locked", "docs")
		ok(t, dir, "Opened 2 files", "unlock", "-key", priv, "-out", "opened", "locked")
		b, err := os.ReadFile(filepath.Join(dir, "opened", "हिंदी", "वेतन पर्ची.txt"))
		if err != nil || string(b) != "salary slip" {
			t.Fatalf("got %q, %v", b, err)
		}
	})

	t.Run("output folder inside the input folder is skipped", func(t *testing.T) {
		ok(t, dir, "Locked 2 files", "lock", "-to", pub, "-out", filepath.Join("docs", "locked-inside"), "docs")
		ok(t, dir, "Locked 2 files", "lock", "-to", pub, "-out", filepath.Join("docs", "locked-inside2"), "docs")
	})
}

func TestRenewFlow(t *testing.T) {
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	write(t, filepath.Join(dir, "docs", "deed.txt"), "sale deed")
	write(t, filepath.Join(dir, "docs", "offer.txt"), "offer letter")
	ok(t, dir, "keep secret", "keygen", "-dir", mkdir(t, dir, "keys"))
	key, pub := filepath.Join("keys", "qvault.key"), filepath.Join("keys", "qvault.pub")
	chain := filepath.Join("keys", "qvault.chain")
	roots := []string{"-tsa-roots", "tsa-roots"}
	ok(t, dir, "Sealed 2 files", "seal", "-key", key, "-no-pdf-check", "-tsa", srv.URL, "-tsa-roots", "tsa-roots", "docs")
	mkdir(t, dir, "empty")

	fails(t, dir, "needs -tsa", "renew", "-key", key, "qvault-proofs")
	fails(t, dir, "no .ers proof files", "renew", "-key", key, "-tsa", srv.URL, "-tsa-roots", "tsa-roots", "empty")
	ok(t, dir, "Renewed 2 proofs", "renew", "-key", key, "-tsa", srv.URL, "-tsa-roots", "tsa-roots", "qvault-proofs")
	ok(t, dir, "Renewed 1 proofs", "renew", "-key", key, "-tsa", srv.URL, "-tsa-roots", "tsa-roots", proofOf(t, dir, "deed.txt"))

	out := ok(t, dir, "VALID", append([]string{"verify", "-pub", pub, "-chain", chain}, append(roots, filepath.Join("docs", "deed.txt"), proofOf(t, dir, "deed.txt"))...)...)
	for _, want := range []string{"Renewed 2 time(s)", "Renew this proof before", "Batch #0 is in the chain"} {
		if !strings.Contains(out, want) {
			t.Fatalf("verify output lacks %q:\n%s", want, out)
		}
	}
	ok(t, dir, "CHAIN OK: 3 batches", append([]string{"verify-chain", "-pub", pub, "-chain", chain}, roots...)...)

	t.Run("renewed proof of an edited document is INVALID", func(t *testing.T) {
		write(t, filepath.Join(dir, "docs", "offer.txt"), "offer letter (edited)")
		fails(t, dir, "INVALID", append([]string{"verify", "-pub", pub}, append(roots, filepath.Join("docs", "offer.txt"), proofOf(t, dir, "offer.txt"))...)...)
	})
}

func TestSignAndRevokeFlow(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "hr", "ravi.txt"), "Ravi Kumar | salary 85,000")
	for _, who := range []string{"hr", "auditor", "outsider"} {
		ok(t, dir, "Key ID", "lock-keygen", "-dir", mkdir(t, dir, filepath.Join("keys", who)))
	}
	// keygen prints the key ID people compare by phone; it must be the same
	// ID that lock -sign and unlock -author show, and differ between keys.
	hrID := keyID(t, ok(t, dir, "keep secret", "keygen", "-dir", mkdir(t, dir, "hrseal")))
	if fakeID := keyID(t, ok(t, dir, "keep secret", "keygen", "-dir", mkdir(t, dir, "fakeseal"))); fakeID == hrID {
		t.Fatal("two different keys printed the same key ID")
	}
	k := func(who, f string) string { return filepath.Join("keys", who, f) }
	sealKey, sealPub := filepath.Join("hrseal", "qvault.key"), filepath.Join("hrseal", "qvault.pub")
	locked := filepath.Join("qvault-locked", "ravi.txt.qvlock")

	ok(t, dir, "Signed as author key "+hrID, "lock", "-to", k("hr", "lock.pub"), "-sign", sealKey, "hr")
	ok(t, dir, "signed by author key "+hrID+" (verified)", "unlock", "-key", k("hr", "lock.key"), "-author", sealPub, "-out", "o1", locked)
	ok(t, dir, "NOT checked", "unlock", "-key", k("hr", "lock.key"), "-out", "o2", locked)
	fails(t, dir, "different author", "unlock", "-key", k("hr", "lock.key"), "-author", filepath.Join("fakeseal", "qvault.pub"), "-out", "o3", locked)

	ok(t, dir, "Shared", "share", "-key", k("hr", "lock.key"), "-to", k("auditor", "lock.pub"), locked)
	ok(t, dir, "(verified)", "unlock", "-key", k("auditor", "lock.key"), "-author", sealPub, "-out", "o4", locked)

	// A signed file is never silently made unsigned.
	fails(t, dir, "pass -drop-signature", "revoke", "-key", k("hr", "lock.key"), "-keep", k("hr", "lock.pub"), locked)
	ok(t, dir, "Opened 1 files", "unlock", "-key", k("auditor", "lock.key"), "-out", "o5", locked) // failed revoke changed nothing
	ok(t, dir, "Access removed for 1 key ID", "revoke", "-key", k("hr", "lock.key"), "-keep", k("hr", "lock.pub"), "-drop-signature", locked)
	fails(t, dir, "not shared with your key", "unlock", "-key", k("auditor", "lock.key"), "-out", "o6", locked)
	ok(t, dir, "Opened 1 files", "unlock", "-key", k("hr", "lock.key"), "-out", "o7", locked)
	if b, _ := os.ReadFile(filepath.Join(dir, "o7", "ravi.txt")); string(b) != "Ravi Kumar | salary 85,000" {
		t.Fatalf("content changed by revoke: %q", b)
	}

	// Re-signing needs a verified original: this one is now unsigned.
	fails(t, dir, "pass -trust-content", "revoke", "-key", k("hr", "lock.key"), "-keep", k("hr", "lock.pub"), "-sign", sealKey, locked)
	ok(t, dir, "Re-encrypted 1 file(s)", "revoke", "-key", k("hr", "lock.key"), "-keep", k("hr", "lock.pub"), "-sign", sealKey, "-trust-content", locked)
	ok(t, dir, "(verified)", "unlock", "-key", k("hr", "lock.key"), "-author", sealPub, "-out", "o8", locked)
	ok(t, dir, "Re-encrypted 1 file(s)", "revoke", "-key", k("hr", "lock.key"), "-keep", k("hr", "lock.pub"), "-sign", sealKey, locked)

	// Removing yourself needs -force.
	fails(t, dir, "your own key is not in -keep", "revoke", "-key", k("hr", "lock.key"), "-keep", k("auditor", "lock.pub"), "-sign", sealKey, locked)
	ok(t, dir, "Opened 1 files", "unlock", "-key", k("hr", "lock.key"), "-out", "o9", locked)
	out := ok(t, dir, "Re-encrypted 1 file(s)", "revoke", "-key", k("hr", "lock.key"), "-keep", k("auditor", "lock.pub"), "-sign", sealKey, "-force", locked)
	if !strings.Contains(out, "you can no longer open these files") {
		t.Fatalf("missing self-removal warning:\n%s", out)
	}
	fails(t, dir, "revoke needs -keep", "revoke", "-key", k("auditor", "lock.key"), locked)
	fails(t, dir, "not shared with your key", "revoke", "-key", k("outsider", "lock.key"), "-keep", k("outsider", "lock.pub"), locked)
}

// TestRevokeRefusesToLaunderContent: an auditor about to lose access swaps
// in their own content; HR's revoke -sign must refuse instead of re-signing
// it under HR's name, and leave the file unchanged.
func TestRevokeRefusesToLaunderContent(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "hr", "ravi.txt"), "salary 85,000")
	write(t, filepath.Join(dir, "evil", "ravi.txt"), "salary 9,99,999")
	for _, who := range []string{"hr", "auditor"} {
		ok(t, dir, "Key ID", "lock-keygen", "-dir", mkdir(t, dir, filepath.Join("keys", who)))
	}
	ok(t, dir, "keep secret", "keygen", "-dir", mkdir(t, dir, "hrseal"))
	k := func(who, f string) string { return filepath.Join("keys", who, f) }
	sealKey := filepath.Join("hrseal", "qvault.key")
	ok(t, dir, "Signed as author key", "lock", "-to", k("hr", "lock.pub")+","+k("auditor", "lock.pub"), "-sign", sealKey, "-out", "locked", "hr")
	ok(t, dir, "Locked 1 files", "lock", "-to", k("hr", "lock.pub")+","+k("auditor", "lock.pub"), "-out", "forged", "evil")
	forged, _ := os.ReadFile(filepath.Join(dir, "forged", "ravi.txt.qvlock"))
	target := filepath.Join(dir, "locked", "ravi.txt.qvlock")
	os.WriteFile(target, forged, 0o644) // the swap

	fails(t, dir, "pass -trust-content", "revoke", "-key", k("hr", "lock.key"), "-keep", k("hr", "lock.pub"), "-sign", sealKey, filepath.Join("locked", "ravi.txt.qvlock"))
	if after, _ := os.ReadFile(target); string(after) != string(forged) {
		t.Fatal("a refused revoke changed the file")
	}
}

func TestRevokeFolderReportsFailures(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "hr", "a.txt"), "a")
	write(t, filepath.Join(dir, "hr", "b.txt"), "b")
	for _, who := range []string{"hr", "auditor"} {
		ok(t, dir, "Key ID", "lock-keygen", "-dir", mkdir(t, dir, filepath.Join("keys", who)))
	}
	k := func(who, f string) string { return filepath.Join("keys", who, f) }
	ok(t, dir, "Locked 2 files", "lock", "-to", k("hr", "lock.pub")+","+k("auditor", "lock.pub"), "-out", "locked", "hr")
	bad := filepath.Join(dir, "locked", "b.txt.qvlock")
	b, _ := os.ReadFile(bad)
	b[len(b)-2] ^= 1
	os.WriteFile(bad, b, 0o644)

	out, code := run(t, dir, "revoke", "-key", k("hr", "lock.key"), "-keep", k("hr", "lock.pub"), "locked")
	if code == 0 || !strings.Contains(out, "Re-encrypted 1 file(s)") || !strings.Contains(out, "NOT revoked (1)") || !strings.Contains(out, "b.txt.qvlock") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	fails(t, dir, "not shared with your key", "unlock", "-key", k("auditor", "lock.key"), "-out", "x", filepath.Join("locked", "a.txt.qvlock"))
}
