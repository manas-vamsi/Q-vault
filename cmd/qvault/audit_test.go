package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manas-vamsi/Q-vault/internal/audit"
	"github.com/manas-vamsi/Q-vault/internal/tsa/tsatest"
)

// The activity log end to end: who opened what is recorded, the log can't be
// edited or deleted unnoticed, and suspicious patterns raise alerts.
func TestAuditFlow(t *testing.T) {
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	write(t, filepath.Join(dir, "docs", "salary.txt"), "salary slip")
	write(t, filepath.Join(dir, "docs", "offer.txt"), "offer letter")
	logDir := filepath.Join(dir, "activity")
	env := []string{auditDirEnv + "=" + logDir}
	q := func(wantCode int, want string, args ...string) string {
		t.Helper()
		out, code := runEnv(t, dir, env, args...)
		if code != wantCode || !strings.Contains(out, want) {
			t.Fatalf("qvault %v: exit %d (want %d), want %q in:\n%s", args, code, wantCode, want, out)
		}
		return out
	}
	q(0, "", "keygen", "-no-passphrase", "-dir", mkdir(t, dir, "keys"))
	q(0, "", "lock-keygen", "-no-passphrase", "-dir", "keys")
	q(0, "", "lock-keygen", "-no-passphrase", "-dir", mkdir(t, dir, "stranger"))
	q(0, "Sealed 2 files", "seal", "-key", "keys/qvault.key", "-no-pdf-check", "-tsa", srv.URL, "-tsa-roots", "tsa-roots", "docs")
	q(0, "", "lock", "-to", "keys/lock.pub", "-out", "locked", "docs")
	q(0, "Opened 2 files", "unlock", "-key", "keys/lock.key", "-out", "opened", "locked")

	// Who opened what, with which key, is on record.
	events, _, problems, err := audit.ReadAll(logDir)
	if err != nil || len(problems) > 0 {
		t.Fatalf("read log: %v %v", err, problems)
	}
	opened := map[string]bool{}
	for _, e := range events {
		if e.User == "" || e.Host == "" {
			t.Fatalf("event without who/where: %+v", e)
		}
		if e.Action == "unlock-file" && e.Result == audit.OK && e.Key != "" {
			opened[e.Target] = true
		}
	}
	if !opened["salary.txt"] || !opened["offer.txt"] {
		t.Fatalf("opened files not all recorded: %v", opened)
	}

	// A tampered document fails verification: that is recorded and alerted.
	proof := proofOf(t, dir, "salary.txt")
	write(t, filepath.Join(dir, "docs", "salary.txt"), "salary slip, edited")
	q(1, "INVALID", "verify", "-pub", "keys/qvault.pub", "-tsa-roots", "tsa-roots", "docs/salary.txt", proof)
	// Someone without access tries again and again.
	for i := range 5 {
		q(1, "error", "unlock", "-key", "stranger/lock.key", "-out", filepath.Join("stolen", string(rune('a'+i))), "locked")
	}
	out := q(1, "alerts", "audit", "alerts", "-hours", "0-24")
	for _, rule := range []string{"verification-failed", "repeated-failures"} {
		if !strings.Contains(out, rule) {
			t.Fatalf("no %s alert in:\n%s", rule, out)
		}
	}
	q(0, "[", "audit", "alerts", "-hours", "0-24", "-since", "1ns", "-json") // nothing that recent: no alerts, exit 0

	// Checkpoint, then tamper: an edit, and a deleted file.
	q(0, "Activity log intact", "audit", "verify", "-pub", "keys/qvault.pub", "-tsa-roots", "tsa-roots")
	q(0, "Checkpoint sealed", "audit", "checkpoint", "-key", "keys/qvault.key", "-tsa", srv.URL, "-tsa-roots", "tsa-roots")
	q(0, "Activity log intact", "audit", "verify", "-pub", "keys/qvault.pub", "-tsa-roots", "tsa-roots")
	names, _ := audit.Files(logDir)
	victim := filepath.Join(logDir, filepath.FromSlash(names[0]))
	body, _ := os.ReadFile(victim)
	os.WriteFile(victim, []byte(strings.Replace(string(body), `"result":"started"`, `"result":"ok"`, 1)), 0o600)
	q(1, "PROBLEM", "audit", "verify", "-pub", "keys/qvault.pub", "-tsa-roots", "tsa-roots")
	os.WriteFile(victim, body, 0o600)
	q(0, "Activity log intact", "audit", "verify", "-pub", "keys/qvault.pub", "-tsa-roots", "tsa-roots")
	os.Remove(victim) // hiding a whole run: only the sealed checkpoint can show this
	q(1, "deleted after checkpoint", "audit", "verify", "-pub", "keys/qvault.pub", "-tsa-roots", "tsa-roots")
	q(1, "log-tampered", "audit", "alerts", "-hours", "0-24")
	// The next scheduled checkpoint must not bless the deletion.
	q(1, "refusing to checkpoint", "audit", "checkpoint", "-key", "keys/qvault.key", "-tsa", srv.URL, "-tsa-roots", "tsa-roots")
	q(1, "deleted after checkpoint", "audit", "verify", "-pub", "keys/qvault.pub", "-tsa-roots", "tsa-roots")
}

// Removing checkpoints (to cut the log back unnoticed) shows: the checkpoint
// chain next to the key says how many there must be.
func TestAuditMissingCheckpoint(t *testing.T) {
	dir := t.TempDir()
	srv := tsatest.New(t)
	write(t, filepath.Join(dir, "tsa-roots", "root.pem"), string(srv.RootPEM))
	logDir := filepath.Join(dir, "activity")
	env := []string{auditDirEnv + "=" + logDir}
	q := func(wantCode int, want string, args ...string) {
		t.Helper()
		out, code := runEnv(t, dir, env, args...)
		if code != wantCode || !strings.Contains(out, want) {
			t.Fatalf("qvault %v: exit %d (want %d), want %q in:\n%s", args, code, wantCode, want, out)
		}
	}
	verify := []string{"audit", "verify", "-pub", "keys/qvault.pub", "-tsa-roots", "tsa-roots"}
	checkpoint := []string{"audit", "checkpoint", "-key", "keys/qvault.key", "-tsa", srv.URL, "-tsa-roots", "tsa-roots"}
	q(0, "", "keygen", "-no-passphrase", "-dir", mkdir(t, dir, "keys"))
	q(0, "0 checkpoints", verify...)
	q(0, "Checkpoint sealed", checkpoint...)
	q(0, "Checkpoint sealed", checkpoint...)
	q(0, "2 checkpoints", verify...)
	entries, _ := os.ReadDir(filepath.Join(logDir, "checkpoints"))
	newest := filepath.Join(logDir, "checkpoints", entries[len(entries)-1].Name())
	kept := filepath.Join(dir, "kept")
	if err := os.Rename(newest, kept); err != nil {
		t.Fatal(err)
	}
	q(1, "1 of 2 sealed checkpoints are missing", verify...)
	os.RemoveAll(filepath.Join(logDir, "checkpoints"))
	q(1, "2 of 2 sealed checkpoints are missing", verify...)
	// A checkpoint sealed by the same key but outside the chain doesn't count.
	os.Rename(filepath.Join(dir, "keys", auditChainFile), filepath.Join(dir, "chain.bak"))
	os.MkdirAll(filepath.Join(logDir, "checkpoints"), 0o755)
	os.Rename(kept, newest)
	q(1, "checkpoint chain", verify...)
}

// Passwords typed into arguments never reach the log.
func TestAuditRedactsSecrets(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "docs", "a.txt"), "a")
	logDir := filepath.Join(dir, "activity")
	runEnv(t, dir, []string{auditDirEnv + "=" + logDir}, "seal", "-key", "none.key", "-tsa", "https://ravi:hunter2@tsa.example/stamp", "docs")
	runEnv(t, dir, []string{auditDirEnv + "=" + logDir}, "keygen", "-dir", "k", "-pkcs11", "pkcs11:token=t;object=o?pin-value=4321")
	names, _ := audit.Files(logDir)
	if len(names) != 2 {
		t.Fatalf("log files: %v", names)
	}
	for _, n := range names {
		b, _ := os.ReadFile(filepath.Join(logDir, filepath.FromSlash(n)))
		if strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "4321") {
			t.Fatalf("secret in the log:\n%s", b)
		}
		if !strings.Contains(string(b), "***") {
			t.Fatalf("nothing redacted in:\n%s", b)
		}
	}
}

// No log, no access: if the activity log can't be written, files are not opened.
func TestAuditFailClosed(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "docs", "a.txt"), "secret")
	mustRun(t, dir, "lock-keygen", "-no-passphrase", "-dir", mkdir(t, dir, "keys"))
	mustRun(t, dir, "lock", "-to", "keys/lock.pub", "-out", "locked", "docs")
	write(t, filepath.Join(dir, "blocked"), "a file where the log folder should be")
	env := []string{auditDirEnv + "=" + filepath.Join(dir, "blocked")}

	out, code := runEnv(t, dir, env, "unlock", "-key", "keys/lock.key", "-out", "opened", "locked")
	if code != 1 || !strings.Contains(out, "unlock is refused") {
		t.Fatalf("unlock without a working log: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "opened", "a.txt")); err == nil {
		t.Fatal("a file was opened although the activity log could not be written")
	}
	// Commands that reveal nothing still work, with a warning.
	out, code = runEnv(t, dir, env, "lock", "-to", "keys/lock.pub", "-out", "locked2", "docs")
	if code != 0 || !strings.Contains(out, "warning: activity log") {
		t.Fatalf("lock with a broken log: exit %d\n%s", code, out)
	}
	// With auditing off, nothing changes.
	mustRun(t, dir, "unlock", "-key", "keys/lock.key", "-out", "opened", "locked")
}
