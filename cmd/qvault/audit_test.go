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
