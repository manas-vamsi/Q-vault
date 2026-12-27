package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeN(t testing.TB, dir string, n int, ev Event) *Log {
	t.Helper()
	l, err := Open(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		e := ev
		if e.Action == "" {
			e.Action = "unlock-file"
		}
		if e.Target == "" {
			e.Target = fmt.Sprintf("file%d", i)
		}
		if e.Result == "" {
			e.Result = OK
		}
		if err := l.Write(e); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func TestChainDetectsEdits(t *testing.T) {
	cases := map[string]func(lines []string) []string{
		"edited line": func(l []string) []string {
			l[2] = strings.Replace(l[2], "file2", "fileX", 1)
			return l
		},
		"removed line":   func(l []string) []string { return append(l[:2:2], l[3:]...) },
		"swapped lines":  func(l []string) []string { l[1], l[2] = l[2], l[1]; return l },
		"duplicate line": func(l []string) []string { return append(l[:3:3], l[2:]...) },
		"forged line": func(l []string) []string {
			return append(l, `{"seq":5,"action":"unlock-file","result":"ok","prev":"00"}`)
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			l := writeN(t, dir, 5, Event{})
			l.Close()
			if _, st, err := ReadFile(l.Path()); err != nil || st.Lines != 5 {
				t.Fatalf("clean log: %d lines, %v", st.Lines, err)
			}
			b, _ := os.ReadFile(l.Path())
			lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
			os.WriteFile(l.Path(), []byte(strings.Join(damage(lines), "\n")+"\n"), 0o600)
			if _, _, err := ReadFile(l.Path()); err == nil {
				t.Fatal("damage not detected")
			}
		})
	}
}

func TestCutOffLastLine(t *testing.T) {
	dir := t.TempDir()
	l := writeN(t, dir, 3, Event{})
	l.Close()
	b, _ := os.ReadFile(l.Path())
	os.WriteFile(l.Path(), b[:len(b)-10], 0o600)
	_, st, err := ReadFile(l.Path())
	if !errors.Is(err, ErrCutOff) || st.Lines != 2 {
		t.Fatalf("want the cut line reported after 2 good lines; got %d, %v", st.Lines, err)
	}
	// A crash must not stop checkpoints for ever: the good lines are covered.
	cp := checkpoint(t, dir)
	if len(cp.Files) != 1 || cp.Files[0].Lines != 2 {
		t.Fatalf("checkpoint of an interrupted file: %+v", cp.Files)
	}
	if p := AgainstAll(dir, mustCheckpoints(t, dir)); len(p) != 0 {
		t.Fatalf("interrupted file flagged against its own checkpoint: %v", p)
	}
}

// checkpoint writes and lists a checkpoint (the seal is the CLI's job).
func checkpoint(t testing.TB, dir string) Checkpoint {
	t.Helper()
	tmp, cp, err := WriteCheckpoint(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Checkpoints(dir); len(got) > 0 && got[len(got)-1].Checkpoint.Created == cp.Created {
		t.Fatal("an unsealed checkpoint is already listed")
	}
	if _, err := Commit(tmp); err != nil {
		t.Fatal(err)
	}
	return cp
}

func mustCheckpoints(t testing.TB, dir string) []SavedCheckpoint {
	t.Helper()
	cps, err := Checkpoints(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cps
}

// A later checkpoint must never hide what an earlier one proves.
func TestNewCheckpointCannotBlessDeletion(t *testing.T) {
	for _, damage := range []string{"delete", "cut"} {
		t.Run(damage, func(t *testing.T) {
			dir := t.TempDir()
			a := writeN(t, dir, 5, Event{})
			a.Close()
			checkpoint(t, dir)
			if damage == "delete" {
				os.Remove(a.Path())
			} else {
				body, _ := os.ReadFile(a.Path())
				os.WriteFile(a.Path(), []byte(strings.Join(strings.SplitAfter(string(body), "\n")[:2], "")), 0o600)
			}
			writeN(t, dir, 1, Event{}).Close() // life goes on
			if _, _, err := WriteCheckpoint(dir, time.Now()); err == nil {
				t.Fatal("a new checkpoint was written over a log that an earlier checkpoint proves damaged")
			}
			if p := AgainstAll(dir, mustCheckpoints(t, dir)); len(p) != 1 {
				t.Fatalf("problems: %v", p)
			}
		})
	}
}

// One over-long field must not make a line unreadable (that would block
// every later checkpoint).
func TestLongFieldsStayReadable(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("<", 30000) // "<" becomes 6 bytes in JSON
	l := writeN(t, dir, 2, Event{Action: long, Target: long, Detail: long, Key: long})
	l.Close()
	if _, st, err := ReadFile(l.Path()); err != nil || st.Lines != 2 {
		t.Fatalf("%d lines, %v", st.Lines, err)
	}
	checkpoint(t, dir)
}

func TestIdentityAndCut(t *testing.T) {
	dir := t.TempDir()
	l := writeN(t, dir, 1, Event{Target: strings.Repeat("a", 5000)})
	l.Close()
	evs, _, err := ReadFile(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	e := evs[0]
	if e.Host == "" || e.User == "" || e.PID != os.Getpid() || e.Time == "" {
		t.Fatalf("identity missing: %+v", e)
	}
	if len(e.Target) > maxField+20 {
		t.Fatalf("long target not cut: %d bytes", len(e.Target))
	}
}

// A write that can't reach the disk must fail, so the caller refuses access.
func TestWriteFailsWhenFileGone(t *testing.T) {
	l := writeN(t, t.TempDir(), 1, Event{})
	l.f.Close() // simulates the disk going away
	if err := l.Write(Event{Action: "unlock-file", Result: OK}); err == nil {
		t.Fatal("write to a dead log succeeded")
	}
	if err := l.Write(Event{Action: "unlock-file", Result: OK}); err == nil {
		t.Fatal("log came back to life after an error")
	}
}

// Many goroutines writing at once (unlock runs files in parallel): the chain
// must stay intact and nothing may be lost.
func TestConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const workers, each = 32, 200
	var wg sync.WaitGroup
	start := time.Now()
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				if err := l.Write(Event{Action: "unlock-file", Target: fmt.Sprintf("w%d/%d", w, i), Result: OK}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	took := time.Since(start)
	l.Close()
	_, st, err := ReadFile(l.Path())
	if err != nil || st.Lines != workers*each {
		t.Fatalf("%d of %d lines, %v", st.Lines, workers*each, err)
	}
	t.Logf("%d durable events from %d writers in %v (%.0f/s)", st.Lines, workers, took, float64(st.Lines)/took.Seconds())
}

// TestFlood: a storm of runs (someone scripting thousands of attempts) must
// not break reading, checkpointing or alerting. QVAULT_FLOOD_EVENTS raises it.
func TestFlood(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	total := 100_000
	if n, err := fmt.Sscan(os.Getenv("QVAULT_FLOOD_EVENTS"), &total); n != 1 || err != nil {
		total = 100_000
	}
	const files = 200
	dir := t.TempDir()
	start := time.Now()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for f := range files {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			l, err := Open(dir, time.Now().Add(time.Duration(f)))
			if err != nil {
				t.Error(err)
				return
			}
			defer l.Close()
			// Skip fsync per line here: this measures reading and rules, not the disk.
			l.synced = ^uint64(0)
			for i := range total / files {
				if err := l.Write(Event{Action: "unlock", Result: Fail, Detail: "wrong passphrase", Target: fmt.Sprint(i)}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	wrote := time.Since(start)
	start = time.Now()
	events, states, problems, err := ReadAll(dir)
	if err != nil || len(problems) > 0 || len(events) != total || len(states) != files {
		t.Fatalf("read %d events from %d files, problems %v, err %v", len(events), len(states), problems, err)
	}
	read := time.Since(start)
	start = time.Now()
	alerts := Alerts(events, DefaultRules())
	rules := time.Since(start)
	if len(alerts) == 0 || len(alerts) > 3 { // one person, a few seconds: one alert (two if hours tick over)
		t.Fatalf("%d alerts for %d failures: a flood must not flood the alerts", len(alerts), total)
	}
	if _, _, err := WriteCheckpoint(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d events in %d files: wrote %v, read+checked chains %v, rules %v (%d alerts)", total, files, wrote, read, rules, len(alerts))
}

func TestCheckpointCatchesDeletionAndCuts(t *testing.T) {
	dir := t.TempDir()
	a := writeN(t, dir, 5, Event{})
	a.Close()
	b := writeN(t, dir, 5, Event{})
	b.Close()
	cp := checkpoint(t, dir)
	if len(cp.Files) != 2 {
		t.Fatalf("checkpoint has %d files", len(cp.Files))
	}
	saved := mustCheckpoints(t, dir)
	if len(saved) != 1 {
		t.Fatalf("saved checkpoints: %d", len(saved))
	}
	if p := Against(dir, saved[0].Checkpoint); len(p) != 0 {
		t.Fatalf("clean log flagged: %v", p)
	}
	// Growing after a checkpoint is fine.
	c, _ := Open(dir, time.Now())
	c.Write(Event{Action: "seal", Result: OK})
	c.Close()
	if p := Against(dir, cp); len(p) != 0 {
		t.Fatalf("newer file flagged: %v", p)
	}
	// Cutting the tail off keeps the chain valid, but the checkpoint sees it.
	body, _ := os.ReadFile(a.Path())
	lines := strings.SplitAfter(string(body), "\n")
	os.WriteFile(a.Path(), []byte(strings.Join(lines[:3], "")), 0o600)
	if _, _, err := ReadFile(a.Path()); err != nil {
		t.Fatalf("a cut-at-line-end file still chains (that's why checkpoints exist): %v", err)
	}
	os.Remove(b.Path())
	p := Against(dir, cp)
	if len(p) != 2 || !strings.Contains(p[0].What+p[1].What, "deleted") || !strings.Contains(p[0].What+p[1].What, "changed or cut") {
		t.Fatalf("want one cut and one deleted file, got %v", p)
	}
}

func TestDamagedLogIsNotCheckpointed(t *testing.T) {
	dir := t.TempDir()
	l := writeN(t, dir, 2, Event{})
	l.Close()
	os.WriteFile(l.Path(), []byte("not json\n"), 0o600)
	if _, _, err := WriteCheckpoint(dir, time.Now()); err == nil {
		t.Fatal("checkpointed a damaged log")
	}
}

func TestAlerts(t *testing.T) {
	r := DefaultRules()
	r.Location = time.UTC
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ev := func(at time.Duration, action, result string) Event {
		return Event{Time: day.Add(at).Format(time.RFC3339Nano), User: "ravi", Host: "hr-pc", Action: action, Result: result}
	}
	rule := func(as []Alert) []string {
		var out []string
		for _, a := range as {
			out = append(out, a.Rule)
		}
		return out
	}
	cases := []struct {
		name   string
		events []Event
		want   []string
	}{
		{"quiet working day", []Event{ev(10*time.Hour, "unlock", OK), ev(11*time.Hour, "unlock", Fail)}, nil},
		{"passphrase guessing", func() (es []Event) {
			for i := range 5 {
				es = append(es, ev(10*time.Hour+time.Duration(i)*time.Minute, "unlock", Fail))
			}
			return
		}(), []string{"repeated-failures"}},
		{"slow failures don't add up", func() (es []Event) {
			for i := range 5 {
				es = append(es, ev(9*time.Hour+time.Duration(i)*time.Hour, "unlock", Fail))
			}
			return
		}(), nil},
		{"mass unlock", func() (es []Event) {
			for i := range 150 {
				es = append(es, ev(14*time.Hour+time.Duration(i)*time.Second, "unlock-file", OK))
			}
			return
		}(), []string{"mass-unlock"}},
		{"unlock at 2am, once per day", []Event{ev(2*time.Hour, "unlock", OK), ev(2*time.Hour+time.Minute, "unlock", OK)}, []string{"outside-working-hours"}},
		{"sealing at night is fine", []Event{ev(23*time.Hour, "seal", OK)}, nil},
		{"tampered document", []Event{ev(10*time.Hour, "verify", Fail)}, []string{"verification-failed"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rule(Alerts(c.events, r))
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestFilesSkipsCheckpoints(t *testing.T) {
	dir := t.TempDir()
	writeN(t, dir, 1, Event{}).Close()
	os.MkdirAll(filepath.Join(dir, checkpointDir, "x"), 0o755)
	os.WriteFile(filepath.Join(dir, checkpointDir, "x", "stray.log"), []byte("x"), 0o600)
	// A day folder that happens to be called "checkpoints" deeper down is still read.
	os.MkdirAll(filepath.Join(dir, "2026-01-01", checkpointDir), 0o755)
	os.WriteFile(filepath.Join(dir, "2026-01-01", checkpointDir, "deep.log"), nil, 0o600)
	names, err := Files(dir)
	if err != nil || len(names) != 2 {
		t.Fatalf("files: %v, %v", names, err)
	}
	// A log folder reached through a link must not read as empty.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if names, err := Files(link); err != nil || len(names) != 2 {
		t.Fatalf("through a link: %v, %v", names, err)
	}
}
