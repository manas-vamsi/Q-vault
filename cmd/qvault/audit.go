package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/audit"
	"github.com/manas-vamsi/Q-vault/internal/pdfcheck"
	"github.com/manas-vamsi/Q-vault/internal/seal"
	"github.com/manas-vamsi/Q-vault/internal/tsa"
)

// auditDirEnv turns the activity log on: every qvault run then records who
// did what, from where, in this folder (set it machine-wide).
const auditDirEnv = "QVAULT_AUDIT_DIR"

// auditLog is this run's log, nil when auditing is off.
var auditLog *audit.Log

// accessCommands open files or change who can; they never run unrecorded.
var accessCommands = map[string]bool{"unlock": true, "share": true, "revoke": true, "protect-key": true}

// startAudit opens this run's log and records the start of cmd. If the log
// can't be written, access commands are refused; others go on with a warning.
func startAudit(cmd string, args []string) error {
	dir := os.Getenv(auditDirEnv)
	if dir == "" {
		return nil
	}
	l, err := audit.Open(dir, time.Now())
	if err == nil {
		err = l.Write(audit.Event{Action: cmd, Target: redact(strings.Join(args, " ")), Result: "started"})
		if err == nil {
			auditLog = l
			return nil
		}
	}
	if accessCommands[cmd] {
		return fmt.Errorf("activity log (%s) can't be written, so %s is refused: %w", auditDirEnv, cmd, err)
	}
	fmt.Fprintf(os.Stderr, "warning: activity log (%s) can't be written: %v\n", auditDirEnv, err)
	return nil
}

// secretsInArgs matches passwords people put in arguments: the user:password
// part of a URL and a PKCS#11 pin-value. They must never reach the log.
var secretsInArgs = regexp.MustCompile(`(://)[^/@\s]+@|(pin-value=)[^&;\s]*`)

func redact(s string) string { return secretsInArgs.ReplaceAllString(s, "$1$2***") }

// auditChainFile links every checkpoint seal. It is separate from the
// document chain so that verify knows exactly how many checkpoints must exist.
const auditChainFile = "qvault-audit.chain"

// auditEvent records e if auditing is on. Its error must stop the action.
func auditEvent(e audit.Event) error {
	if auditLog == nil {
		return nil
	}
	return auditLog.Write(e)
}

// finishAudit records how the command ended.
func finishAudit(cmd string, err error) {
	if auditLog == nil {
		return
	}
	e := audit.Event{Action: cmd, Target: redact(strings.Join(os.Args[2:], " ")), Result: audit.OK}
	if err != nil {
		e.Result, e.Detail = audit.Fail, redact(pdfcheck.Clean(err.Error()))
	}
	if werr := auditLog.Write(e); werr != nil {
		fmt.Fprintln(os.Stderr, "warning:", werr)
	}
	auditLog.Close()
}

// failExit prints a verdict such as "INVALID: ...", records it, and exits 1.
// Failed verifications are the events an auditor most needs to see.
func failExit(verdict string, err error) {
	fmt.Println(verdict, err)
	finishAudit(os.Args[1], fmt.Errorf("%s %w", verdict, err))
	os.Exit(1)
}

func auditCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("audit needs: verify, checkpoint or alerts")
	}
	switch args[0] {
	case "verify":
		return auditVerify(args[1:])
	case "checkpoint":
		return auditCheckpoint(args[1:])
	case "alerts":
		return auditAlerts(args[1:])
	}
	return fmt.Errorf("unknown audit command %q (verify, checkpoint or alerts)", args[0])
}

func auditDirFlag(fs *flag.FlagSet) *string {
	return fs.String("dir", os.Getenv(auditDirEnv), "activity log folder (default: $"+auditDirEnv+")")
}

// auditVerify checks every log file's chain, every checkpoint's seal, that no
// checkpoint is missing, and the log files against every checkpoint.
func auditVerify(args []string) error {
	fs := flag.NewFlagSet("audit verify", flag.ExitOnError)
	dir := auditDirFlag(fs)
	pubPath := fs.String("pub", seal.PubKeyFile, "public key of the key that seals checkpoints")
	tsaRoots := fs.String("tsa-roots", "", "folder of trusted timestamp-authority root certificates (default: system trust store)")
	chain := fs.String("chain", "", "checkpoint chain (default: "+auditChainFile+" next to the public key)")
	fs.Parse(args)
	if *dir == "" {
		return errors.New("audit verify needs -dir or " + auditDirEnv)
	}
	if *chain == "" {
		*chain = filepath.Join(filepath.Dir(*pubPath), auditChainFile)
	}
	events, states, problems, err := audit.ReadAll(*dir)
	if err != nil {
		return err
	}
	cps, err := audit.Checkpoints(*dir)
	if err != nil {
		return err
	}
	_, chainErr := os.Stat(*chain)
	if len(cps) > 0 || chainErr == nil {
		more, err := checkCheckpoints(cps, *pubPath, *tsaRoots, *chain)
		if err != nil {
			return err
		}
		problems = append(problems, more...)
	}
	problems = append(problems, audit.AgainstAll(*dir, cps)...)
	covered := map[string]bool{}
	for _, cp := range cps {
		for _, f := range cp.Checkpoint.Files {
			covered[f.Name] = true
		}
	}
	bad := 0
	for _, p := range problems {
		label := "PROBLEM"
		if p.Minor {
			label = "NOTE   "
		} else {
			bad++
		}
		fmt.Printf("%s  %s: %s\n", label, pdfcheck.Clean(p.File), pdfcheck.Clean(p.What))
	}
	fmt.Printf("%d log files, %d events, %d checkpoints.\n", len(states), len(events), len(cps))
	newer := 0
	for name := range states {
		if !covered[name] {
			newer++
		}
	}
	if newer > 0 {
		fmt.Printf("%d log files are newer than the last checkpoint: run qvault audit checkpoint regularly.\n", newer)
	}
	if bad > 0 {
		return fmt.Errorf("activity log: %d problems (it was edited, cut or deleted; investigate)", bad)
	}
	fmt.Println("Activity log intact.")
	return nil
}

// checkCheckpoints verifies each checkpoint's seal and that the checkpoint
// chain and the checkpoint folders match one to one: a removed checkpoint
// (to hide what it proves) leaves a chain entry without a folder.
func checkCheckpoints(cps []audit.SavedCheckpoint, pubPath, tsaRoots, chain string) ([]audit.Problem, error) {
	pub, err := seal.LoadPublicKey(pubPath)
	if err != nil {
		return nil, err
	}
	roots, err := tsa.LoadRoots(tsaRoots)
	if err != nil {
		return nil, err
	}
	var problems []audit.Problem
	rep, err := seal.VerifyChain(pub, chain, roots)
	if err != nil {
		return []audit.Problem{{File: chain, What: "checkpoint chain: " + err.Error()}}, nil
	}
	sealed := map[uint64]bool{}
	for _, cp := range cps {
		proofs, _ := filepath.Glob(filepath.Join(cp.Folder, "proof", "*"+seal.ProofExt))
		if len(proofs) != 1 {
			problems = append(problems, audit.Problem{File: cp.File, What: "checkpoint has no seal (proof missing)"})
			continue
		}
		p, _, err := seal.VerifyFile(pub, cp.File, proofs[0], roots)
		if err != nil {
			problems = append(problems, audit.Problem{File: cp.File, What: "checkpoint seal INVALID: " + err.Error()})
			continue
		}
		if p.Seal.Seq >= uint64(rep.Seals) || sealed[p.Seal.Seq] {
			problems = append(problems, audit.Problem{File: cp.File, What: "checkpoint is not in the checkpoint chain (copied or forged?)"})
		}
		sealed[p.Seal.Seq] = true
	}
	if missing := rep.Seals - len(sealed); missing > 0 {
		problems = append(problems, audit.Problem{File: chain, What: fmt.Sprintf("%d of %d sealed checkpoints are missing from the log folder (deleted?)", missing, rep.Seals)})
	}
	return problems, nil
}

// auditCheckpoint records how far every log file has got, and seals it.
func auditCheckpoint(args []string) error {
	fs := flag.NewFlagSet("audit checkpoint", flag.ExitOnError)
	dir := auditDirFlag(fs)
	key := fs.String("key", seal.PrivKeyFile, "sealing key")
	tsaURL := fs.String("tsa", "", "RFC 3161 Time-Stamp Authority URL")
	tsaRoots := fs.String("tsa-roots", "", "folder of trusted timestamp-authority root certificates (default: system trust store)")
	chain := fs.String("chain", "", "checkpoint chain (default: "+auditChainFile+" next to the key)")
	fs.Parse(args)
	if *dir == "" || *tsaURL == "" {
		return errors.New("audit checkpoint needs -dir (or " + auditDirEnv + ") and -tsa")
	}
	if *chain == "" {
		*chain = filepath.Join(filepath.Dir(*key), auditChainFile)
	}
	k, err := loadSealPrivate(*key)
	if err != nil {
		return err
	}
	roots, err := tsa.LoadRoots(*tsaRoots)
	if err != nil {
		return err
	}
	tmp, cp, err := audit.WriteCheckpoint(*dir, time.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	opts := seal.Options{TSA: tsa.Client{URL: *tsaURL, Roots: roots}, ChainFile: *chain}
	if _, err := seal.SealDir(ctx, k, tmp, filepath.Join(tmp, "proof"), opts); err != nil {
		os.RemoveAll(tmp)
		return fmt.Errorf("seal checkpoint: %w", err)
	}
	// ponytail: a crash right here leaves a chain entry without a folder, and
	// verify then reports a missing checkpoint (fails safe; needs a look).
	folder, err := audit.Commit(tmp)
	if err != nil {
		return fmt.Errorf("list checkpoint: %w", err)
	}
	lines := 0
	for _, f := range cp.Files {
		lines += f.Lines
	}
	fmt.Printf("Checkpoint sealed: %d log files, %d events, in %s\n", len(cp.Files), lines, folder)
	return nil
}

// auditAlerts prints suspicious patterns; it fails if there are any, so a
// scheduler or monitoring system can raise the alarm.
func auditAlerts(args []string) error {
	fs := flag.NewFlagSet("audit alerts", flag.ExitOnError)
	dir := auditDirFlag(fs)
	r := audit.DefaultRules()
	since := fs.Duration("since", 24*time.Hour, "only events this recent (0 = all)")
	asJSON := fs.Bool("json", false, "print alerts as JSON")
	fs.IntVar(&r.FailBurst, "fail-burst", r.FailBurst, "alert after this many failures by one person within -window")
	fs.IntVar(&r.UnlockBurst, "unlock-burst", r.UnlockBurst, "alert after this many files opened by one person within -window")
	fs.DurationVar(&r.Window, "window", r.Window, "time window for the bursts")
	hours := fs.String("hours", "8-20", "working hours (local time), e.g. 9-18")
	fs.Parse(args)
	if *dir == "" {
		return errors.New("audit alerts needs -dir or " + auditDirEnv)
	}
	var err error
	if r.WorkStart, r.WorkEnd, err = parseHours(*hours); err != nil {
		return err
	}
	events, _, problems, err := audit.ReadAll(*dir)
	if err != nil {
		return err
	}
	// Files cut or deleted since the last checkpoint (audit verify also checks its seal).
	cps, err := audit.Checkpoints(*dir)
	if err != nil {
		return err
	}
	problems = append(problems, audit.AgainstAll(*dir, cps)...)
	// Rules see every event (a burst may straddle the -since boundary); only
	// the alerts are filtered by time.
	cutoff := ""
	if *since > 0 {
		cutoff = time.Now().Add(-*since).UTC().Format(time.RFC3339Nano)
	}
	alerts := []audit.Alert{} // never nil: JSON must be [] when quiet
	for _, a := range audit.Alerts(events, r) {
		if a.Time >= cutoff {
			alerts = append(alerts, a)
		}
	}
	for _, p := range problems {
		if !p.Minor {
			alerts = append(alerts, audit.Alert{Severity: "high", Rule: "log-tampered", What: p.File + ": " + p.What})
		}
	}
	if *asJSON {
		b, _ := json.MarshalIndent(alerts, "", "  ")
		fmt.Println(string(b))
	} else {
		for _, a := range alerts {
			remote := ""
			if a.Remote != "" {
				remote = " from " + a.Remote
			}
			fmt.Printf("%-6s %-22s %s %s%s: %s\n", strings.ToUpper(a.Severity), a.Rule, a.Time, pdfcheck.Clean(a.Who), pdfcheck.Clean(remote), pdfcheck.Clean(a.What))
		}
		fmt.Printf("%d events checked, %d alerts.\n", len(events), len(alerts))
	}
	if len(alerts) > 0 {
		return fmt.Errorf("%d alerts", len(alerts))
	}
	return nil
}

func parseHours(s string) (int, int, error) {
	a, b, ok := strings.Cut(s, "-")
	start, err1 := strconv.Atoi(a)
	end, err2 := strconv.Atoi(b)
	if !ok || err1 != nil || err2 != nil || start < 0 || end > 24 || start >= end {
		return 0, 0, fmt.Errorf("-hours %q: want start-end, e.g. 8-20", s)
	}
	return start, end, nil
}
