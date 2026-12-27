package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	checkpointDir    = "checkpoints"
	checkpointFile   = "checkpoint.json"
	checkpointFormat = "qvault-audit-checkpoint/v1"
)

// Checkpoint records how far every log file had got. Sealed with qvault's
// seal (proof next to it), it proves later that nothing up to that point was
// removed: a missing file, a shorter file or a changed line all show.
type Checkpoint struct {
	Format  string      `json:"format"`
	Created string      `json:"created"`
	Files   []FileState `json:"files"`
}

// WriteCheckpoint writes a checkpoint of dir's log files into a new folder
// dir/checkpoints/<time>/ and returns that folder (to be sealed). Files whose
// chain is broken are refused: sealing would bless the damage.
func WriteCheckpoint(dir string, now time.Time) (string, Checkpoint, error) {
	_, states, problems, err := ReadAll(dir)
	if err != nil {
		return "", Checkpoint{}, err
	}
	if len(problems) > 0 {
		return "", Checkpoint{}, fmt.Errorf("refusing to checkpoint a damaged log: %s: %s", problems[0].File, problems[0].What)
	}
	cp := Checkpoint{Format: checkpointFormat, Created: now.UTC().Format(time.RFC3339Nano)}
	for _, st := range states {
		cp.Files = append(cp.Files, st)
	}
	sort.Slice(cp.Files, func(i, j int) bool { return cp.Files[i].Name < cp.Files[j].Name })
	folder := filepath.Join(dir, checkpointDir, now.UTC().Format("20060102T150405.000000000Z"))
	if err := os.MkdirAll(folder, 0o750); err != nil {
		return "", Checkpoint{}, err
	}
	b, err := json.MarshalIndent(cp, "", " ")
	if err != nil {
		return "", Checkpoint{}, err
	}
	f, err := os.OpenFile(filepath.Join(folder, checkpointFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return "", Checkpoint{}, err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return folder, cp, err
}

// SavedCheckpoint is a checkpoint found on disk, with its folder.
type SavedCheckpoint struct {
	Folder     string
	File       string // the checkpoint.json path (the sealed document)
	Checkpoint Checkpoint
}

// Checkpoints lists the saved checkpoints, oldest first.
func Checkpoints(dir string) ([]SavedCheckpoint, error) {
	entries, err := os.ReadDir(filepath.Join(dir, checkpointDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []SavedCheckpoint
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		folder := filepath.Join(dir, checkpointDir, e.Name())
		p := filepath.Join(folder, checkpointFile)
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("checkpoint %s: %w", e.Name(), err)
		}
		var cp Checkpoint
		if err := json.Unmarshal(b, &cp); err != nil || cp.Format != checkpointFormat {
			return nil, fmt.Errorf("checkpoint %s is unreadable", e.Name())
		}
		out = append(out, SavedCheckpoint{Folder: folder, File: p, Checkpoint: cp})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Checkpoint.Created < out[j].Checkpoint.Created })
	return out, nil
}

// Against checks today's log files against a checkpoint.
func Against(dir string, cp Checkpoint) []Problem {
	var out []Problem
	for _, want := range cp.Files {
		p := filepath.Join(dir, filepath.FromSlash(want.Name))
		ok, err := Matches(p, want)
		switch {
		case errors.Is(err, os.ErrNotExist):
			out = append(out, Problem{want.Name, "file was deleted after checkpoint " + cp.Created})
		case err != nil:
			out = append(out, Problem{want.Name, err.Error()})
		case !ok:
			out = append(out, Problem{want.Name, fmt.Sprintf("first %d lines changed or cut since checkpoint %s", want.Lines, cp.Created)})
		}
	}
	return out
}
