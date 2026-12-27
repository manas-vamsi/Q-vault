package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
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

// tmpPrefix marks a checkpoint folder that is not sealed yet.
const tmpPrefix = ".tmp-"

// WriteCheckpoint writes a checkpoint of dir's log files into a new,
// not-yet-listed folder and returns it: seal it, then call Commit. A log
// that is damaged, or that no longer matches an earlier checkpoint, is
// refused: a new checkpoint would bless the damage.
func WriteCheckpoint(dir string, now time.Time) (string, Checkpoint, error) {
	_, states, problems, err := ReadAll(dir)
	if err != nil {
		return "", Checkpoint{}, err
	}
	earlier, err := Checkpoints(dir)
	if err != nil {
		return "", Checkpoint{}, err
	}
	problems = append(problems, AgainstAll(dir, earlier)...)
	for _, p := range problems {
		if !p.Minor {
			return "", Checkpoint{}, fmt.Errorf("refusing to checkpoint a damaged log: %s: %s", p.File, p.What)
		}
	}
	cp := Checkpoint{Format: checkpointFormat, Created: now.UTC().Format(time.RFC3339Nano)}
	for _, st := range states {
		cp.Files = append(cp.Files, st)
	}
	sort.Slice(cp.Files, func(i, j int) bool { return cp.Files[i].Name < cp.Files[j].Name })
	folder := filepath.Join(dir, checkpointDir, tmpPrefix+now.UTC().Format("20060102T150405.000000000Z"))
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

// Commit lists a sealed checkpoint folder (from WriteCheckpoint) and returns
// its final path.
func Commit(tmp string) (string, error) {
	final := filepath.Join(filepath.Dir(tmp), strings.TrimPrefix(filepath.Base(tmp), tmpPrefix))
	return final, os.Rename(tmp, final)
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
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") { // unsealed or abandoned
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

// AgainstAll checks the log files against every checkpoint, not only the
// latest: a later checkpoint must not hide what an earlier one proves.
func AgainstAll(dir string, cps []SavedCheckpoint) []Problem {
	var out []Problem
	seen := map[string]bool{}
	for i := len(cps) - 1; i >= 0; i-- {
		for _, p := range Against(dir, cps[i].Checkpoint) {
			if !seen[p.File] {
				seen[p.File] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// Against checks today's log files against a checkpoint.
func Against(dir string, cp Checkpoint) []Problem {
	var out []Problem
	for _, want := range cp.Files {
		p := filepath.Join(dir, filepath.FromSlash(want.Name))
		ok, err := Matches(p, want)
		switch {
		case errors.Is(err, os.ErrNotExist):
			out = append(out, Problem{File: want.Name, What: "file was deleted after checkpoint " + cp.Created})
		case err != nil:
			out = append(out, Problem{File: want.Name, What: err.Error()})
		case !ok:
			out = append(out, Problem{File: want.Name, What: fmt.Sprintf("first %d lines changed or cut since checkpoint %s", want.Lines, cp.Created)})
		}
	}
	return out
}
