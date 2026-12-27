// Package audit is Q-Vault's tamper-evident activity log.
//
// Every qvault run writes its own file, <dir>/<YYYY-MM-DD>/<time>-<pid>.log,
// one JSON event per line. Each line carries the SHA-384 of the line before
// it, so editing or deleting a line breaks the chain. Checkpoints (see
// checkpoint.go) record every file's line count and last hash and are sealed
// like documents, so deleting a whole file or cutting off its end is caught
// too. One file per run means no locking between processes, and a folder of
// JSON lines is what log shippers (Splunk, Sentinel, Wazuh agents) read.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Results.
const (
	OK   = "ok"
	Fail = "fail"
)

const (
	maxField = 1000     // longer targets/details are cut (a line must stay small)
	maxLine  = 64 << 10 // readers refuse longer lines
	Ext      = ".log"
)

// Event is one line of the log. The identity fields are filled by Write.
type Event struct {
	Seq    uint64   `json:"seq"`
	Time   string   `json:"time"` // UTC, RFC 3339 with nanoseconds
	Host   string   `json:"host"`
	User   string   `json:"user"`
	IPs    []string `json:"ips,omitempty"`    // this machine's addresses
	Remote string   `json:"remote,omitempty"` // "ssh:<ip>" or "rdp:<client name>" when run remotely
	PID    int      `json:"pid"`
	Action string   `json:"action"` // the qvault command, e.g. "unlock"
	Target string   `json:"target,omitempty"`
	Result string   `json:"result"` // OK or Fail
	Detail string   `json:"detail,omitempty"`
	Key    string   `json:"key,omitempty"` // key ID used, if any
	Prev   string   `json:"prev"`          // hex SHA-384 of the previous line; "" on the first
}

// Log is one run's log file. Write is safe for concurrent use.
type Log struct {
	id   Event // identity fields copied into every event
	path string

	mu      sync.Mutex // guards f writes, seq, prev, written
	f       *os.File
	seq     uint64
	prev    string
	written uint64

	syncMu sync.Mutex // one fsync at a time; later writers ride along (group commit)
	synced uint64
	err    error // first write or sync error: the log is then dead
}

// Open creates this run's log file under dir and writes its first event.
func Open(dir string, now time.Time) (*Log, error) {
	day := filepath.Join(dir, now.UTC().Format("2006-01-02"))
	if err := os.MkdirAll(day, 0o750); err != nil {
		return nil, fmt.Errorf("audit log folder: %w", err)
	}
	name := fmt.Sprintf("%s-%d%s", now.UTC().Format("150405.000000000"), os.Getpid(), Ext)
	f, err := os.OpenFile(filepath.Join(day, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	return &Log{id: identity(), path: f.Name(), f: f}, nil
}

// Path is the log file's path.
func (l *Log) Path() string { return l.path }

// Write appends e and returns once it is on disk. If it returns an error the
// action must not go ahead (no log, no access).
func (l *Log) Write(e Event) error {
	e.Host, e.User, e.IPs, e.Remote, e.PID = l.id.Host, l.id.User, l.id.IPs, l.id.Remote, l.id.PID
	e.Action, e.Target, e.Detail, e.Key = cut(e.Action), cut(e.Target), cut(e.Detail), cut(e.Key)
	l.mu.Lock()
	if dead := l.err; dead != nil {
		l.mu.Unlock()
		return dead
	}
	e.Seq, e.Prev = l.seq, l.prev
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	line, err := json.Marshal(e)
	if err == nil {
		_, err = l.f.Write(append(line, '\n'))
	}
	if err != nil {
		err = fmt.Errorf("audit log %s: %w", l.path, err)
		l.err = err
		l.mu.Unlock()
		return err
	}
	l.seq++
	l.prev = lineHash(line)
	l.written = l.seq
	mine := l.seq
	l.mu.Unlock()
	return l.syncTo(mine)
}

// syncTo makes sure line n is on disk. While one writer syncs, the others
// queue; each then finds its line already covered, so a burst of parallel
// writes costs one fsync, not one each.
func (l *Log) syncTo(n uint64) error {
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	if l.synced >= n {
		return nil
	}
	l.mu.Lock()
	upTo, dead := l.written, l.err
	l.mu.Unlock()
	if dead != nil {
		return dead
	}
	if err := l.f.Sync(); err != nil {
		err = fmt.Errorf("audit log %s: %w", l.path, err)
		l.mu.Lock()
		l.err = err
		l.mu.Unlock()
		return err
	}
	l.synced = upTo
	return nil
}

// Close closes the file.
func (l *Log) Close() error { return l.f.Close() }

func lineHash(line []byte) string {
	h := sha512.Sum384(line)
	return hex.EncodeToString(h[:])
}

func cut(s string) string {
	if len(s) <= maxField {
		return s
	}
	return s[:maxField] + "...(cut)"
}

// identity describes who is running qvault, where, and from where.
func identity() (e Event) {
	e.Host, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		e.User = u.Username
	}
	e.PID = os.Getpid()
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ip, ok := a.(*net.IPNet); ok && !ip.IP.IsLoopback() && !ip.IP.IsLinkLocalUnicast() && len(e.IPs) < 4 {
				e.IPs = append(e.IPs, ip.IP.String())
			}
		}
	}
	defer func() { e.Host, e.User, e.Remote = cut(e.Host), cut(e.User), cut(e.Remote) }()
	if ssh := os.Getenv("SSH_CLIENT"); ssh != "" { // "<client ip> <client port> <server port>"
		e.Remote = "ssh:" + strings.Fields(ssh)[0]
	} else if strings.HasPrefix(strings.ToUpper(os.Getenv("SESSIONNAME")), "RDP-") {
		e.Remote = "rdp:" + os.Getenv("CLIENTNAME")
	}
	return e
}

// FileState is how far one log file had got: its line count and last hash.
type FileState struct {
	Name  string `json:"name"` // relative to the log folder, with forward slashes
	Lines int    `json:"lines"`
	Last  string `json:"last"` // hex SHA-384 of the last line
}

// ErrBroken marks a log file whose chain does not hold.
var ErrBroken = errors.New("audit log chain broken")

// ErrCutOff marks a file whose last line was never finished: the run was
// killed mid-write. The lines before it are intact (and returned). It is a
// note, not tampering: cutting a line a checkpoint covers shows there.
var ErrCutOff = errors.New("last line is incomplete (the run was interrupted)")

// ReadFile checks one log file's chain and returns its events and state.
func ReadFile(path string) ([]Event, FileState, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, FileState{}, err
	}
	defer f.Close()
	cutOff := false
	if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, fi.Size()-1); err == nil && last[0] != '\n' {
			cutOff = true
		}
	}
	var (
		evs  []Event
		st   FileState
		prev string
	)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), maxLine)
	more := sc.Scan()
	for more {
		line := bytes.Clone(sc.Bytes())
		more = sc.Scan()
		if !more && cutOff && sc.Err() == nil {
			return evs, st, ErrCutOff
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			return evs, st, fmt.Errorf("%w at line %d: unreadable (%v)", ErrBroken, st.Lines+1, err)
		}
		if e.Seq != uint64(st.Lines) || e.Prev != prev {
			return evs, st, fmt.Errorf("%w at line %d: a line before it was edited, removed or added", ErrBroken, st.Lines+1)
		}
		prev = lineHash(line)
		evs = append(evs, e)
		st.Lines++
		st.Last = prev
	}
	if err := sc.Err(); err != nil {
		return evs, st, fmt.Errorf("%w after line %d: %v", ErrBroken, st.Lines, err)
	}
	return evs, st, nil
}

// Files lists the log files under dir (relative, forward slashes, sorted).
func Files(dir string) ([]string, error) {
	// WalkDir does not follow a link given as the root: resolve it, or a
	// linked log folder would read as empty.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == checkpointDir && filepath.Dir(p) == dir {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(p, Ext) {
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// Problem is one integrity finding from Verify.
type Problem struct {
	File string `json:"file"`
	What string `json:"what"`
	// Minor: an interrupted run's unfinished last line. Reported, not an alarm.
	Minor bool `json:"minor,omitempty"`
}

// ReadAll checks every log file under dir and returns all readable events
// (sorted by time) plus each file's state and any chain problems.
func ReadAll(dir string) ([]Event, map[string]FileState, []Problem, error) {
	names, err := Files(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	var (
		all      []Event
		problems []Problem
	)
	states := map[string]FileState{}
	for _, n := range names {
		evs, st, err := ReadFile(filepath.Join(dir, filepath.FromSlash(n)))
		all = append(all, evs...)
		st.Name = n
		states[n] = st
		if err != nil {
			problems = append(problems, Problem{n, err.Error(), errors.Is(err, ErrCutOff)})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Time < all[j].Time })
	return all, states, problems, nil
}

// Matches reports whether a file's current content still starts with what a
// checkpoint recorded (same last hash at the same line count).
func Matches(path string, want FileState) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), maxLine)
	n := 0
	var last string
	for n < want.Lines && sc.Scan() {
		last = lineHash(sc.Bytes())
		n++
	}
	return n == want.Lines && last == want.Last, sc.Err()
}
