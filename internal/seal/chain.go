package seal

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// maxChainLine bounds one log line (a seal with signatures and a TSA token
// is ~20-60 KB).
const maxChainLine = 4 << 20

// chainLog is the append-only file of seals (one JSON seal per line). An
// operating-system lock on <chain>.lock keeps two seal runs from forking the
// chain. The OS releases it when the process ends, so a crash or kill never
// leaves the chain stuck. The lock file itself stays: deleting it would let
// a waiting process lock the old file while a third locks a new one.
type chainLog struct {
	path string
	lock *os.File
	last *Seal
}

func openChain(path string) (*chainLog, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock chain: %w", err)
	}
	if err := tryLock(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("another seal is running on chain %s (wait for it to finish)", path)
	}
	c := &chainLog{path: path, lock: f}
	seals, err := readChain(path)
	if err != nil {
		c.close()
		return nil, err
	}
	if n := len(seals); n > 0 {
		c.last = &seals[n-1]
	}
	return c, nil
}

// next returns the sequence number and Prev link for the next seal.
// ponytail: readChain scans the whole log; keep a head file if logs get huge.
func (c *chainLog) next() (uint64, []byte) {
	if c.last == nil {
		return 0, nil
	}
	return c.last.Seq + 1, c.last.Hash()
}

func (c *chainLog) append(s Seal) error {
	b, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("encode chain entry: %w", err)
	}
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("open chain: %w", err)
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("append to chain: %w", err)
	}
	c.last = &s
	return nil
}

func (c *chainLog) close() { c.lock.Close() }

func readChain(path string) ([]Seal, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open chain: %w", err)
	}
	defer f.Close()
	if err := endsWithNewline(f); err != nil {
		return nil, fmt.Errorf("chain %s: %w", path, err)
	}
	var seals []Seal
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxChainLine)
	for line := 1; sc.Scan(); line++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var s Seal
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			return nil, fmt.Errorf("chain line %d unreadable: %w", line, err)
		}
		seals = append(seals, s)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read chain: %w", err)
	}
	return seals, nil
}

// endsWithNewline detects a last line cut off by a crash or full disk, which
// a later append would otherwise glue onto. The fix is manual on purpose:
// remove the incomplete last line (its seal's proofs were never written).
func endsWithNewline(f *os.File) error {
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, st.Size()-1); err != nil {
		return err
	}
	if last[0] != '\n' {
		return errors.New("last line is incomplete (interrupted write?); remove that line and retry")
	}
	_, err = f.Seek(0, io.SeekStart)
	return err
}

// ChainHas reports whether seal s is the chain's batch at s.Seq. Run
// VerifyChain on the same file to trust the chain itself.
func ChainHas(chainFile string, s *Seal) error {
	seals, err := readChain(chainFile)
	if err != nil {
		return err
	}
	if s.Seq >= uint64(len(seals)) || !bytes.Equal(seals[s.Seq].Hash(), s.Hash()) {
		return fmt.Errorf("batch #%d of this proof is not in chain %s", s.Seq, chainFile)
	}
	return nil
}

// ChainReport summarises a verified chain.
type ChainReport struct {
	Seals      int
	Timestamps int    // seals with a verified trusted timestamp
	Head       []byte // Hash of the last seal; publish it to pin the chain
}

// VerifyChain checks every seal in the log: numbering has no gaps, each
// links to the previous one, both signatures hold, and trusted timestamps
// verify and never go backwards.
func VerifyChain(pub *PublicKey, path string, tsaRoots *x509.CertPool) (ChainReport, error) {
	seals, err := readChain(path)
	if err != nil {
		return ChainReport{}, err
	}
	if len(seals) == 0 {
		return ChainReport{}, fmt.Errorf("chain %s is empty or missing", path)
	}
	var rep ChainReport
	var prevHash []byte
	var lastTS, lastSealed time.Time
	for i := range seals {
		s := &seals[i]
		if s.Seq != uint64(i) {
			return rep, fmt.Errorf("seal #%d: numbered %d (a seal is missing or out of order)", i, s.Seq)
		}
		if !bytes.Equal(s.Prev, prevHash) {
			return rep, fmt.Errorf("seal #%d: does not link to seal #%d (chain was altered)", i, i-1)
		}
		if err := verifySeal(pub, s); err != nil {
			return rep, fmt.Errorf("seal #%d: %w", i, err)
		}
		sealed, err := time.Parse(time.RFC3339, s.SealedAt)
		if err != nil || sealed.Before(lastSealed) {
			return rep, fmt.Errorf("seal #%d: sealing time %q is invalid or earlier than the previous seal", i, s.SealedAt)
		}
		lastSealed = sealed
		info, err := checkTimestamp(s, tsaRoots)
		if err != nil {
			return rep, fmt.Errorf("seal #%d: %w", i, err)
		}
		if info != nil {
			if info.Time.Before(lastTS) {
				return rep, fmt.Errorf("seal #%d: trusted time %s is before the previous seal's", i, info.Time)
			}
			lastTS = info.Time
			rep.Timestamps++
		}
		prevHash = s.Hash()
		rep.Seals++
	}
	rep.Head = prevHash
	return rep, nil
}
