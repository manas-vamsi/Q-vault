package seal

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// maxChainLine bounds one log line (a seal with signatures and a TSA token
// is ~20-60 KB).
const maxChainLine = 4 << 20

// chainLog is the append-only file of seals (one JSON seal per line). A
// lock file keeps two seal runs from forking the chain.
type chainLog struct {
	path string
	lock string
	last *Seal
}

func openChain(path string) (*chainLog, error) {
	lock := path + ".lock"
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%s exists: another seal is running (if not, a crash left it; delete it and retry)", lock)
	}
	if err != nil {
		return nil, fmt.Errorf("lock chain: %w", err)
	}
	f.Close()
	c := &chainLog{path: path, lock: lock}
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

func (c *chainLog) close() { os.Remove(c.lock) }

func readChain(path string) ([]Seal, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open chain: %w", err)
	}
	defer f.Close()
	var seals []Seal
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxChainLine)
	for line := 1; sc.Scan(); line++ {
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
	var lastTS time.Time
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
