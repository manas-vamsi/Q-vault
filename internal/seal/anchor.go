package seal

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/rekor"
)

// Anchor is a public-log receipt for the chain head at one point in time.
// Once a head is in the public log, any later rewrite of the chain up to Seq
// is detectable, even by someone holding the sealing key.
type Anchor struct {
	Seq   uint64      `json:"seq"`
	Head  []byte      `json:"head"`
	Log   string      `json:"log"`
	Entry rekor.Entry `json:"entry"`
}

// Publisher puts data into a public append-only log and returns the receipt.
type Publisher interface {
	Publish(ctx context.Context, data []byte) (*rekor.Entry, error)
}

// PublishHead logs the chain's current head and appends the receipt to
// anchorsFile. logName is recorded for humans; verification uses the log key.
func PublishHead(ctx context.Context, chainFile, anchorsFile, logName string, p Publisher) (Anchor, error) {
	seals, err := readChain(chainFile)
	if err != nil {
		return Anchor{}, err
	}
	if len(seals) == 0 {
		return Anchor{}, fmt.Errorf("chain %s is empty: seal something first", chainFile)
	}
	last := &seals[len(seals)-1]
	head := last.Hash()
	e, err := p.Publish(ctx, head)
	if err != nil {
		return Anchor{}, err
	}
	a := Anchor{Seq: last.Seq, Head: head, Log: logName, Entry: *e}
	b, err := json.Marshal(a)
	if err != nil {
		return Anchor{}, fmt.Errorf("encode anchor: %w", err)
	}
	f, err := os.OpenFile(anchorsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return Anchor{}, fmt.Errorf("open anchors: %w", err)
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Anchor{}, fmt.Errorf("save anchor (the entry is already public: log index %d): %w", e.LogIndex, err)
	}
	return a, nil
}

// AnchorReport summarises verified public-log anchors.
type AnchorReport struct {
	Anchors  int
	LastSeq  uint64    // newest batch covered by the public log
	LastTime time.Time // when the log recorded it
	points   []anchorPoint
}

type anchorPoint struct {
	seq uint64
	at  time.Time
}

// PublicSince returns when batch seq was first fixed in the public log
// (the first anchor at or after it; earlier batches are covered through the
// chain links). ok is false if no anchor covers it yet.
func (r AnchorReport) PublicSince(seq uint64) (at time.Time, ok bool) {
	for _, p := range r.points {
		if p.seq >= seq {
			return p.at, true
		}
	}
	return time.Time{}, false
}

// anchorSkew allows for clock differences between the sealer and the log.
const anchorSkew = 10 * time.Minute

// VerifyAnchors checks every receipt in anchorsFile against the chain: the
// anchored head must equal the chain's seal at that position, and the receipt
// must verify against the log key. Run VerifyChain first for the seals.
func VerifyAnchors(chainFile, anchorsFile string, logKey *ecdsa.PublicKey) (AnchorReport, error) {
	seals, err := readChain(chainFile)
	if err != nil {
		return AnchorReport{}, err
	}
	anchors, err := readAnchors(anchorsFile)
	if err != nil {
		return AnchorReport{}, err
	}
	var rep AnchorReport
	for i, a := range anchors {
		if a.Seq >= uint64(len(seals)) {
			return rep, fmt.Errorf("anchor %d: public log has batch #%d, but the chain stops at #%d (chain was cut)", i, a.Seq, len(seals)-1)
		}
		if !bytes.Equal(a.Head, seals[a.Seq].Hash()) {
			return rep, fmt.Errorf("anchor %d: batch #%d differs from what was published (chain was rewritten)", i, a.Seq)
		}
		if i > 0 && a.Seq < anchors[i-1].Seq {
			return rep, fmt.Errorf("anchor %d: out of order", i)
		}
		info, err := rekor.Verify(&a.Entry, a.Head, logKey)
		if err != nil {
			return rep, fmt.Errorf("anchor %d: %w", i, err)
		}
		if sealed, err := time.Parse(time.RFC3339, seals[a.Seq].SealedAt); err != nil || info.Time.Add(anchorSkew).Before(sealed) {
			return rep, fmt.Errorf("anchor %d: public log time is before batch #%d was sealed", i, a.Seq)
		}
		if info.Time.Before(rep.LastTime) {
			return rep, fmt.Errorf("anchor %d: public log time goes backwards", i)
		}
		rep.Anchors++
		rep.LastSeq, rep.LastTime = a.Seq, info.Time
		rep.points = append(rep.points, anchorPoint{a.Seq, info.Time})
	}
	return rep, nil
}

func readAnchors(path string) ([]Anchor, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open anchors: %w", err)
	}
	defer f.Close()
	var out []Anchor
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxChainLine)
	for line := 1; sc.Scan(); line++ {
		var a Anchor
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			return nil, fmt.Errorf("anchors line %d unreadable: %w", line, err)
		}
		out = append(out, a)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read anchors: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("anchors file is empty")
	}
	return out, nil
}
