package seal

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/manas-vamsi/Q-vault/internal/ers"
	"github.com/manas-vamsi/Q-vault/internal/merkle"
)

// timeNow is the verification clock; tests move it to check expiry.
var timeNow = time.Now

// Renewed reports one renewed proof.
type Renewed struct {
	Path     string
	File     string    // the document the proof is for
	Renewals int       // timestamp renewals the proof now holds
	RenewBy  time.Time // renew again before this
}

// Renew adds a timestamp renewal (RFC 4998 section 5.2) to each evidence
// record in paths, all in one batch: one new trusted timestamp and one new
// Q-Vault seal, chained like any other batch. The new archive timestamp's
// first hash list holds the hash of the previous timestamp, so the proof
// stays valid after the old timestamp's algorithm or certificate expires.
//
// Each record is checked first (all but the document itself, which renewal
// does not need) and must still be valid now: a proof whose newest
// timestamp already expired can't be rescued by renewing it. Records are
// rewritten in place, atomically, and only after the renewed record verifies.
func Renew(ctx context.Context, k *PrivateKey, paths []string, roots *x509.CertPool, opts Options) ([]Renewed, error) {
	if len(paths) == 0 {
		return nil, errors.New("no proofs to renew")
	}
	pub := k.Public()
	seen := map[string]bool{}
	recs := make([]ers.Record, len(paths))
	metas := make([][]byte, len(paths))
	groups := make([][][]byte, len(paths))
	out := make([]Renewed, len(paths))
	for i, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		if seen[abs] {
			return nil, fmt.Errorf("%s is listed twice", p)
		}
		seen[abs] = true
		der, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read proof: %w", err)
		}
		rec, err := ers.Unmarshal(der)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		proof, err := verifyRecord(pub, nil, rec, roots, timeNow())
		if err != nil {
			return nil, fmt.Errorf("%s: cannot renew: %w", p, err)
		}
		n := len(rec.Stamps)
		if metas[i], err = json.Marshal(Meta{File: proof.File, Renewal: n}); err != nil {
			return nil, fmt.Errorf("encode metadata: %w", err)
		}
		groups[i] = [][]byte{merkle.Sum(rec.Stamps[n-1].TimeStamp), merkle.Sum(metas[i])}
		recs[i] = rec
		out[i] = Renewed{Path: p, File: proof.File}
	}
	err := sealBatch(ctx, k, groups, opts, func(s Seal, rhts [][][][]byte) error {
		for i, p := range paths {
			pl, err := stampPayload(s, metas[i])
			if err != nil {
				return err
			}
			rec := recs[i]
			rec.Stamps = append(rec.Stamps, ers.Stamp{ReducedHashtree: rhts[i], TimeStamp: s.TSAToken, Seal: pl})
			der, err := ers.Marshal(rec)
			if err != nil {
				return fmt.Errorf("encode evidence record: %w", err)
			}
			check, err := verifyRecord(pub, nil, rec, roots, timeNow())
			if err != nil {
				return fmt.Errorf("%s: renewed record does not verify, left unchanged: %w", p, err)
			}
			if err := replaceBytes(p, der); err != nil {
				return fmt.Errorf("%s: %w (renewed %d of %d proofs; run renew again for the rest)", p, err, i, len(paths))
			}
			out[i].Renewals, out[i].RenewBy = len(rec.Stamps)-1, check.RenewBy()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// replaceBytes atomically replaces path with b: a synced temp file in the
// same folder is renamed over it, so a crash leaves the old or new proof,
// never a mix.
func replaceBytes(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".qvault-tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	return err
}
