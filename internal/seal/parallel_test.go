package seal

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestParallel(t *testing.T) {
	t.Run("every index once", func(t *testing.T) {
		for _, n := range []int{0, 1, 7, 1000} {
			hits := make([]atomic.Int32, n)
			if err := parallel(n, func(i int) error { hits[i].Add(1); return nil }); err != nil {
				t.Fatal(err)
			}
			for i := range hits {
				if got := hits[i].Load(); got != 1 {
					t.Fatalf("n=%d: index %d ran %d times", n, i, got)
				}
			}
		}
	})
	t.Run("lowest failing index wins", func(t *testing.T) {
		// Indexes 3 and 700 fail; whichever goroutine fails first, the caller
		// must see index 3's error (index 3 is always handed out before 700).
		for range 20 {
			err := parallel(1000, func(i int) error {
				if i == 3 || i == 700 {
					return fmt.Errorf("bad %d", i)
				}
				return nil
			})
			if err == nil || err.Error() != "bad 3" {
				t.Fatalf("got %v, want bad 3", err)
			}
		}
	})
	t.Run("stops after a failure", func(t *testing.T) {
		var ran atomic.Int32
		err := parallel(100000, func(i int) error {
			ran.Add(1)
			return errors.New("disk full")
		})
		if err == nil {
			t.Fatal("want an error")
		}
		if got := int(ran.Load()); got > 2*fileWorkers {
			t.Fatalf("kept going after the first failure: %d calls", got)
		}
	})
}

// TestSealParallelKeepsFilesApart seals more files than there are workers, in
// nested folders, and checks each proof matches its own file and no other:
// a mix-up between workers would pair a proof with the wrong file.
func TestSealParallelKeepsFilesApart(t *testing.T) {
	files := map[string][]byte{}
	for i := range 3*fileWorkers + 5 {
		files[fmt.Sprintf("d%d/f%03d.txt", i%4, i)] = []byte(fmt.Sprintf("document %d", i))
	}
	pub, docs, proofs, res, err := sealFolder(t, files)
	if err != nil || len(res) != len(files) {
		t.Fatalf("sealed %d of %d: %v", len(res), len(files), err)
	}
	for i, s := range res {
		if i > 0 && res[i-1].File >= s.File {
			t.Fatalf("results out of order: %q then %q", res[i-1].File, s.File)
		}
		file := filepath.Join(docs, filepath.FromSlash(s.File))
		p, err := verifyT(pub, file, proofFor(t, proofs, s.File))
		if err != nil || p.File != s.File {
			t.Fatalf("%s: proof names %v, err %v", s.File, p, err)
		}
		other := res[(i+1)%len(res)].File
		if _, err := verifyT(pub, file, proofFor(t, proofs, other)); err == nil {
			t.Fatalf("%s verified against the proof of %s", s.File, other)
		}
	}
}
