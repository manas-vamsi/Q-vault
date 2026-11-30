package lock

import (
	"crypto/hpke"
	"errors"
	"io"
)

// errRekeyStopped marks a decrypt that was cut off because encrypt quit.
var errRekeyStopped = errors.New("lock: re-encryption stopped")

// Rekey re-encrypts a locked file under a brand-new data key for exactly the
// keys in to: anyone not listed loses access to this file from now on (it
// can't take back copies they already opened). The owner must be able to
// open the file. The recipient list comes from the caller, never from the
// file's own header, which an attacker could have padded.
//
// If verify is set, the original must carry a valid author signature by
// that key; this matters before re-signing (author set), because the person
// losing access holds the old data key and may have replaced the content.
// If author is set the new file is signed by author, otherwise it is
// unsigned. It returns what the original file said about itself.
func Rekey(w io.Writer, r io.Reader, owner hpke.PrivateKey, to []hpke.PublicKey, author Author, verify AuthorKey) (Opened, error) {
	d, err := openLocked(r, owner)
	if err != nil {
		return Opened{}, err
	}
	pr, pw := io.Pipe()
	type result struct {
		op  Opened
		err error
	}
	done := make(chan result, 1)
	go func() {
		op, err := d.copyTo(pw, verify)
		pw.CloseWithError(err) // a bad original stops the new file too
		done <- result{op, err}
	}()
	encErr := encrypt(w, pr, to, d.h.Fixed.Name, defaultChunk, author)
	pr.CloseWithError(errRekeyStopped) // unblock the decrypt if encrypt quit early
	res := <-done
	if res.err != nil && !errors.Is(res.err, errRekeyStopped) {
		return res.op, res.err
	}
	return res.op, encErr
}
