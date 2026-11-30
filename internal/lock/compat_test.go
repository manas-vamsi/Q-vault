package lock

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestOpensFilesFromBeforeAuthorSignatures opens a file locked by the
// release before author signatures (commit 45c9338). Its key is a throwaway
// test key, committed on purpose. Unsigned files must keep opening.
func TestOpensFilesFromBeforeAuthorSignatures(t *testing.T) {
	dir := filepath.Join("testdata", "v1")
	k, err := LoadPrivateKey(filepath.Join(dir, "throwaway-test-lock-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	locked, _ := os.ReadFile(filepath.Join(dir, "old.txt.qvlock"))
	want, _ := os.ReadFile(filepath.Join(dir, "old.txt"))
	var out bytes.Buffer
	op, err := Decrypt(&out, bytes.NewReader(locked), k, nil)
	if err != nil || !bytes.Equal(out.Bytes(), want) || op.Name != "old.txt" || op.AuthorID != nil {
		t.Fatalf("old file: %+v %v", op, err)
	}
}
