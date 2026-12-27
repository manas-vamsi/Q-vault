//go:build linux || darwin || freebsd || openbsd || netbsd

package seal

import (
	"os"
	"syscall"
)

// tryLock takes an exclusive lock on f without waiting. The operating system
// drops it when the process ends, however it ends.
func tryLock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
