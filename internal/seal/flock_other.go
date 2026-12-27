//go:build !(windows || linux || darwin || freebsd || openbsd || netbsd)

package seal

import "os"

// ponytail: no file locks here (the browser verifier, which never seals).
func tryLock(*os.File) error { return nil }
