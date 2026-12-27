//go:build unix

package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
)

// peakMemory is the child's peak resident memory (Linux reports KB, macOS bytes).
func peakMemory(ps *os.ProcessState) string {
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok {
		return "-"
	}
	kb := ru.Maxrss
	if runtime.GOOS == "darwin" {
		kb /= 1024
	}
	return fmt.Sprintf("%d MB", kb/1024)
}
