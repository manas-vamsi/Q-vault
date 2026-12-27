//go:build !unix

package main

import "os"

// ponytail: Windows peak memory needs GetProcessMemoryInfo on a live handle; measured on Linux instead.
func peakMemory(*os.ProcessState) string { return "-" }
