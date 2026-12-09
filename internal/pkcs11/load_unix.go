//go:build !windows

package pkcs11

import (
	"fmt"

	"github.com/ebitengine/purego"
)

// native is the C layout on Linux and macOS (LP64): CK_ULONG is 8 bytes and
// structs use natural alignment.
var native = layout{ulong: 8, fnBase: 8}

// loadLibrary opens a PKCS#11 module and returns its C_GetFunctionList.
// purego loads it without cgo, so release builds stay CGO_ENABLED=0.
func loadLibrary(path string) (uintptr, error) {
	h, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return 0, fmt.Errorf("load PKCS#11 module %s: %w", path, err)
	}
	fn, err := purego.Dlsym(h, "C_GetFunctionList")
	if err != nil {
		return 0, fmt.Errorf("PKCS#11 module %s has no C_GetFunctionList: %w", path, err)
	}
	return fn, nil
}
