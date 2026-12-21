package pkcs11

import (
	"fmt"
	"syscall"
)

// native is the C layout on Windows: CK_ULONG (unsigned long) is 4 bytes and
// Cryptoki structs are packed to 1 byte (#pragma pack(push, cryptoki, 1)).
var native = layout{ulong: 4, fnBase: 2}

// loadLibrary opens a PKCS#11 module (DLL) and returns its C_GetFunctionList.
func loadLibrary(path string) (uintptr, error) {
	h, err := syscall.LoadLibrary(path)
	if err != nil {
		return 0, fmt.Errorf("load PKCS#11 module %s: %w", path, err)
	}
	fn, err := syscall.GetProcAddress(h, "C_GetFunctionList")
	if err != nil {
		return 0, fmt.Errorf("PKCS#11 module %s has no C_GetFunctionList: %w", path, err)
	}
	return fn, nil
}
