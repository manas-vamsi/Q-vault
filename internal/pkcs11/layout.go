package pkcs11

import (
	"encoding/binary"
	"unsafe"
)

// layout is how a platform lays out Cryptoki C data. Structs are built by
// hand from bytes, because Go can't express Windows' 1-byte packing and
// CK_ULONG's size differs. All supported platforms are 64-bit little-endian.
type layout struct {
	ulong  int // sizeof(CK_ULONG): 8 on LP64, 4 on Windows
	fnBase int // offset of the first function pointer in CK_FUNCTION_LIST
}

func (l layout) putUlong(b []byte, v uint64) {
	if l.ulong == 4 {
		binary.LittleEndian.PutUint32(b, uint32(v))
		return
	}
	binary.LittleEndian.PutUint64(b, v)
}

func (l layout) getUlong(b []byte) uint64 {
	if l.ulong == 4 {
		return uint64(binary.LittleEndian.Uint32(b))
	}
	return binary.LittleEndian.Uint64(b)
}

// ulongBytes is a CK_ULONG value, as attribute values of type CK_ULONG
// (object class, key type, parameter set) are stored.
func (l layout) ulongBytes(v uint64) []byte {
	b := make([]byte, l.ulong)
	l.putUlong(b, v)
	return b
}

// triple encodes the {CK_ULONG; pointer; CK_ULONG} shape shared by
// CK_ATTRIBUTE, CK_MECHANISM and CK_SIGN_ADDITIONAL_CONTEXT. The caller
// must keep p's memory pinned while C can see it: a pointer stored in
// bytes is invisible to the garbage collector.
func (l layout) triple(a uint64, p unsafe.Pointer, n uint64) []byte {
	b := make([]byte, 2*l.ulong+8)
	l.putUlong(b, a)
	binary.LittleEndian.PutUint64(b[l.ulong:], uint64(uintptr(p)))
	l.putUlong(b[l.ulong+8:], n)
	return b
}

// tripleSize is the size of one triple, for arrays of attributes.
func (l layout) tripleSize() int { return 2*l.ulong + 8 }
