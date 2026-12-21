// Package pkcs11 signs with ML-DSA-87 and SLH-DSA-SHA2-128s keys held in an
// HSM, through the HSM's PKCS#11 3.2 library (CKM_ML_DSA and CKM_SLH_DSA,
// whole message plus signing context). It loads the library without cgo
// and implements only the dozen Cryptoki calls Q-Vault needs.
//
// Keys are named by RFC 7512 URIs, e.g. pkcs11:token=qvault;object=sealing.
// The library path comes from QVAULT_PKCS11_MODULE, never from a key file:
// a key file that could name a library could make qvault run any code.
package pkcs11

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// Provider is the name stored in Q-Vault key files for PKCS#11 keys.
const Provider = "pkcs11"

// ModuleEnv names the environment variable holding the PKCS#11 library path.
const ModuleEnv = "QVAULT_PKCS11_MODULE"

// Algorithm is the kind of key found on the token.
type Algorithm string

const (
	MLDSA87    Algorithm = "ML-DSA-87"
	SLHDSA128s Algorithm = "SLH-DSA-SHA2-128s"
)

// PKCS#11 3.2 constants (OASIS pkcs11t.h).
const (
	ckaClass        = 0x000
	ckaLabel        = 0x003
	ckaValue        = 0x011
	ckaKeyType      = 0x100
	ckaID           = 0x102
	ckaParameterSet = 0x61d

	ckoPublicKey  = 2
	ckoPrivateKey = 3
	ckkMLDSA      = 0x4a
	ckkSLHDSA     = 0x4b
	ckmMLDSA      = 0x1d
	ckmSLHDSA     = 0x2e
	ckpMLDSA87    = 3
	ckpSLHDSA128s = 1 // CKP_SLH_DSA_SHA2_128S

	ckfSerialSession  = 0x4
	ckuUser           = 1
	ckhHedgePreferred = 0

	ckrOK                    = 0x000
	ckrFunctionNotSupported  = 0x054
	ckrPinIncorrect          = 0x0a0
	ckrUserAlreadyLoggedIn   = 0x100
	ckrAlreadyInitialized    = 0x191
	ckrMechanismInvalid      = 0x070
	ckrMechanismParamInvalid = 0x071
)

// Positions in CK_FUNCTION_LIST (unchanged since v2.x).
const (
	fnInitialize        = 0
	fnGetSlotList       = 4
	fnGetTokenInfo      = 6
	fnOpenSession       = 12
	fnCloseSession      = 13
	fnLogin             = 18
	fnGetAttributeValue = 24
	fnFindObjectsInit   = 26
	fnFindObjects       = 27
	fnFindObjectsFinal  = 28
	fnSignInit          = 42
	fnSign              = 43
)

// maxSignature is larger than any signature Q-Vault asks for
// (ML-DSA-87: 4627 bytes, SLH-DSA-SHA2-128s: 7856 bytes).
const maxSignature = 16 << 10

// Error is a Cryptoki return value other than CKR_OK.
type Error struct {
	Function string
	RV       uint64
}

var rvNames = map[uint64]string{
	ckrFunctionNotSupported: "CKR_FUNCTION_NOT_SUPPORTED", ckrPinIncorrect: "CKR_PIN_INCORRECT",
	ckrMechanismInvalid: "CKR_MECHANISM_INVALID", ckrMechanismParamInvalid: "CKR_MECHANISM_PARAM_INVALID",
	0x0a4: "CKR_PIN_LOCKED", 0x101: "CKR_USER_NOT_LOGGED_IN", 0x0e0: "CKR_TOKEN_NOT_PRESENT",
	0x063: "CKR_KEY_TYPE_INCONSISTENT", 0x0b5: "CKR_SESSION_READ_ONLY", 0x068: "CKR_KEY_FUNCTION_NOT_PERMITTED", 0x005: "CKR_GENERAL_ERROR",
}

func (e *Error) Error() string {
	name := rvNames[e.RV]
	if name == "" {
		name = "error"
	}
	return fmt.Sprintf("PKCS#11 %s failed: %s (0x%x)", e.Function, name, e.RV)
}

// PINFunc returns the user PIN of a token, asked only once per token.
type PINFunc func(token string) ([]byte, error)

// Key is a private key on a token, with its public key.
type Key struct {
	m       *module
	session uint64
	obj     uint64
	alg     Algorithm
	uri     string
	pub     []byte
}

// Algorithm reports the key's kind.
func (k *Key) Algorithm() Algorithm { return k.alg }

// URI is the key's canonical name, as stored in key files.
func (k *Key) URI() string { return k.uri }

// PublicKey is the raw FIPS 204 or FIPS 205 public key.
func (k *Key) PublicKey() []byte { return k.pub }

// SignWithContext signs msg with an ML-DSA-87 key under sigContext
// (CKM_ML_DSA with CK_SIGN_ADDITIONAL_CONTEXT).
func (k *Key) SignWithContext(ctx context.Context, msg []byte, sigContext string) ([]byte, error) {
	if k.alg != MLDSA87 {
		return nil, fmt.Errorf("PKCS#11 key %s is %s, not ML-DSA-87", k.uri, k.alg)
	}
	if sigContext == "" || len(sigContext) > 255 {
		return nil, errors.New("pkcs11: ML-DSA signing context must be 1 to 255 bytes")
	}
	return k.sign(ctx, msg, []byte(sigContext))
}

// SignMessage signs msg with an SLH-DSA key and an empty context
// (CKM_SLH_DSA without parameter).
func (k *Key) SignMessage(ctx context.Context, msg []byte) ([]byte, error) {
	if k.alg != SLHDSA128s {
		return nil, fmt.Errorf("PKCS#11 key %s is %s, not SLH-DSA-SHA2-128s", k.uri, k.alg)
	}
	return k.sign(ctx, msg, nil)
}

func (k *Key) sign(ctx context.Context, msg, sigContext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(msg) == 0 {
		return nil, errors.New("pkcs11: empty message")
	}
	m := k.m
	m.mu.Lock()
	defer m.mu.Unlock()
	var p runtime.Pinner
	defer p.Unpin()
	mech := uint64(ckmMLDSA)
	if k.alg == SLHDSA128s {
		mech = ckmSLHDSA
	}
	mechanism := m.l.triple(mech, nil, 0)
	if len(sigContext) > 0 {
		c := clone(sigContext)
		param := m.l.triple(ckhHedgePreferred, pin(&p, c), uint64(len(c)))
		mechanism = m.l.triple(mech, pin(&p, param), uint64(len(param)))
	}
	if err := m.ok("C_SignInit", fnSignInit, uintptr(k.session), addr(&p, mechanism), uintptr(k.obj)); err != nil {
		return nil, err
	}
	data := clone(msg)
	sig := make([]byte, maxSignature)
	sigLen := m.l.ulongBytes(maxSignature)
	if err := m.ok("C_Sign", fnSign, uintptr(k.session), addr(&p, data), uintptr(len(data)), addr(&p, sig), addr(&p, sigLen)); err != nil {
		return nil, err
	}
	n := m.l.getUlong(sigLen)
	if n == 0 || n > maxSignature {
		return nil, fmt.Errorf("PKCS#11 C_Sign returned a %d-byte signature", n)
	}
	return sig[:n], nil
}

// Open finds the private key named by uri (and its public key) on a token
// of the library at module, logging in with pin if needed.
func Open(uri, module string, pin PINFunc) (*Key, error) {
	u, err := ParseURI(uri)
	if err != nil {
		return nil, err
	}
	if module == "" {
		return nil, fmt.Errorf("set %s to your HSM's PKCS#11 library (for example /usr/lib/softhsm/libsofthsm2.so)", ModuleEnv)
	}
	if !filepath.IsAbs(module) {
		return nil, fmt.Errorf("%s must be an absolute path, not %q (a bare name is looked up in the library search path)", ModuleEnv, module)
	}
	m, err := loadModule(module)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	slot, err := m.findToken(u.Token)
	if err != nil {
		return nil, err
	}
	session, err := m.openSession(slot)
	if err != nil {
		return nil, err
	}
	k, err := m.findKey(session, slot, u, pin)
	if err != nil {
		m.call(fnCloseSession, uintptr(session))
		if m.sessions[slot] == 0 {
			delete(m.loggedIn, slot) // closing the last session logs the token out
		}
		return nil, err
	}
	m.sessions[slot]++
	return k, nil
}

func (m *module) findKey(session, slot uint64, u URI, pin PINFunc) (*Key, error) {
	if !m.loggedIn[slot] {
		if pin == nil {
			return nil, fmt.Errorf("token %q needs a PIN", u.Token)
		}
		code, err := pin(u.Token)
		if err != nil {
			return nil, err
		}
		var p runtime.Pinner
		c := clone(code)
		err = m.ok("C_Login", fnLogin, uintptr(session), ckuUser, addr(&p, c), uintptr(len(c)))
		p.Unpin()
		clear(c)
		if e := (*Error)(nil); errors.As(err, &e) && e.RV == ckrUserAlreadyLoggedIn {
			err = nil
		}
		if err != nil {
			return nil, err
		}
		m.loggedIn[slot] = true
	}
	priv, err := m.findOne(session, ckoPrivateKey, 0, u)
	if err != nil {
		return nil, err
	}
	keyType, err := m.ulongAttr(session, priv, ckaKeyType)
	if err != nil {
		return nil, err
	}
	var alg Algorithm
	var pset uint64
	var pubSize int
	switch keyType {
	case ckkMLDSA:
		alg, pset, pubSize = MLDSA87, ckpMLDSA87, 2592
	case ckkSLHDSA:
		alg, pset, pubSize = SLHDSA128s, ckpSLHDSA128s, 32
	default:
		return nil, fmt.Errorf("PKCS#11 key %s has key type 0x%x; Q-Vault needs ML-DSA (0x%x) or SLH-DSA (0x%x)", u, keyType, ckkMLDSA, ckkSLHDSA)
	}
	pubObj, err := m.findOne(session, ckoPublicKey, keyType, u)
	if err != nil {
		return nil, err
	}
	got, err := m.ulongAttr(session, pubObj, ckaParameterSet)
	if err != nil {
		return nil, err
	}
	if got != pset {
		return nil, fmt.Errorf("PKCS#11 key %s has parameter set 0x%x; Q-Vault needs %s (0x%x)", u, got, alg, pset)
	}
	pub, err := m.attr(session, pubObj, ckaValue)
	if err != nil {
		return nil, err
	}
	if len(pub) != pubSize {
		return nil, fmt.Errorf("PKCS#11 key %s: public key is %d bytes, %s needs %d", u, len(pub), alg, pubSize)
	}
	return &Key{m: m, session: session, obj: priv, alg: alg, uri: u.String(), pub: pub}, nil
}

// module is one loaded PKCS#11 library. Cryptoki is initialised without
// locking callbacks, so calls are made one at a time (mu).
type module struct {
	mu       sync.Mutex
	l        layout
	fns      unsafe.Pointer // CK_FUNCTION_LIST, owned by the library
	loggedIn map[uint64]bool
	sessions map[uint64]int // open sessions held by Keys, per slot
}

var (
	modulesMu sync.Mutex
	modules   = map[string]*module{}
)

// ponytail: modules are never finalised or unloaded; qvault is a short-lived
// command. A long-running service would call C_Finalize on shutdown.
func loadModule(path string) (*module, error) {
	modulesMu.Lock()
	defer modulesMu.Unlock()
	if m := modules[path]; m != nil {
		return m, nil
	}
	getFunctionList, err := loadLibrary(path)
	if err != nil {
		return nil, err
	}
	fl := make([]byte, 8) // receives CK_FUNCTION_LIST_PTR
	var p runtime.Pinner
	r1, _, _ := purego.SyscallN(getFunctionList, addr(&p, fl))
	p.Unpin()
	m := &module{l: native, loggedIn: map[uint64]bool{}, sessions: map[uint64]int{}}
	if rv := m.rv(r1); rv != ckrOK {
		return nil, &Error{"C_GetFunctionList", rv}
	}
	ptr := binary.LittleEndian.Uint64(fl)
	if ptr == 0 {
		return nil, errors.New("PKCS#11 C_GetFunctionList returned no function list")
	}
	m.fns = *(*unsafe.Pointer)(unsafe.Pointer(&ptr)) // C memory: not moved or freed by Go
	if err := m.ok("C_Initialize", fnInitialize, 0); err != nil {
		if e := (*Error)(nil); !errors.As(err, &e) || e.RV != ckrAlreadyInitialized {
			return nil, err
		}
	}
	modules[path] = m
	return m, nil
}

func (m *module) fn(i int) uintptr {
	b := unsafe.Slice((*byte)(unsafe.Add(m.fns, m.l.fnBase+8*i)), 8)
	return uintptr(binary.LittleEndian.Uint64(b))
}

// rv reads a CK_RV from a return register (only the low 4 bytes on Windows).
func (m *module) rv(r1 uintptr) uint64 {
	if m.l.ulong == 4 {
		return uint64(uint32(r1))
	}
	return uint64(r1)
}

func (m *module) call(i int, args ...uintptr) uint64 {
	f := m.fn(i)
	if f == 0 {
		return ckrFunctionNotSupported
	}
	r1, _, _ := purego.SyscallN(f, args...)
	return m.rv(r1)
}

func (m *module) ok(name string, i int, args ...uintptr) error {
	if rv := m.call(i, args...); rv != ckrOK {
		return &Error{name, rv}
	}
	return nil
}

// findToken returns the slot holding the one token labelled label.
func (m *module) findToken(label string) (uint64, error) {
	var p runtime.Pinner
	defer p.Unpin()
	count := m.l.ulongBytes(0)
	if err := m.ok("C_GetSlotList", fnGetSlotList, 1, 0, addr(&p, count)); err != nil {
		return 0, err
	}
	n := m.l.getUlong(count)
	if n == 0 || n > 1024 {
		return 0, fmt.Errorf("PKCS#11 library reports %d tokens", n)
	}
	slots := make([]byte, int(n)*m.l.ulong)
	if err := m.ok("C_GetSlotList", fnGetSlotList, 1, addr(&p, slots), addr(&p, count)); err != nil {
		return 0, err
	}
	var found []uint64
	var labels []string
	for i := 0; i < int(m.l.getUlong(count)) && i < int(n); i++ {
		slot := m.l.getUlong(slots[i*m.l.ulong:])
		info := make([]byte, 512) // CK_TOKEN_INFO; label[32] comes first
		if err := m.ok("C_GetTokenInfo", fnGetTokenInfo, uintptr(slot), addr(&p, info)); err != nil {
			continue
		}
		l := strings.TrimRight(string(info[:32]), " \x00")
		labels = append(labels, l)
		if l == label {
			found = append(found, slot)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return 0, fmt.Errorf("no PKCS#11 token labelled %q (found %q)", label, labels)
	}
	return 0, fmt.Errorf("%d PKCS#11 tokens are labelled %q; relabel them so the name is unique", len(found), label)
}

func (m *module) openSession(slot uint64) (uint64, error) {
	var p runtime.Pinner
	defer p.Unpin()
	h := m.l.ulongBytes(0)
	if err := m.ok("C_OpenSession", fnOpenSession, uintptr(slot), ckfSerialSession, 0, 0, addr(&p, h)); err != nil {
		return 0, err
	}
	return m.l.getUlong(h), nil
}

// findOne returns the one object of class (and key type, if not 0) that
// matches the URI's label and ID.
func (m *module) findOne(session, class, keyType uint64, u URI) (uint64, error) {
	var p runtime.Pinner
	defer p.Unpin()
	type attr struct {
		typ uint64
		val []byte
	}
	attrs := []attr{{ckaClass, m.l.ulongBytes(class)}}
	if keyType != 0 {
		attrs = append(attrs, attr{ckaKeyType, m.l.ulongBytes(keyType)})
	}
	if u.Object != "" {
		attrs = append(attrs, attr{ckaLabel, []byte(u.Object)})
	}
	if len(u.ID) > 0 {
		attrs = append(attrs, attr{ckaID, clone(u.ID)})
	}
	tmpl := make([]byte, 0, len(attrs)*m.l.tripleSize())
	for _, a := range attrs {
		tmpl = append(tmpl, m.l.triple(a.typ, pin(&p, a.val), uint64(len(a.val)))...)
	}
	if err := m.ok("C_FindObjectsInit", fnFindObjectsInit, uintptr(session), addr(&p, tmpl), uintptr(len(attrs))); err != nil {
		return 0, err
	}
	objs := make([]byte, 2*m.l.ulong)
	n := m.l.ulongBytes(0)
	err := m.ok("C_FindObjects", fnFindObjects, uintptr(session), addr(&p, objs), 2, addr(&p, n))
	if ferr := m.ok("C_FindObjectsFinal", fnFindObjectsFinal, uintptr(session)); err == nil {
		err = ferr
	}
	if err != nil {
		return 0, err
	}
	kind := "private"
	if class == ckoPublicKey {
		kind = "public"
	}
	switch m.l.getUlong(n) {
	case 1:
		return m.l.getUlong(objs), nil
	case 0:
		return 0, fmt.Errorf("no %s key matching %s on the token", kind, u)
	}
	return 0, fmt.Errorf("more than one %s key matches %s; add an id= to the URI", kind, u)
}

// attr reads one attribute value of any length.
func (m *module) attr(session, obj, typ uint64) ([]byte, error) {
	var p runtime.Pinner
	defer p.Unpin()
	tmpl := m.l.triple(typ, nil, 0)
	if err := m.ok("C_GetAttributeValue", fnGetAttributeValue, uintptr(session), uintptr(obj), addr(&p, tmpl), 1); err != nil {
		return nil, err
	}
	n := m.l.getUlong(tmpl[m.l.ulong+8:])
	if n == 0 || n > 1<<16 {
		return nil, fmt.Errorf("PKCS#11 attribute 0x%x is unavailable (length %d)", typ, int64(n))
	}
	val := make([]byte, n)
	tmpl = m.l.triple(typ, pin(&p, val), n)
	if err := m.ok("C_GetAttributeValue", fnGetAttributeValue, uintptr(session), uintptr(obj), addr(&p, tmpl), 1); err != nil {
		return nil, err
	}
	got := m.l.getUlong(tmpl[m.l.ulong+8:])
	if got > n {
		return nil, fmt.Errorf("PKCS#11 attribute 0x%x: library reported %d bytes for a %d-byte buffer", typ, int64(got), n)
	}
	return val[:got], nil
}

func (m *module) ulongAttr(session, obj, typ uint64) (uint64, error) {
	v, err := m.attr(session, obj, typ)
	if err != nil {
		return 0, err
	}
	if len(v) != m.l.ulong {
		return 0, fmt.Errorf("PKCS#11 attribute 0x%x is %d bytes, not a CK_ULONG", typ, len(v))
	}
	return m.l.getUlong(v), nil
}

// pin pins b's memory for C and returns its address (nil for empty b).
func pin(p *runtime.Pinner, b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	p.Pin(&b[0])
	return unsafe.Pointer(&b[0])
}

func addr(p *runtime.Pinner, b []byte) uintptr { return uintptr(pin(p, b)) }

func clone(b []byte) []byte { return append([]byte(nil), b...) }

// URI names a key on a token (RFC 7512 path attributes token, object, id).
type URI struct {
	Token, Object string
	ID            []byte
}

// ParseURI reads a pkcs11: URI. Query attributes (module-path, pin-value)
// are refused: the library comes from QVAULT_PKCS11_MODULE and the PIN is
// asked for, never stored.
func ParseURI(s string) (URI, error) {
	var u URI
	s = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(s, "pkcs11:")
	if !ok {
		return u, fmt.Errorf("%q is not a pkcs11: URI (like pkcs11:token=qvault;object=sealing)", s)
	}
	if strings.ContainsAny(rest, "?#") {
		return u, fmt.Errorf("pkcs11 URI %q: query attributes are not used; set %s for the library and enter the PIN when asked", s, ModuleEnv)
	}
	for _, part := range strings.Split(rest, ";") {
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return u, fmt.Errorf("pkcs11 URI %q: %q is not name=value", s, part)
		}
		val, err := url.PathUnescape(v)
		if err != nil {
			return u, fmt.Errorf("pkcs11 URI %q: %w", s, err)
		}
		switch k {
		case "token":
			u.Token = val
		case "object":
			u.Object = val
		case "id":
			u.ID = []byte(val)
		case "type": // p11tool adds type=private; the class is chosen here
			if val != "private" && val != "public" {
				return u, fmt.Errorf("pkcs11 URI %q: type=%s is not a key", s, val)
			}
		default:
			return u, fmt.Errorf("pkcs11 URI %q: attribute %q is not supported (use token, object and id)", s, k)
		}
	}
	if u.Token == "" || (u.Object == "" && len(u.ID) == 0) {
		return u, fmt.Errorf("pkcs11 URI %q needs token= and object= (or id=)", s)
	}
	return u, nil
}

// String is the canonical form stored in key files.
func (u URI) String() string {
	s := "pkcs11:token=" + escape([]byte(u.Token))
	if u.Object != "" {
		s += ";object=" + escape([]byte(u.Object))
	}
	if len(u.ID) > 0 {
		s += ";id="
		for _, b := range u.ID {
			s += fmt.Sprintf("%%%02x", b)
		}
	}
	return s
}

// escape percent-encodes everything but RFC 3986 unreserved characters.
func escape(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			sb.WriteByte(c)
		} else {
			fmt.Fprintf(&sb, "%%%02X", c)
		}
	}
	return sb.String()
}
