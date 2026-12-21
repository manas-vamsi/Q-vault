/* A fake PKCS#11 3.2 library for Q-Vault's tests. It does no cryptography:
 * C_Sign "signs" by echoing what it was given (mechanism, context, key,
 * message), so a test can check that every C struct crossed the Go/C
 * boundary intact. Types follow the OASIS headers, including the 1-byte
 * packing Cryptoki uses on Windows, so the C compiler computes the layouts
 * independently of the Go code under test.
 *
 * Token "qvault-test" (PIN 1234) holds: an ML-DSA-87 pair "seal-mldsa"
 * (id 01), an SLH-DSA-SHA2-128s pair "seal-slh", an RSA pair "rsa-key",
 * two private keys both labelled "dup", and an ML-DSA-65 pair "mldsa65".
 * Private keys are found only after C_Login. */
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#pragma pack(push, cryptoki, 1)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

typedef unsigned long CK_ULONG;
typedef CK_ULONG CK_RV;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG hedgeVariant; CK_BYTE *pContext; CK_ULONG ulContextLen; } CK_SIGN_ADDITIONAL_CONTEXT;
typedef struct { CK_BYTE major, minor; } CK_VERSION;
typedef struct {
	CK_BYTE label[32], manufacturerID[32], model[16], serialNumber[16];
	CK_ULONG flags, counts[10];
	CK_VERSION hardwareVersion, firmwareVersion;
	CK_BYTE utcTime[16];
} CK_TOKEN_INFO;
typedef struct { CK_VERSION version; void *fn[68]; } CK_FUNCTION_LIST;

#ifdef _WIN32
#pragma pack(pop, cryptoki)
#endif

#define CKR_OK 0x0
#define CKR_SLOT_ID_INVALID 0x3
#define CKR_ARGUMENTS_BAD 0x7
#define CKR_ATTRIBUTE_TYPE_INVALID 0x12
#define CKR_ATTRIBUTE_VALUE_INVALID 0x13
#define CKR_KEY_TYPE_INCONSISTENT 0x63
#define CKR_MECHANISM_PARAM_INVALID 0x71
#define CKR_OBJECT_HANDLE_INVALID 0x82
#define CKR_OPERATION_NOT_INITIALIZED 0x91
#define CKR_PIN_INCORRECT 0xa0
#define CKR_SESSION_HANDLE_INVALID 0xb3
#define CKR_USER_ALREADY_LOGGED_IN 0x100
#define CKR_BUFFER_TOO_SMALL 0x150
#define CKR_CRYPTOKI_NOT_INITIALIZED 0x190
#define CKR_CRYPTOKI_ALREADY_INITIALIZED 0x191

enum { SLOT = 7, OTHER_SLOT = 9, SESSION = 0x5e55 };

typedef struct {
	CK_ULONG cls, keyType, paramSet;
	const char *label;
	CK_BYTE id;
	CK_BYTE fill; /* public key bytes are fill repeated */
	CK_ULONG pubLen;
} Obj;

static const Obj objs[] = {
	{3, 0x4a, 3, "seal-mldsa", 1, 0, 0}, {2, 0x4a, 3, "seal-mldsa", 1, 0xa1, 2592},
	{3, 0x4b, 1, "seal-slh", 2, 0, 0},   {2, 0x4b, 1, "seal-slh", 2, 0xb2, 32},
	{3, 0x00, 0, "rsa-key", 3, 0, 0},    {2, 0x00, 0, "rsa-key", 3, 0xc3, 256},
	{3, 0x4a, 3, "dup", 4, 0, 0},        {3, 0x4a, 3, "dup", 5, 0, 0},
	{3, 0x4a, 2, "mldsa65", 6, 0, 0},    {2, 0x4a, 2, "mldsa65", 6, 0xd4, 1952},
};
#define NOBJ (sizeof objs / sizeof objs[0])

static int initialized, loggedIn, logins, sessions;
static CK_ULONG found[NOBJ], nfound, foundPos, signKey, signMech;
static CK_BYTE ctxBuf[256];
static CK_ULONG ctxLen, hedge;
static int hasParam, signActive;

static CK_ULONG getUlong(const CK_ATTRIBUTE *a, int *ok) {
	if (a->ulValueLen != sizeof(CK_ULONG) || !a->pValue) { *ok = 0; return 0; }
	return *(const CK_ULONG *)a->pValue;
}

static CK_RV Initialize(void *args) {
	if (args) return CKR_ARGUMENTS_BAD; /* Q-Vault passes NULL */
	if (initialized) return CKR_CRYPTOKI_ALREADY_INITIALIZED;
	initialized = 1;
	return CKR_OK;
}

static CK_RV GetSlotList(CK_BYTE present, CK_ULONG *list, CK_ULONG *count) {
	if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (present != 1 || !count) return CKR_ARGUMENTS_BAD;
	if (!list) { *count = 2; return CKR_OK; }
	if (*count < 2) { *count = 2; return CKR_BUFFER_TOO_SMALL; }
	list[0] = OTHER_SLOT; list[1] = SLOT; *count = 2;
	return CKR_OK;
}

static CK_RV GetTokenInfo(CK_ULONG slot, CK_TOKEN_INFO *info) {
	const char *l = slot == SLOT ? "qvault-test" : slot == OTHER_SLOT ? "other" : NULL;
	if (!l) return CKR_SLOT_ID_INVALID;
	memset(info, 0, sizeof *info);
	memset(info->label, ' ', 32);
	memcpy(info->label, l, strlen(l));
	return CKR_OK;
}

static CK_RV OpenSession(CK_ULONG slot, CK_ULONG flags, void *app, void *notify, CK_ULONG *h) {
	if (slot != SLOT) return CKR_SLOT_ID_INVALID;
	if (!(flags & 4) || app || notify || !h) return CKR_ARGUMENTS_BAD;
	*h = SESSION;
	sessions++;
	return CKR_OK;
}

/* All sessions share one handle; closing the last one logs out, as in a real token. */
static CK_RV CloseSession(CK_ULONG h) {
	if (h != SESSION || sessions == 0) return CKR_SESSION_HANDLE_INVALID;
	if (--sessions == 0) loggedIn = 0;
	return CKR_OK;
}

static CK_RV Login(CK_ULONG h, CK_ULONG user, CK_BYTE *pin, CK_ULONG len) {
	if (h != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (user != 1) return CKR_ARGUMENTS_BAD;
	logins++;
	if (loggedIn) return CKR_USER_ALREADY_LOGGED_IN;
	if (len != 4 || memcmp(pin, "1234", 4) != 0) return CKR_PIN_INCORRECT;
	loggedIn = 1;
	return CKR_OK;
}

static CK_RV FindObjectsInit(CK_ULONG h, CK_ATTRIBUTE *t, CK_ULONG n) {
	CK_ULONG i, j;
	if (h != SESSION) return CKR_SESSION_HANDLE_INVALID;
	nfound = foundPos = 0;
	for (i = 0; i < NOBJ; i++) {
		int match = !(objs[i].cls == 3 && !loggedIn);
		for (j = 0; j < n && match; j++) {
			int ok = 1;
			switch (t[j].type) {
			case 0x000: match = getUlong(&t[j], &ok) == objs[i].cls; break;
			case 0x100: match = getUlong(&t[j], &ok) == objs[i].keyType; break;
			case 0x003: match = t[j].ulValueLen == strlen(objs[i].label) && !memcmp(t[j].pValue, objs[i].label, t[j].ulValueLen); break;
			case 0x102: match = t[j].ulValueLen == 1 && ((CK_BYTE *)t[j].pValue)[0] == objs[i].id; break;
			default: return CKR_ATTRIBUTE_TYPE_INVALID;
			}
			if (!ok) return CKR_ATTRIBUTE_VALUE_INVALID;
		}
		if (match) found[nfound++] = i + 1;
	}
	return CKR_OK;
}

static CK_RV FindObjects(CK_ULONG h, CK_ULONG *out, CK_ULONG max, CK_ULONG *n) {
	if (h != SESSION) return CKR_SESSION_HANDLE_INVALID;
	*n = 0;
	while (foundPos < nfound && *n < max) out[(*n)++] = found[foundPos++];
	return CKR_OK;
}

static CK_RV FindObjectsFinal(CK_ULONG h) { return h == SESSION ? CKR_OK : CKR_SESSION_HANDLE_INVALID; }

static CK_RV GetAttributeValue(CK_ULONG h, CK_ULONG obj, CK_ATTRIBUTE *t, CK_ULONG n) {
	CK_ULONG i;
	if (h != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (obj < 1 || obj > NOBJ) return CKR_OBJECT_HANDLE_INVALID;
	const Obj *o = &objs[obj - 1];
	for (i = 0; i < n; i++) {
		CK_ULONG v, need;
		switch (t[i].type) {
		case 0x100: v = o->keyType; need = sizeof v; break;
		case 0x61d: v = o->paramSet; need = sizeof v; break;
		case 0x011: if (o->cls != 2) return CKR_ATTRIBUTE_TYPE_INVALID; need = o->pubLen; break;
		default: return CKR_ATTRIBUTE_TYPE_INVALID;
		}
		if (!t[i].pValue) { t[i].ulValueLen = need; continue; }
		if (t[i].ulValueLen < need) return CKR_BUFFER_TOO_SMALL;
		if (t[i].type == 0x011) memset(t[i].pValue, o->fill, need);
		else memcpy(t[i].pValue, &v, need);
		t[i].ulValueLen = need;
	}
	return CKR_OK;
}

static CK_RV SignInit(CK_ULONG h, CK_MECHANISM *m, CK_ULONG key) {
	if (h != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (key < 1 || key > NOBJ || objs[key - 1].cls != 3) return CKR_OBJECT_HANDLE_INVALID;
	if ((m->mechanism == 0x1d) != (objs[key - 1].keyType == 0x4a) || (m->mechanism == 0x2e) != (objs[key - 1].keyType == 0x4b))
		return CKR_KEY_TYPE_INCONSISTENT;
	hasParam = m->pParameter != NULL;
	ctxLen = hedge = 0;
	if (hasParam) {
		const CK_SIGN_ADDITIONAL_CONTEXT *p = m->pParameter;
		if (m->ulParameterLen != sizeof *p || p->ulContextLen > 255 || (p->ulContextLen && !p->pContext))
			return CKR_MECHANISM_PARAM_INVALID;
		hedge = p->hedgeVariant;
		ctxLen = p->ulContextLen;
		memcpy(ctxBuf, p->pContext, ctxLen);
	} else if (m->ulParameterLen) {
		return CKR_MECHANISM_PARAM_INVALID;
	}
	signKey = key, signMech = m->mechanism, signActive = 1;
	return CKR_OK;
}

static void hex(char **w, const CK_BYTE *b, CK_ULONG n) {
	CK_ULONG i;
	for (i = 0; i < n; i++) *w += sprintf(*w, "%02x", b[i]);
}

static CK_RV Sign(CK_ULONG h, CK_BYTE *data, CK_ULONG len, CK_BYTE *sig, CK_ULONG *sigLen) {
	static char out[20000];
	char *w = out;
	if (h != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (!signActive) return CKR_OPERATION_NOT_INITIALIZED;
	if (len > 4096) return CKR_ARGUMENTS_BAD;
	w += sprintf(w, "mech=%lx;key=%s;param=%d;hedge=%lu;ctx=", (unsigned long)signMech, objs[signKey - 1].label, hasParam, (unsigned long)hedge);
	hex(&w, ctxBuf, ctxLen);
	w += sprintf(w, ";msg=");
	hex(&w, data, len);
	CK_ULONG n = (CK_ULONG)(w - out);
	if (!sig) { *sigLen = n; return CKR_OK; }
	if (*sigLen < n) { *sigLen = n; return CKR_BUFFER_TOO_SMALL; }
	memcpy(sig, out, n);
	*sigLen = n;
	signActive = 0;
	return CKR_OK;
}

static CK_FUNCTION_LIST list = {{3, 2}, {
	[0] = (void *)Initialize, [4] = (void *)GetSlotList, [6] = (void *)GetTokenInfo,
	[12] = (void *)OpenSession, [13] = (void *)CloseSession, [18] = (void *)Login,
	[24] = (void *)GetAttributeValue, [26] = (void *)FindObjectsInit, [27] = (void *)FindObjects,
	[28] = (void *)FindObjectsFinal, [42] = (void *)SignInit, [43] = (void *)Sign,
}};

EXPORT CK_RV C_GetFunctionList(CK_FUNCTION_LIST **pp) {
	if (!pp) return CKR_ARGUMENTS_BAD;
	*pp = &list;
	return CKR_OK;
}

/* For tests: how many times C_Login was called. */
EXPORT int fake_logins(void) { return logins; }
