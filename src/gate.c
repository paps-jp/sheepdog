/* gate.c - the small part of sheepdog that Windows loads into PowerShell (sheepdog-gate-1.dll).
 *
 * Right before PowerShell runs a script it shows it to the antivirus products of the PC (AMSI), each
 * of them a DLL inside that program, and waits for what they say. This is one of them. It knows no
 * rule and decides nothing: it hands the script to the monitoring service of this PC (gatekeep.c)
 * and passes the answer on.
 *
 * It is a guest in somebody else's program, and behaves like one:
 *   - it does not stand in the way of anybody's work: the program never waits longer than
 *     SD_GATE_WAIT_MS, and never falls over because of it
 *   - it never says "this is fine", only "nothing found" or "stop": the other products have their say
 *   - programs that are not PowerShell are let go at once
 *   - it writes no file, starts no thread, opens no network, loads nothing
 *   - the script goes to the service only: whoever else opened a pipe of that name does not get it
 *
 * Built by scripts\build-gate.bat for programs of 64 and of 32 bits. It is meant to stay as it is for
 * a long time: what is to be stopped is the service's business. */
#define _CRT_SECURE_NO_WARNINGS
#define COBJMACROS
#include <windows.h>
#include <amsi.h>
#include <string.h>
#include "gate.h"

#define GA_TRIES   3            /* so many answers in a row did not come: */
#define GA_REST_MS 30000        /* ...not asked for so long */

static const IID GA_UNKNOWN   = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const IID GA_FACTORY   = { 0x00000001, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const IID GA_PROVIDER  = { 0xb2cabfe3, 0xfe04, 0x42b1, { 0xa5, 0xdf, 0x08, 0xd4, 0x83, 0xd4, 0xd1, 0x25 } };
static const CLSID GA_CLASS   = { 0x8f3c2a51, 0x6b0d, 0x4e7a, { 0x9c, 0x44, 0x5d, 0x1e, 0x0a, 0x7b, 0x2f, 0x36 } };    /* SD_GATE_ID */

static volatile LONG g_ga_asked, g_ga_missed, g_ga_fell, g_ga_row;
static volatile LONG64 g_ga_rest;       /* not asked before this (GetTickCount64) */

/* --------------------------- the question --------------------------- */

static LONGLONG ga_now(void) {          /* microseconds */
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    return c.QuadPart / f.QuadPart * 1000000 + c.QuadPart % f.QuadPart * 1000000 / f.QuadPart;
}
static DWORD ga_left(LONGLONG end) { LONGLONG n = end - ga_now(); return n <= 0 ? 0 : (DWORD)((n + 999) / 1000); }

/* The other end is a service of this PC: in the session of the services, and the pipe belongs to
 * Windows itself or to the administrators (nobody else can make one that says so). */
static int ga_is_ours(HANDLE h) {
    union { SECURITY_DESCRIPTOR s; BYTE b[512]; } sd;
    PSID owner = NULL;
    BOOL usual;
    DWORD n = 0;
#ifndef GA_ANY_SESSION                  /* (a test is not a service) */
    ULONG session = 1;
    if (!GetNamedPipeServerSessionId(h, &session) || session != 0) return 0;
#endif
    if (!GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, &sd.s, sizeof sd, &n) || !GetSecurityDescriptorOwner(&sd.s, &owner, &usual) || !owner) return 0;
    return IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid);
}

/* All of it goes over before `end`, or 0. */
static int ga_move(HANDLE h, HANDLE ev, int out, void* p, DWORD n, LONGLONG end) {
    char* at = (char*)p;
    while (n) {
        OVERLAPPED o;
        DWORD done = 0;
        BOOL ok;
        memset(&o, 0, sizeof o);
        o.hEvent = ev;
        ok = out ? WriteFile(h, at, n, NULL, &o) : ReadFile(h, at, n, NULL, &o);
        if (!ok && GetLastError() != ERROR_IO_PENDING) return 0;
        if (!ok && WaitForSingleObject(ev, ga_left(end)) != WAIT_OBJECT_0) {
            CancelIoEx(h, &o);
            GetOverlappedResult(h, &o, &done, TRUE);        /* until Windows has let go of our memory */
            return 0;
        }
        if (!GetOverlappedResult(h, &o, &done, FALSE) || !done) return 0;
        at += done; n -= done;
    }
    return 1;
}

enum { GA_NOBODY, GA_LATE, GA_ANSWER };

/* identification only: the service learns who asks, and cannot act as them */
static int ga_ask(const SdGateAsk* q, const void* name, const void* text, SdGateSay* say) {
    LONGLONG end = ga_now() + SD_GATE_WAIT_MS * 1000;
    HANDLE h, ev;
    int r = GA_LATE;
    for (;;) {
        h = CreateFileW(SD_GATE_PIPE, FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE, 0, NULL, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY) return GA_NOBODY;
        if (!ga_left(end) || !WaitNamedPipeW(SD_GATE_PIPE, ga_left(end) + 1)) return GA_LATE;
    }
    if (!ga_is_ours(h)) { CloseHandle(h); return GA_NOBODY; }
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ev) {
        if (ga_move(h, ev, 1, (void*)q, sizeof *q, end) && ga_move(h, ev, 1, (void*)name, q->name, end)
            && ga_move(h, ev, 1, (void*)text, q->text, end) && ga_move(h, ev, 0, say, sizeof *say, end)) r = GA_ANSWER;
        CloseHandle(ev);
    }
    CloseHandle(h);
    return r;
}

/* --------------------------- one script --------------------------- */

static AMSI_RESULT ga_look(IAmsiStream* s) {
    static const wchar_t WHO[] = L"PowerShell";
    wchar_t app[256], name[SD_GATE_NAME + 1];
    PVOID at = NULL;
    ULONGLONG size = 0;
    ULONG got = 0;
    SdGateAsk q;
    SdGateSay say;
    LONG missed, fell;
    int i, r;
    memset(app, 0, sizeof app);
    if (FAILED(IAmsiStream_GetAttribute(s, AMSI_ATTRIBUTE_APP_NAME, sizeof app - sizeof app[0], (PBYTE)app, &got))) return AMSI_RESULT_NOT_DETECTED;
    for (i = 0; WHO[i]; i++) if ((app[i] | 32) != (WHO[i] | 32)) return AMSI_RESULT_NOT_DETECTED;
    if ((LONG64)GetTickCount64() < InterlockedCompareExchange64(&g_ga_rest, 0, 0)) { InterlockedIncrement(&g_ga_missed); return AMSI_RESULT_NOT_DETECTED; }
    if (FAILED(IAmsiStream_GetAttribute(s, AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof size, (PBYTE)&size, &got)) || size < sizeof(wchar_t)) return AMSI_RESULT_NOT_DETECTED;
    if (FAILED(IAmsiStream_GetAttribute(s, AMSI_ATTRIBUTE_CONTENT_ADDRESS, sizeof at, (PBYTE)&at, &got)) || !at) return AMSI_RESULT_NOT_DETECTED;
    memset(name, 0, sizeof name);
    if (FAILED(IAmsiStream_GetAttribute(s, AMSI_ATTRIBUTE_CONTENT_NAME, sizeof name - sizeof name[0], (PBYTE)name, &got))) name[0] = 0;

    memset(&q, 0, sizeof q);
    memset(&say, 0, sizeof say);
    q.magic = SD_GATE_MAGIC;
    q.flags = InterlockedIncrement(&g_ga_asked) == 1 ? SD_GATE_FIRST : 0;
    q.missed = (unsigned)(missed = g_ga_missed);
    q.fell = (unsigned)(fell = g_ga_fell);
    q.name = (unsigned)(wcslen(name) * sizeof name[0]);
    q.text = (unsigned)(size < SD_GATE_LETTERS * sizeof(wchar_t) ? size : SD_GATE_LETTERS * sizeof(wchar_t)) & ~1u;
    q.whole = size < 0xfffffffe ? (unsigned)size & ~1u : 0xfffffffe;
    r = ga_ask(&q, name, at, &say);
    if (r == GA_ANSWER) {
        InterlockedExchange(&g_ga_row, 0);
        InterlockedExchangeAdd(&g_ga_missed, -missed);
        InterlockedExchangeAdd(&g_ga_fell, -fell);
        return say.magic == SD_GATE_MAGIC && say.verdict == SD_GATE_STOP ? AMSI_RESULT_DETECTED : AMSI_RESULT_NOT_DETECTED;
    }
    if (q.flags) InterlockedExchange(&g_ga_asked, 0);       /* nobody has heard of it yet */
    InterlockedIncrement(&g_ga_missed);
    if (r == GA_LATE && InterlockedIncrement(&g_ga_row) >= GA_TRIES) {
        InterlockedExchange(&g_ga_row, 0);
        InterlockedExchange64(&g_ga_rest, (LONG64)GetTickCount64() + GA_REST_MS);
    }
    return AMSI_RESULT_NOT_DETECTED;
}

static AMSI_RESULT ga_guarded(IAmsiStream* s) {
    __try { return ga_look(s); }
    __except (EXCEPTION_EXECUTE_HANDLER) { InterlockedIncrement(&g_ga_fell); return AMSI_RESULT_NOT_DETECTED; }
}

/* --------------------------- as Windows wants it (COM) --------------------------- */

/* One object for everybody, and it is never freed: nothing in here is kept for a caller. */
static HRESULT STDMETHODCALLTYPE ga_query(IAntimalwareProvider* me, REFIID id, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!IsEqualIID(id, &GA_UNKNOWN) && !IsEqualIID(id, &GA_PROVIDER)) return E_NOINTERFACE;
    *out = me;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE ga_addref(IAntimalwareProvider* me) { (void)me; return 2; }
static ULONG STDMETHODCALLTYPE ga_release(IAntimalwareProvider* me) { (void)me; return 1; }
static HRESULT STDMETHODCALLTYPE ga_scan(IAntimalwareProvider* me, IAmsiStream* s, AMSI_RESULT* result) {
    DWORD err = GetLastError();
    (void)me;
    if (!s || !result) return E_INVALIDARG;
    *result = ga_guarded(s);
    SetLastError(err);
    return S_OK;
}
static void STDMETHODCALLTYPE ga_close(IAntimalwareProvider* me, ULONGLONG session) { (void)me; (void)session; }
static HRESULT STDMETHODCALLTYPE ga_name(IAntimalwareProvider* me, LPWSTR* name) {
    static const wchar_t N[] = L"sheepdog";
    (void)me;
    if (!name) return E_POINTER;
    *name = (LPWSTR)CoTaskMemAlloc(sizeof N);
    if (!*name) return E_OUTOFMEMORY;
    memcpy(*name, N, sizeof N);
    return S_OK;
}
static IAntimalwareProviderVtbl g_ga_vtbl = { ga_query, ga_addref, ga_release, ga_scan, ga_close, ga_name };
static IAntimalwareProvider g_ga_provider = { &g_ga_vtbl };

static HRESULT STDMETHODCALLTYPE gf_query(IClassFactory* me, REFIID id, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!IsEqualIID(id, &GA_UNKNOWN) && !IsEqualIID(id, &GA_FACTORY)) return E_NOINTERFACE;
    *out = me;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE gf_addref(IClassFactory* me) { (void)me; return 2; }
static ULONG STDMETHODCALLTYPE gf_release(IClassFactory* me) { (void)me; return 1; }
static HRESULT STDMETHODCALLTYPE gf_create(IClassFactory* me, IUnknown* outer, REFIID id, void** out) {
    (void)me;
    if (out) *out = NULL;
    return outer ? CLASS_E_NOAGGREGATION : ga_query(&g_ga_provider, id, out);
}
static HRESULT STDMETHODCALLTYPE gf_lock(IClassFactory* me, BOOL lock) { (void)me; (void)lock; return S_OK; }
static IClassFactoryVtbl g_gf_vtbl = { gf_query, gf_addref, gf_release, gf_create, gf_lock };
static IClassFactory g_gf = { &g_gf_vtbl };

STDAPI DllGetClassObject(REFCLSID id, REFIID iid, LPVOID* out) {
    if (out) *out = NULL;
    return IsEqualCLSID(id, &GA_CLASS) ? gf_query(&g_gf, iid, out) : CLASS_E_CLASSNOTAVAILABLE;
}
STDAPI DllCanUnloadNow(void) { return S_FALSE; }

BOOL WINAPI DllMain(HINSTANCE dll, DWORD why, LPVOID more) {
    (void)more;
    if (why == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(dll);
    return TRUE;
}
