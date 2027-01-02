/* gatekeep.c - the service's side of the part that sits in PowerShell (gate.c, gate.h).
 *
 * PowerShell shows a script before it runs it, and waits. Our part in it asks here, over a pipe: is
 * this one that is not to run? The rules with "respond = block" say so (scriptlook.c).
 *
 * Unless the management server says "stop" (gk_heartbeat), this only counts: whatever the rules say, the
 * answer is "go", and what would have been stopped is a number. So it is seen what ordinary work would
 * have met, and how long the programs wait, before anything is stopped. Once it says so:
 *
 *   - The script does not run, and the PowerShell that was to run it is ended: only the one piece is kept
 *     back, and the line behind it would run. It is ended before it has its answer where that is possible
 *     (gk_end). Only PowerShell itself, as Microsoft signed it, and only where it is a program of the very
 *     person who asked, with the same rights: whose number a program gives is no proof.
 *   - It is told of at once, as an important detection (gk_tell), with the places of the script that the
 *     rule is about. What Windows writes down about the same script is then not told again (sd_gate_stopped).
 *   - A script the organization looked at and lets run goes by its fingerprint: that text and no other.
 *     The list comes from the management server. Nobody at the PC can put one on it: who is talked into
 *     running such a script would be talked into that as well.
 *   - A PC used without registering has nobody to let one run again, and only counts.
 *
 * Always:
 *
 *   - Nothing of a script that runs is kept or written down here, neither its text nor where it came from:
 *     gate.tsv holds a line of numbers for each of the last 14 days, the log the name of the rule.
 *   - A handful of threads answer, each with its own end of the pipe, and nobody else's work is in
 *     their way. Who says nothing is let go.
 *   - Anybody may ask: what a program learns is whether its own script would run.
 *   - Windows is told about the part when the service begins (gk_on), and that is taken back with the
 *     removal, on the word of the management server ("gate": "off"), and when Windows wrote down that
 *     a program fell over in it: then this version is not used again on this PC. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <sddl.h>
#include <winevt.h>
#include <bcrypt.h>
#include "sheepdog.h"
#include "gate.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

#define GK_THREADS  4
#define GK_HEAR_MS  100             /* so long a program may take to say its question */
#define GK_BYE_MS   100             /* ...and to take the answer */
#define GK_DAYS     14
#define GK_SAVE_MS  (10 * 60 * 1000)
#define GK_NAMED    20              /* so many lines a day in the log say which rule */
#ifndef GK_HIVE                     /* a test has its own */
#define GK_HIVE     HKEY_LOCAL_MACHINE
#endif
#ifndef GK_SDDL
/* everybody may ask, also a program with few rights: read, write, and see whose pipe it is. Only Windows
 * and the administrators may make another end of it */
#define GK_SDDL     "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;WD)S:(ML;;NW;;;LW)"
#endif
#define GK_OWN_KEY  "SOFTWARE\\sheepdog"
#define GK_OFF      "GateOff"       /* "server", or the version that a program fell over in */
#define GK_STOPS    "GateStops"     /* "1" = the management server said "stop" */
#define GK_ALLOWED  200             /* scripts that are let run, at most */
#define GK_JOBS     32              /* stopped scripts that wait to be told of */
#define GK_TOLD     20              /* ...so many a minute are, at most: each of them is stopped all the same */
#define GK_MARKS    64
#ifndef GK_TELL                     /* a test listens itself */
#define GK_TELL     engine_tell
#endif

/* --------------------------- the counts --------------------------- */

enum { K_ALL, K_NEW, K_STOP, K_LIST, K_CUT, K_BROKEN, K_GONE, K_MISSED, K_FELL, K_1, K_10, K_50, K_MORE, K_MOST, K_STOPPED, K_LEFT, K_ALLOWED, K_COUNT };
static const char* const GK_NAMES[K_COUNT] = {
    "asked",
    "programs",     /* that asked for the first time */
    "would_stop",   /* a rule is about it */
    "lists",        /* what a module holds (.psd1): not looked at */
    "cut",          /* longer than what is handed over */
    "broken",       /* not a question as it should be, or not in time */
    "gone",         /* the program did not wait for the answer */
    "missed",       /* questions that got no answer, as the programs tell it */
    "fell",         /* ...and that ended in an exception */
    "ms_1",         /* answered within a millisecond, from the connection to the answer */
    "ms_10", "ms_50", "ms_more",
    "most_us",      /* the longest, in microseconds */
    "stopped",      /* kept from running (the ones before only counted) */
    "left",         /* ...where the program itself went on */
    "allowed" };    /* not stopped: on the list of those that are let run */
typedef struct { int day; long long n[K_COUNT]; } GkDay;

static HANDLE    g_gk_end, g_gk_ears[GK_THREADS], g_gk_pipes[GK_THREADS];
static SRWLOCK   g_gk_lock = SRWLOCK_INIT;
static GkDay     g_gk_days[GK_DAYS];
static int       g_gk_n, g_gk_said, g_gk_said_day;
static char      g_gk_path[MAX_PATH], g_gk_dir[MAX_PATH];

static int gk_today(void) { SYSTEMTIME t; GetLocalTime(&t); return t.wYear * 10000 + t.wMonth * 100 + t.wDay; }

/* today's numbers (the lock is held) */
static GkDay* gk_day(void) {
    int day = gk_today();
    if (!g_gk_n || g_gk_days[g_gk_n - 1].day != day) {
        if (g_gk_n == GK_DAYS) { memmove(g_gk_days, g_gk_days + 1, sizeof g_gk_days[0] * (GK_DAYS - 1)); g_gk_n--; }
        memset(&g_gk_days[g_gk_n], 0, sizeof g_gk_days[0]);
        g_gk_days[g_gk_n++].day = day;
    }
    return &g_gk_days[g_gk_n - 1];
}

static void gk_add(int what, long long n) {
    AcquireSRWLockExclusive(&g_gk_lock);
    gk_day()->n[what] += n;
    ReleaseSRWLockExclusive(&g_gk_lock);
}

static int gk_load(const char* path, GkDay* d) {
    FILE* f = fopen(path, "rb");
    char line[1024];
    int n = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        GkDay x = { 0 };
        char* p = line;
        char* end;
        int i;
        x.day = (int)strtol(p, &end, 10);
        if (end == p || x.day < 20200101 || x.day > 99991231) continue;     /* (the names, in the first line) */
        for (i = 0, p = end; i < K_COUNT; i++, p = end) { x.n[i] = strtoll(p, &end, 10); if (end == p || x.n[i] < 0) break; }
        if (i <= K_MOST) continue;              /* (1.0.3.7 wrote no more than these) */
        for (; i < K_COUNT; i++) x.n[i] = 0;
        if (n == GK_DAYS) { memmove(d, d + 1, sizeof *d * (GK_DAYS - 1)); n--; }
        d[n++] = x;
    }
    fclose(f);
    return n;
}

static void gk_save(void) {
    GkDay d[GK_DAYS];
    char tmp[MAX_PATH + 8];
    FILE* f;
    int i, k, n, ok;
    AcquireSRWLockShared(&g_gk_lock);
    n = g_gk_n;
    memcpy(d, g_gk_days, sizeof d);
    ReleaseSRWLockShared(&g_gk_lock);
    if (!n || !g_gk_path[0]) return;
    snprintf(tmp, sizeof tmp, "%s.tmp", g_gk_path);
    f = fopen(tmp, "wb");
    if (!f) return;
    fprintf(f, "day");
    for (k = 0; k < K_COUNT; k++) fprintf(f, "\t%s", GK_NAMES[k]);
    for (i = 0; i < n; i++) { fprintf(f, "\n%d", d[i].day); for (k = 0; k < K_COUNT; k++) fprintf(f, "\t%lld", d[i].n[k]); }
    fprintf(f, "\n");
    ok = !ferror(f);
    if (fclose(f) != 0) ok = 0;
    if (!ok || !MoveFileExA(tmp, g_gk_path, MOVEFILE_REPLACE_EXISTING)) DeleteFileA(tmp);
}

/* --------------------------- one question --------------------------- */

static LONGLONG gk_now(void) {      /* microseconds */
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    return c.QuadPart / f.QuadPart * 1000000 + c.QuadPart % f.QuadPart * 1000000 / f.QuadPart;
}

/* Until it is done, `end` has come (microseconds; 0 = there is none), or the service goes. 0 = not done. */
static int gk_wait(HANDLE h, OVERLAPPED* o, BOOL ok, LONGLONG end, DWORD* done) {
    *done = 0;
    if (!ok) {
        HANDLE w[2];
        DWORD err = GetLastError();
        LONGLONG left = end ? end - gk_now() : 0;
        if (err == ERROR_PIPE_CONNECTED) return 1;
        if (err != ERROR_IO_PENDING) return 0;
        w[0] = o->hEvent; w[1] = g_gk_end;
        if (WaitForMultipleObjects(2, w, FALSE, !end ? INFINITE : left <= 0 ? 0 : (DWORD)((left + 999) / 1000)) != WAIT_OBJECT_0) {
            CancelIoEx(h, o);
            GetOverlappedResult(h, o, done, TRUE);
            return 0;
        }
    }
    return GetOverlappedResult(h, o, done, FALSE) != 0;
}

static int gk_move(HANDLE h, HANDLE ev, int out, void* p, DWORD n, LONGLONG end) {
    char* at = (char*)p;
    while (n) {
        OVERLAPPED o;
        DWORD done;
        memset(&o, 0, sizeof o);
        o.hEvent = ev;
        if (!gk_wait(h, &o, out ? WriteFile(h, at, n, NULL, &o) : ReadFile(h, at, n, NULL, &o), end, &done) || !done) return 0;
        at += done; n -= done;
    }
    return 1;
}

/* A question as it should be: every length of it comes from somebody else's program. */
static int gk_good(const SdGateAsk* q) {
    return q->magic == SD_GATE_MAGIC && q->name <= SD_GATE_NAME * sizeof(wchar_t) && !(q->name & 1)
        && q->text <= SD_GATE_LETTERS * sizeof(wchar_t) && !(q->text & 1) && q->whole >= q->text;
}

/* The list of what a module holds (.psd1): PowerShell reads it as data and runs nothing in it. */
static int gk_is_list(const wchar_t* name, size_t n) { return n > 5 && _wcsnicmp(name + n - 5, L".psd1", 5) == 0; }

/* The fingerprint of a script: SHA-256 of its letters as they were handed over. */
static int gk_hash(const void* p, DWORD n, char hex[65]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    unsigned char d[32];
    int ok, i;
    hex[0] = 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) return 0;
    ok = BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) >= 0 && BCryptHashData(h, (PUCHAR)p, n, 0) >= 0 && BCryptFinishHash(h, d, sizeof d, 0) >= 0;
    if (h) BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    for (i = 0; ok && i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", d[i]);
    return ok;
}

/* ---- the scripts that are let run ---- */

static char          g_gk_list[GK_ALLOWED][65];     /* (g_gk_lock) */
static int           g_gk_list_n;
static char          g_gk_list_path[MAX_PATH];
static volatile LONG g_gk_stops;                    /* 1 = what a rule says is done; 0 = it is counted */

/* The fingerprints in `text`, whatever stands between them. */
static int gk_list_read(const char* text, char to[][65]) {
    int n = 0;
    while (*text && n < GK_ALLOWED) {
        size_t w = strspn(text, "0123456789abcdef");
        if (w == 64) { memcpy(to[n], text, 64); to[n++][64] = 0; }
        text += w ? w : 1;
    }
    return n;
}

static void gk_list_load(void) {
    static char buf[GK_ALLOWED * 66 + 1];
    FILE* f = g_gk_list_path[0] ? fopen(g_gk_list_path, "rb") : NULL;
    size_t n = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
    if (f) fclose(f);
    buf[n] = 0;
    AcquireSRWLockExclusive(&g_gk_lock);
    g_gk_list_n = gk_list_read(buf, g_gk_list);
    ReleaseSRWLockExclusive(&g_gk_lock);
}

/* This is the list from now on ("" = none). Kept in the folder that only Windows and the administrators write in. */
static void gk_list_take(const char* text) {
    static char now[GK_ALLOWED][65];                /* (the thread that hears the server, and no other) */
    char tmp[MAX_PATH + 8];
    FILE* f;
    int n = gk_list_read(text, now), i, same, ok;
    AcquireSRWLockExclusive(&g_gk_lock);
    same = n == g_gk_list_n && memcmp(now, g_gk_list, (size_t)n * sizeof now[0]) == 0;
    if (!same) { memcpy(g_gk_list, now, sizeof now); g_gk_list_n = n; }
    ReleaseSRWLockExclusive(&g_gk_lock);
    if (same) return;
    sd_log("gate: %d script(s) are let run that a rule would stop", n);
    if (!g_gk_list_path[0]) return;
    if (!n) { DeleteFileA(g_gk_list_path); return; }
    snprintf(tmp, sizeof tmp, "%s.tmp", g_gk_list_path);
    f = fopen(tmp, "wb");
    if (!f) return;
    for (i = 0; i < n; i++) fprintf(f, "%s\n", now[i]);
    ok = !ferror(f);
    if (fclose(f) != 0) ok = 0;
    if (!ok || !MoveFileExA(tmp, g_gk_list_path, MOVEFILE_REPLACE_EXISTING)) DeleteFileA(tmp);
}

static int gk_allowed(const char* hex) {
    int i, yes = 0;
    AcquireSRWLockShared(&g_gk_lock);
    for (i = 0; i < g_gk_list_n && !yes; i++) yes = strcmp(g_gk_list[i], hex) == 0;
    ReleaseSRWLockShared(&g_gk_lock);
    return yes;
}

/* ---- what was stopped ---- */

typedef struct {
    char id[64], hash[65];          /* the rule; the script's fingerprint ("" = there is more of it than came) */
    DWORD pid;                      /* who asked, as Windows has it of the pipe */
    HANDLE p;                       /* ...that program; NULL = it cannot be had */
    int own;                        /* 1 = it is a program of the one who asked, with the same rights */
    int ended;                      /* 1 = Windows was told to end it */
    wchar_t image[1024];
    FILETIME seen;
    int cut;
    size_t n;
    wchar_t* name;                  /* what the script calls its file, behind the text */
    wchar_t text[1];
} GkJob;

static struct { unsigned long pid; unsigned bytes; unsigned long long sum; ULONGLONG at; } g_gk_marks[GK_MARKS];
static int     g_gk_mark_at;
static SRWLOCK g_gk_mark_lock = SRWLOCK_INIT;

static unsigned long long gk_sum(const void* text, size_t letters) {        /* (of the beginning: what Windows writes down may be shorter) */
    const unsigned char* c = (const unsigned char*)text;
    unsigned long long h = 1469598103934665603ULL;
    size_t i, n = (letters < 512 ? letters : 512) * sizeof(wchar_t);
    for (i = 0; i < n; i++) { h ^= c[i]; h *= 1099511628211ULL; }
    return h;
}

static void gk_mark(unsigned long pid, unsigned bytes, const void* text, size_t n) {
    AcquireSRWLockExclusive(&g_gk_mark_lock);
    g_gk_marks[g_gk_mark_at].pid = pid; g_gk_marks[g_gk_mark_at].bytes = bytes;
    g_gk_marks[g_gk_mark_at].sum = gk_sum(text, n); g_gk_marks[g_gk_mark_at].at = GetTickCount64();
    g_gk_mark_at = (g_gk_mark_at + 1) % GK_MARKS;
    ReleaseSRWLockExclusive(&g_gk_mark_lock);
}

int sd_gate_stopped(unsigned long pid, unsigned bytes, const void* text, size_t n) {
    unsigned long long sum = gk_sum(text, n);
    ULONGLONG now = GetTickCount64();
    int i, yes = 0;
    AcquireSRWLockShared(&g_gk_mark_lock);
    for (i = 0; i < GK_MARKS && !yes; i++)
        yes = g_gk_marks[i].at && now - g_gk_marks[i].at < 10 * 60 * 1000 && g_gk_marks[i].pid == pid && g_gk_marks[i].bytes == bytes && g_gk_marks[i].sum == sum;
    ReleaseSRWLockShared(&g_gk_mark_lock);
    return yes;
}

/* Whose a token is, and how much it may do. */
typedef struct { unsigned char sid[SECURITY_MAX_SID_SIZE]; DWORD level, boxed; } GkWho;
static int gk_who(HANDLE tok, GkWho* w) {
    union { TOKEN_USER u; TOKEN_MANDATORY_LABEL l; unsigned char b[256]; } t;
    DWORD n = 0;
    memset(w, 0, sizeof *w);
    if (!GetTokenInformation(tok, TokenUser, &t, sizeof t, &n) || !CopySid(sizeof w->sid, w->sid, t.u.User.Sid)) return 0;
    if (!GetTokenInformation(tok, TokenIntegrityLevel, &t, sizeof t, &n)) return 0;
    w->level = *GetSidSubAuthority(t.l.Label.Sid, (DWORD)(*GetSidSubAuthorityCount(t.l.Label.Sid) - 1));
    return GetTokenInformation(tok, TokenIsAppContainer, &w->boxed, sizeof w->boxed, &n) != 0;
}

/* Who is at the other end: the program, when it is really one of theirs. (The question has been read: before that Windows does not say.) */
static void gk_asker(HANDLE pipe, GkJob* j) {
    FILETIME born, x[3];
    HANDLE tok;
    GkWho a, b;
    DWORD cap = sizeof j->image / sizeof j->image[0];
    int got = 0;
    if (!GetNamedPipeClientProcessId(pipe, &j->pid) || j->pid < 8 || j->pid == GetCurrentProcessId()) return;
    if (ImpersonateNamedPipeClient(pipe)) {
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok)) { got = gk_who(tok, &a); CloseHandle(tok); }
        if (!RevertToSelf()) SetThreadToken(NULL, NULL);
    }
    j->p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, j->pid);
    if (!j->p) return;
    if (!QueryFullProcessImageNameW(j->p, 0, j->image, &cap)) j->image[0] = 0;
    if (!got || !GetProcessTimes(j->p, &born, &x[0], &x[1], &x[2]) || CompareFileTime(&born, &j->seen) > 0) return;      /* (its number belongs to a later one) */
    if (!OpenProcessToken(j->p, TOKEN_QUERY, &tok)) return;
    j->own = gk_who(tok, &b) && EqualSid(a.sid, b.sid) && a.level == b.level && a.boxed == b.boxed;
    CloseHandle(tok);
}

/* PowerShell itself: 1 = yes, as Microsoft signed it, 0 = no, -1 = not known yet. Only the thread that
 * tells asks Windows (`look`): that can take longer than a program waits. */
static struct { wchar_t path[MAX_PATH]; WIN32_FILE_ATTRIBUTE_DATA at; int is; } g_gk_ps[8];
static int     g_gk_ps_at;
static SRWLOCK g_gk_ps_lock = SRWLOCK_INIT;
static int gk_same_file(const WIN32_FILE_ATTRIBUTE_DATA* a, const WIN32_FILE_ATTRIBUTE_DATA* b) {
    return a->nFileSizeLow == b->nFileSizeLow && a->nFileSizeHigh == b->nFileSizeHigh && CompareFileTime(&a->ftLastWriteTime, &b->ftLastWriteTime) == 0
        && CompareFileTime(&a->ftCreationTime, &b->ftCreationTime) == 0;
}
static int gk_is_ps(const wchar_t* image, int look) {
    static SdTrust trust;
    const wchar_t* leaf = wcsrchr(image, L'\\');
    WIN32_FILE_ATTRIBUTE_DATA at;
    char org[SD_APP_ORGSZ];
    int i, is = -1, kind = SD_APPK_OTHER;
    if (!leaf || (_wcsicmp(leaf + 1, L"powershell.exe") != 0 && _wcsicmp(leaf + 1, L"pwsh.exe") != 0)) return 0;
    if (wcslen(image) >= MAX_PATH || !GetFileAttributesExW(image, GetFileExInfoStandard, &at)) return 0;
    AcquireSRWLockShared(&g_gk_ps_lock);
    for (i = 0; i < 8 && is < 0; i++) if (_wcsicmp(g_gk_ps[i].path, image) == 0 && gk_same_file(&g_gk_ps[i].at, &at)) is = g_gk_ps[i].is;
    ReleaseSRWLockShared(&g_gk_ps_lock);
    if (is >= 0 || !look) return is;
    is = sd_file_trust(&trust, image, org, sizeof org, &kind) == SD_SIG_OK && (kind == SD_APPK_MS || kind == SD_APPK_WINDOWS);
    sd_trust_close(&trust);
    memset(&trust, 0, sizeof trust);
    AcquireSRWLockExclusive(&g_gk_ps_lock);
    wcscpy(g_gk_ps[g_gk_ps_at].path, image);
    g_gk_ps[g_gk_ps_at].at = at; g_gk_ps[g_gk_ps_at].is = is;
    g_gk_ps_at = (g_gk_ps_at + 1) % 8;
    ReleaseSRWLockExclusive(&g_gk_ps_lock);
    return is;
}

static void gk_end(GkJob* j, int look) {
    if (!j->ended && j->p && j->own && gk_is_ps(j->image, look) == 1) j->ended = TerminateProcess(j->p, 1) || WaitForSingleObject(j->p, 0) == WAIT_OBJECT_0;
}

static void gk_drop(GkJob* j) { if (j->p) CloseHandle(j->p); free(j); }

static GkJob*  g_gk_jobs[GK_JOBS];
static int     g_gk_jobs_n;
static SRWLOCK g_gk_jobs_lock = SRWLOCK_INIT;
static HANDLE  g_gk_more;

static void gk_hand(GkJob* j) {
    int ok;
    AcquireSRWLockExclusive(&g_gk_jobs_lock);
    ok = g_gk_jobs_n < GK_JOBS;
    if (ok) g_gk_jobs[g_gk_jobs_n++] = j;
    ReleaseSRWLockExclusive(&g_gk_jobs_lock);
    if (ok) { SetEvent(g_gk_more); return; }
    gk_end(j, 0);
    gk_drop(j);
}

static GkJob* gk_next(void) {
    GkJob* j = NULL;
    AcquireSRWLockExclusive(&g_gk_jobs_lock);
    if (g_gk_jobs_n) { j = g_gk_jobs[0]; memmove(g_gk_jobs, g_gk_jobs + 1, sizeof g_gk_jobs[0] * (size_t)--g_gk_jobs_n); }
    ReleaseSRWLockExclusive(&g_gk_jobs_lock);
    return j;
}

static void gk_field(SdEvent* e, const char* name, const char* val) {
    if (!val[0] || e->field_count >= SD_MAX_FIELDS) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, val);
    e->field_count++;
}
static void gk_field_w(SdEvent* e, const char* name, const wchar_t* val) {
    char v[SD_MAX_VALUE];
    if (WideCharToMultiByte(CP_UTF8, 0, val, -1, v, sizeof v, NULL, NULL) > 0) gk_field(e, name, v);
}

/* It was stopped: written down, sent, shown. The rules about scripts only record as long as they are on
 * trial, and say "low"; one that was stopped is important. */
static void gk_tell(const GkJob* j, int act) {
    static SdRule r;                                /* (the telling thread alone, as all below) */
    SdEvent* e = (SdEvent*)calloc(1, sizeof *e);
    SYSTEMTIME st;
    char num[16], image[SD_MAX_VALUE];
    unsigned long up;
    int i;
    if (!e) return;
    memset(&r, 0, sizeof r);
    sd_copy(r.id, sizeof r.id, j->id);
    sd_copy(r.title, sizeof r.title, "PowerShell script");
    sd_copy(r.level, sizeof r.level, "high");
    sd_copy(r.category, sizeof r.category, SD_SCRIPT_CATEGORY);
    sd_copy(e->category, sizeof e->category, SD_SCRIPT_CATEGORY);
    sd_computer_name(e->host, sizeof e->host);
    FileTimeToSystemTime(&j->seen, &st);
    snprintf(e->time, sizeof e->time, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    gk_field_w(e, "Image", j->image);
    snprintf(num, sizeof num, "%lu", j->pid);
    gk_field(e, "ProcessId", num);
    gk_field_w(e, "ScriptPath", j->name);
    gk_field(e, "ScriptHash", j->hash);
    if (j->cut) gk_field(e, "ScriptCut", "yes");
    gk_field(e, SD_SCRIPT_FIELD, " ");              /* what the rule is about is put in here */
    sd_script_caught(j->text, j->n, j->cut, &r, e);
    for (i = 0; i < 10 && g_who_live && !sd_proc_parent(j->pid, &up, image, sizeof image); i++)     /* (one that has only just begun: the sensor is about to say what started it) */
        if (WaitForSingleObject(g_gk_end, 50) == WAIT_OBJECT_0) break;
    GK_TELL(&r, e, act);
    free(e);
}

static void gk_finish(GkJob* j) {
    static ULONGLONG from;
    static int told, kept;
    ULONGLONG now = GetTickCount64();
    int gone = 0;
    gk_end(j, 1);
    if (j->ended) gone = WaitForSingleObject(j->p, 3000) == WAIT_OBJECT_0;      /* (one that ended by itself did what it wanted before) */
    if (!gone && j->ended && response_kill(j->pid) == 0) gone = WaitForSingleObject(j->p, 3000) == WAIT_OBJECT_0;
    if (!gone) gk_add(K_LEFT, 1);
    if (!from || now - from >= 60000) { if (kept) sd_log("gate: %d more were stopped in that minute", kept); from = now; told = kept = 0; }
    if (told >= GK_TOLD) { kept++; gk_drop(j); return; }
    told++;
    sd_log("gate: a script was stopped (%s), and %s", j->id, gone ? "the program that was to run it was ended" : "the program itself goes on");
    gk_tell(j, gone ? SD_ACT_SCRIPT : SD_ACT_SCRIPT_ONLY);
    gk_drop(j);
}

static DWORD WINAPI gk_teller(LPVOID arg) {
    static const wchar_t* const PLACES[] = { L"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", L"%SystemRoot%\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe", L"%ProgramFiles%\\PowerShell\\7\\pwsh.exe" };
    wchar_t p[MAX_PATH];
    HANDLE w[2];
    GkJob* j;
    int i;
    (void)arg;
    w[0] = g_gk_end; w[1] = g_gk_more;
    for (i = 0; i < 3; i++) if (ExpandEnvironmentStringsW(PLACES[i], p, MAX_PATH)) gk_is_ps(p, 1);        /* known before the first is asked about */
    while (WaitForMultipleObjects(2, w, FALSE, INFINITE) == WAIT_OBJECT_0 + 1) while ((j = gk_next()) != NULL) gk_finish(j);
    while ((j = gk_next()) != NULL) gk_finish(j);   /* (what was stopped is told of, also when the service goes) */
    return 0;
}

/* The verdict; *out = what is to be done about it besides (stopped), or NULL. */
static int gk_judge(HANDLE pipe, const FILETIME* seen, const SdGateAsk* q, const wchar_t* name, const wchar_t* text, GkJob** out) {
    char id[64] = "", hash[65] = "";
    size_t n = q->text / sizeof *text, m = q->name / sizeof *name;
    int stop = 0, list = gk_is_list(name, m), say = 0, real = 0, let = 0, cut = q->whole > q->text;
    if (!list) stop = sd_script_stops(text, n, cut, id);
    if (stop && g_gk_stops) {
        if (!cut) let = gk_hash(text, q->text, hash) && gk_allowed(hash);
        real = !let;
    }
    if (real) {
        GkJob* j = (GkJob*)calloc(1, sizeof *j + (n + m + 2) * sizeof(wchar_t));
        if (j) {
            strcpy(j->id, id); strcpy(j->hash, hash);
            j->seen = *seen; j->cut = cut; j->n = n;
            memcpy(j->text, text, n * sizeof *text);
            j->name = j->text + n + 1;
            memcpy(j->name, name, m * sizeof *name);
            gk_asker(pipe, j);
            gk_mark(j->pid, q->whole, text, n);
            gk_end(j, 0);           /* it waits for the answer: nothing behind this script runs any more */
            *out = j;
        }
    }
    AcquireSRWLockExclusive(&g_gk_lock);
    {
        GkDay* d = gk_day();
        d->n[K_ALL]++;
        d->n[K_NEW] += q->flags & SD_GATE_FIRST ? 1 : 0;
        d->n[K_STOP] += stop;
        d->n[K_STOPPED] += real;
        d->n[K_ALLOWED] += let;
        d->n[K_LIST] += list;
        d->n[K_CUT] += q->whole > q->text;
        d->n[K_MISSED] += q->missed < 10000 ? q->missed : 10000;        /* (what a program says of itself) */
        d->n[K_FELL] += q->fell < 10000 ? q->fell : 10000;
        if (stop && !real) {
            if (g_gk_said_day != d->day) { g_gk_said_day = d->day; g_gk_said = 0; }
            say = g_gk_said < GK_NAMED;
            g_gk_said += say;
        }
    }
    ReleaseSRWLockExclusive(&g_gk_lock);
    if (say) sd_log(let ? "gate: a script ran that a rule would stop (%s): it is on the list of those that are let run" : "gate: a script would have been stopped (%s); it ran, they are only counted so far", id);
    return real ? SD_GATE_STOP : SD_GATE_GO;
}

static void gk_answer(HANDLE h, HANDLE ev, wchar_t* name, wchar_t* text) {
    LONGLONG from = gk_now(), took;
    SdGateAsk q;
    SdGateSay say;
    FILETIME seen;
    GkJob* j = NULL;
    char bye;
    GetSystemTimeAsFileTime(&seen);
    if (!gk_move(h, ev, 0, &q, sizeof q, from + GK_HEAR_MS * 1000) || !gk_good(&q)
        || !gk_move(h, ev, 0, name, q.name, from + GK_HEAR_MS * 1000) || !gk_move(h, ev, 0, text, q.text, from + GK_HEAR_MS * 1000)) { gk_add(K_BROKEN, 1); return; }
    say.magic = SD_GATE_MAGIC;
    say.verdict = (unsigned)gk_judge(h, &seen, &q, name, text, &j);
    if (!gk_move(h, ev, 1, &say, sizeof say, gk_now() + GK_BYE_MS * 1000) && !(j && j->ended)) gk_add(K_GONE, 1);
    if (j) gk_hand(j);
    took = gk_now() - from;
    AcquireSRWLockExclusive(&g_gk_lock);
    gk_day()->n[took <= 1000 ? K_1 : took <= 10000 ? K_10 : took <= 50000 ? K_50 : K_MORE]++;
    if (took > gk_day()->n[K_MOST]) gk_day()->n[K_MOST] = took;
    ReleaseSRWLockExclusive(&g_gk_lock);
    gk_move(h, ev, 0, &bye, 1, gk_now() + GK_BYE_MS * 1000);            /* until it has the answer and hangs up */
}

static DWORD WINAPI gk_ear(LPVOID arg) {
    HANDLE h = g_gk_pipes[(size_t)arg], ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wchar_t* name = (wchar_t*)malloc(SD_GATE_NAME * sizeof *name);
    wchar_t* text = (wchar_t*)malloc(SD_GATE_LETTERS * sizeof *text);
    while (ev && name && text && WaitForSingleObject(g_gk_end, 0) != WAIT_OBJECT_0) {
        OVERLAPPED o;
        DWORD none;
        memset(&o, 0, sizeof o);
        o.hEvent = ev;
        if (gk_wait(h, &o, ConnectNamedPipe(h, &o), 0, &none)) gk_answer(h, ev, name, text);
        else if (WaitForSingleObject(g_gk_end, 10) == WAIT_OBJECT_0) break;
        DisconnectNamedPipe(h);
    }
    CloseHandle(h);
    if (ev) CloseHandle(ev);
    free(name); free(text);
    return 0;
}

/* All ends of the pipe, the first as the first of its name: one that somebody else made is not joined.
 * 0 = not now. */
static int gk_pipes(void) {
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE };
    int i, n = 0;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(GK_SDDL, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)) return 0;
    for (i = 0; i < GK_THREADS; i++, n++) {
        g_gk_pipes[i] = CreateNamedPipeW(SD_GATE_PIPE, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (i ? 0 : FILE_FLAG_FIRST_PIPE_INSTANCE),
                                         PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, GK_THREADS, 4096, 65536, 0, &sa);
        if (g_gk_pipes[i] == INVALID_HANDLE_VALUE) break;
    }
    LocalFree(sa.lpSecurityDescriptor);
    if (n == GK_THREADS) return 1;
    while (n--) CloseHandle(g_gk_pipes[n]);
    return 0;
}

/* --------------------------- what Windows is told --------------------------- */

static int gk_write(const char* key, REGSAM view, const char* name, const char* val) {
    HKEY k;
    LSTATUS r = RegCreateKeyExA(GK_HIVE, key, 0, NULL, 0, KEY_WRITE | view, NULL, &k, NULL);
    if (r != ERROR_SUCCESS) return 0;
    r = RegSetValueExA(k, name, 0, REG_SZ, (const BYTE*)val, (DWORD)strlen(val) + 1);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}
static void gk_read(const char* key, REGSAM view, const char* name, char* out, DWORD cap) {
    HKEY k;
    DWORD type = 0, n = cap - 1;
    out[0] = 0;
    if (RegOpenKeyExA(GK_HIVE, key, 0, KEY_QUERY_VALUE | view, &k) != ERROR_SUCCESS) return;
    if (RegQueryValueExA(k, name, NULL, &type, (BYTE*)out, &n) == ERROR_SUCCESS && type == REG_SZ) out[n] = 0; else out[0] = 0;
    RegCloseKey(k);
}

#define GK_CLASS "SOFTWARE\\Classes\\CLSID\\%ls"
#define GK_LIST  "SOFTWARE\\Microsoft\\AMSI\\Providers\\%ls"

/* Windows does not load the part any more (programs that run keep it until they end). The list first. */
static void gk_off(void) {
    static const REGSAM VIEWS[] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    char key[200];
    int i;
    for (i = 0; i < 2; i++) { snprintf(key, sizeof key, GK_LIST, SD_GATE_ID); RegDeleteKeyExA(GK_HIVE, key, VIEWS[i], 0); }
    for (i = 0; i < 2; i++) {
        snprintf(key, sizeof key, GK_CLASS "\\InprocServer32", SD_GATE_ID); RegDeleteKeyExA(GK_HIVE, key, VIEWS[i], 0);
        snprintf(key, sizeof key, GK_CLASS, SD_GATE_ID); RegDeleteKeyExA(GK_HIVE, key, VIEWS[i], 0);
    }
}

/* Programs of 64 and of 32 bits load the part from now on. Where it is, before that it is there. */
static int gk_on(const char* dir) {
    static const struct { REGSAM view; const char* dll; } KINDS[] = { { KEY_WOW64_64KEY, SD_GATE_DLL }, { KEY_WOW64_32KEY, SD_GATE_DLL32 } };
    char key[200], in[220], dll[MAX_PATH + 40], have[MAX_PATH + 40], kind[40];
    int i, n = 0;
    for (i = 0; i < 2; i++) {
        snprintf(dll, sizeof dll, "%s\\%s", dir, KINDS[i].dll);
        if (GetFileAttributesA(dll) == INVALID_FILE_ATTRIBUTES) continue;
        snprintf(key, sizeof key, GK_CLASS, SD_GATE_ID);
        snprintf(in, sizeof in, "%s\\InprocServer32", key);
        gk_read(in, KINDS[i].view, NULL, have, sizeof have);
        gk_read(in, KINDS[i].view, "ThreadingModel", kind, sizeof kind);
        if ((strcmp(have, dll) != 0 || strcmp(kind, "Both") != 0)
            && !(gk_write(key, KINDS[i].view, NULL, "sheepdog") && gk_write(in, KINDS[i].view, NULL, dll) && gk_write(in, KINDS[i].view, "ThreadingModel", "Both"))) continue;
        snprintf(key, sizeof key, GK_LIST, SD_GATE_ID);
        gk_read(key, KINDS[i].view, NULL, have, sizeof have);               /* (asked every minute: written when it is not there) */
        n += strcmp(have, "sheepdog") == 0 || gk_write(key, KINDS[i].view, NULL, "sheepdog");
    }
    return n;
}

/* A PC whose own programs are neither: PowerShell could not load the part there. */
static int gk_fits(void) {
    typedef BOOL (WINAPI *Is2)(HANDLE, USHORT*, USHORT*);
    USHORT mine = 0, pc = 0;
    Is2 is2 = (Is2)(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsWow64Process2");
    return !is2 || !is2(GetCurrentProcess(), &mine, &pc) || pc == IMAGE_FILE_MACHINE_AMD64;
}

static SRWLOCK g_gk_state = SRWLOCK_INIT;

/* On, unless there is a word against it. `word`: a new one ("" = take back the server's), NULL = as it stands.
 * 1 = it was not the word before. */
static int gk_settle(const char* word) {
    static int was = -1;
    char off[40];
    int on, news = 0;
    AcquireSRWLockExclusive(&g_gk_state);
    gk_read(GK_OWN_KEY, KEY_WOW64_64KEY, GK_OFF, off, sizeof off);
    if (word && strcmp(word, off) != 0 && (word[0] ? strcmp(off, SD_VERSION) != 0 : strcmp(off, "server") == 0)) {     /* (a fall in this version outlasts the server's word) */
        gk_write(GK_OWN_KEY, KEY_WOW64_64KEY, GK_OFF, word);
        sd_copy(off, sizeof off, word);
        news = 1;
    }
    on = gk_fits() && strcmp(off, "server") != 0 && strcmp(off, SD_VERSION) != 0;
    if (on) on = gk_on(g_gk_dir) > 0;
    else gk_off();
    if (on != was) sd_log("gate: PowerShell %s its scripts before they run%s%s%s", on ? "asks about" : "does not ask about", off[0] && !on ? " (off: " : "", !on ? off : "", off[0] && !on ? ")" : "");
    was = on;
    ReleaseSRWLockExclusive(&g_gk_state);
    return news;
}

/* `to`: 1 = what the rules say is done, 0 = it is counted, -1 = as it stood when the service ended */
static void gk_stop_mode(int to) {
    static int was = -1;
    char v[8];
    if (to < 0) { gk_read(GK_OWN_KEY, KEY_WOW64_64KEY, GK_STOPS, v, sizeof v); to = strcmp(v, "1") == 0; }
    else if (to != (int)g_gk_stops) gk_write(GK_OWN_KEY, KEY_WOW64_64KEY, GK_STOPS, to ? "1" : "");
    InterlockedExchange(&g_gk_stops, to);
    if (to != was) sd_log("gate: a script that is not to run %s", to ? "is stopped" : "is only counted");
    was = to;
}

/* The part is not used any more, and nobody decided that: said once, where it did more than count. */
static void gk_tell_off(void) {
    SdRule* r = (SdRule*)calloc(1, sizeof *r);
    SdEvent* e = (SdEvent*)calloc(1, sizeof *e);
    if (r && e) {
        sd_copy(r->id, sizeof r->id, "self_gate_off");
        sd_copy(r->level, sizeof r->level, "medium");
        sd_copy(r->title, sizeof r->title, "The part that stops scripts was switched off");
        sd_copy(r->ja, sizeof r->ja, "危険なスクリプトを止める部品を、使うのをやめました");      /* as the console words it (tools/rules_export.py) */
        sd_copy(e->category, sizeof e->category, "edr_selfprotect");
        sd_computer_name(e->host, sizeof e->host);
        sd_now_iso8601(e->time, sizeof e->time);
        gk_field(e, "Detail", "Windows wrote down that a program ended unexpectedly in sheepdog-gate-1 " SD_VERSION);
        GK_TELL(r, e, SD_ACT_NONE);
    }
    free(r); free(e);
}

/* 1 = this record says that a program fell over in this version of the part */
static int gk_is_fall(const wchar_t* xml) {
    wchar_t v[40];
    wchar_t* low = _wcsdup(xml);
    int yes;
    if (!low) return 0;
    _wcslwr(low);
    swprintf(v, 40, L">%hs<", SD_VERSION);
    yes = wcsstr(low, L">sheepdog-gate-1") != NULL && wcsstr(low, v) != NULL;
    free(low);
    return yes;
}

static DWORD WINAPI gk_fell(EVT_SUBSCRIBE_NOTIFY_ACTION what, PVOID me, EVT_HANDLE e) {
    DWORD n = 0, count = 0;
    wchar_t* xml;
    (void)me;
    if (what != EvtSubscribeActionDeliver) return 0;
    EvtRender(NULL, e, EvtRenderEventXml, 0, NULL, &n, &count);
    if (!n || n > 1024 * 1024 || (xml = (wchar_t*)calloc(1, n + sizeof *xml)) == NULL) return 0;
    if (EvtRender(NULL, e, EvtRenderEventXml, n, xml, &n, &count) && gk_is_fall(xml)) {
        sd_log("gate: Windows says that a program fell over in our part. It is not used any more with this version");
        if (gk_settle(SD_VERSION) && g_gk_stops) gk_tell_off();
    }
    free(xml);
    return 0;
}

void sd_gate_end(void) { gk_off(); }

/* --------------------------- the service --------------------------- */

static HANDLE g_gk_tell_thread;

static DWORD WINAPI gk_thread(LPVOID arg) {
    EVT_HANDLE falls;
    ULONGLONG saved = GetTickCount64() - GK_SAVE_MS + 30000;    /* the first time soon */
    int i, said = 0;
    (void)arg;
    gk_list_load();
    gk_stop_mode(-1);
    g_gk_tell_thread = CreateThread(NULL, 0, gk_teller, NULL, 0, NULL);
    while (!gk_pipes()) {
        if (!said++) sd_log("gate: the pipe cannot be made (err %lu); trying again", GetLastError());
        if (WaitForSingleObject(g_gk_end, 10000) == WAIT_OBJECT_0) return 0;
    }
    for (i = 0; i < GK_THREADS; i++) {
        g_gk_ears[i] = CreateThread(NULL, 0, gk_ear, (LPVOID)(size_t)i, 0, NULL);
        if (!g_gk_ears[i]) CloseHandle(g_gk_pipes[i]);
        else SetThreadPriority(g_gk_ears[i], THREAD_PRIORITY_ABOVE_NORMAL);     /* a program stands still meanwhile, also on a busy PC */
    }
    /* also what fell in the last day while nobody was here */
    falls = EvtSubscribe(NULL, NULL, L"Application", L"*[System[Provider[@Name='Application Error'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                         NULL, NULL, gk_fell, EvtSubscribeStartAtOldestRecord);
    if (!falls) sd_log("gate: what Windows writes about programs that fall over cannot be read (err %lu)", GetLastError());
    gk_settle(NULL);
    while (WaitForSingleObject(g_gk_end, 1000) != WAIT_OBJECT_0)
        if (GetTickCount64() - saved >= GK_SAVE_MS) { saved = GetTickCount64(); gk_save(); }
    if (falls) EvtClose(falls);
    return 0;
}

static HANDLE g_gk_thread;

/* The service is going. Windows is not told: a script that finds nobody to ask runs at once. */
static void gk_rest(void) {
    if (!g_gk_end || !g_gk_thread) return;
    SetEvent(g_gk_end);
    WaitForSingleObject(g_gk_thread, 2000);
    WaitForMultipleObjects(GK_THREADS, g_gk_ears, TRUE, 1000);
    if (g_gk_tell_thread) WaitForSingleObject(g_gk_tell_thread, 4000);
    gk_save();
}

static void gk_start(void) {
    static volatile LONG once;
    char* slash;
    if (!g_uploader_quick_stop || !g_status_path[0]) return;        /* the service only */
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    sd_copy(g_gk_path, sizeof g_gk_path, g_status_path);
    slash = strrchr(g_gk_path, '\\');
    if (!slash || (size_t)(slash - g_gk_path) + 16 >= sizeof g_gk_path) { g_gk_path[0] = 0; return; }
    strcpy(slash + 1, "gate.tsv");
    if ((size_t)(slash - g_gk_path) + 20 < sizeof g_gk_list_path) snprintf(g_gk_list_path, sizeof g_gk_list_path, "%.*s\\gate-allow.txt", (int)(slash - g_gk_path), g_gk_path);
    GetModuleFileNameA(NULL, g_gk_dir, sizeof g_gk_dir);
    slash = strrchr(g_gk_dir, '\\');
    if (!slash) return;
    *slash = 0;
    AcquireSRWLockExclusive(&g_gk_lock);
    g_gk_n = gk_load(g_gk_path, g_gk_days);
    ReleaseSRWLockExclusive(&g_gk_lock);
    g_gk_end = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_gk_more = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (g_gk_end && g_gk_more) g_gk_thread = CreateThread(NULL, 0, gk_thread, NULL, 0, NULL);
}

/* The management server says what holds: "off" = the part is not used, "on" = it counts, "stop" = it stops.
 * And which scripts are let run ("gate_allow": their fingerprints). What an answer does not name stays. */
static void gk_heartbeat(const char* answer, const char* server, const char* key) {
    static char list[GK_ALLOWED * 65 + 1];
    char v[8];
    int local = strncmp(key, SD_LOCAL_KEY, sizeof SD_LOCAL_KEY - 1) == 0;       /* nobody there to let one run again */
    (void)server;
    if (!g_gk_thread) return;
    if (local) gk_list_take("");
    else if (sd_json_str(answer, "gate_allow", list, sizeof list)) gk_list_take(list);
    if (local && g_gk_stops) gk_stop_mode(0);
    if (!sd_json_str(answer, "gate", v, sizeof v)) return;
    if (strcmp(v, "off") == 0) { gk_stop_mode(0); gk_settle("server"); }
    else if (strcmp(v, "on") == 0 || strcmp(v, "stop") == 0) { gk_stop_mode(v[0] == 's' && !local); gk_settle(""); }
}

const SdModule sd_mod_gate = { .name = "gate", .start = gk_start, .on_heartbeat = gk_heartbeat, .stop = gk_rest };
