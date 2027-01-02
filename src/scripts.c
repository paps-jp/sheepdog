/* scripts.c - the scripts Windows hands to the antivirus just before they run.
 *
 * PowerShell, the script host, Office and others show a script to the antivirus right before it is
 * run (AMSI), when what was packed or put together has been turned back into what will run. Windows
 * also writes each of these into a trace that a service may read. This part reads that trace, from
 * outside: nothing of sheepdog is put into anybody's program, and nothing is stopped.
 *
 * The scripts of PowerShell are shown to the rules of the category ps_script: what of them runs, not
 * what is only written in them (scriptlook.c, psread.c). A script that no rule is about leaves no
 * trace: it is not written down and not sent. Of one that matched, the places that matched are, with
 * passwords and keys put out of sight. Everybody can write into the trace, so a match is only told:
 * nothing is stopped on the word of it. All other scripts are counted, no more.
 *
 * Numbers for each day are kept (<install>\scripts.tsv, which anybody on the PC may read), and the
 * log holds numbers only. A fingerprint of each text stays in memory for ten minutes: the same one
 * is looked at once in that time.
 *
 *   the reading thread    keeps the trace session, reads it (sc_event), begins again when it ended.
 *                         It copies a script into a queue and no more: Windows does not wait for us
 *   the looking thread    takes them from the queue, one at a time (sc_look), and hands on what the
 *                         rules are to be asked about (engine_inject_text)
 *   the watching thread   every few seconds: is it still switched on? Writes the numbers
 *
 * A program asks once, when it starts, whether anybody listens. So the session outlives the service
 * (an update takes seconds, and what starts in them would not be seen until it ends), and the next
 * service takes it over. While no service reads it, it is told to leave the scripts out (sc_rest):
 * otherwise Windows would keep them for a reader that may not come. The removal ends it. */
#define _CRT_SECURE_NO_WARNINGS
#define INITGUID
#include "sheepdog.h"
#include <evntrace.h>
#include <evntcons.h>
#include <evntprov.h>
#include <stdlib.h>
#include <string.h>

#ifndef SC_SESSION                  /* a test has its own */
#define SC_SESSION L"sheepdog-scripts"
#endif
#define SC_BUFFER_KB   64           /* an event is at most this long */
#define SC_LOOK_MS     10000
#define SC_SAVE_MS     (5 * 60 * 1000ULL)
#define SC_SAME_MS     (10 * 60 * 1000ULL)
#define SC_SAME        4096         /* fingerprints remembered (a power of two) */
#define SC_DAYS        14           /* days kept in the file */
#define SC_QUEUE       4096         /* scripts waiting to be looked at: Windows hands them over once a second, and a
                                     * program that loads its modules shows more than a thousand in one */
#define SC_QUEUE_BYTES (32u * 1024 * 1024)  /* ...and so much text at most */
#define SC_FILE_MAX    (1024 * 1024)        /* bytes: a longer file is not read */
#define SC_TOLD        64           /* ...and to be handed to the rules */
#define SC_WAITING     4            /* so many events wait for the rules at a time: others hand events in too */
#ifndef SC_ROOM_SECS
#define SC_ROOM_SECS   150          /* the rules take them with the sensor's next event: a minute away at most */
#endif
#ifndef SC_TELL                     /* a test has its own */
#define SC_TELL(e, text) (engine_waiting() < SC_WAITING && engine_inject_text(e, text))
#endif

/* {2A576B87-09A7-520E-C21A-4942F0271D67}  Microsoft-Antimalware-Scan-Interface */
static const GUID SC_AMSI = { 0x2a576b87, 0x09a7, 0x520e, { 0xc2, 0x1a, 0x49, 0x42, 0xf0, 0x27, 0x1d, 0x67 } };
#define SC_EVENT 1101

/* --------------------------- the pure part (tested) --------------------------- */

typedef struct {
    unsigned result;                /* what the antivirus said (32768 and above: stopped) */
    char     app[160];              /* who asked, as it calls itself */
    int      named;                 /* 1 = it has a name: mostly the place of a file */
    const unsigned char* name;      /* UTF-16, ends with a 0; it need not stand at an even place */
    unsigned name_size;             /* bytes, that 0 included */
    const unsigned char* text;
    unsigned size, whole;           /* what is here, and how long it was */
} ScEvent;

static unsigned sc_u32(const unsigned char* p) { return p[0] | (unsigned)p[1] << 8 | (unsigned)p[2] << 16 | (unsigned)p[3] << 24; }

/* The bytes of a text that ends with a 0, that 0 included; 0 = it does not end in here. */
static size_t sc_wide(const unsigned char* p, size_t n) {
    size_t i;
    for (i = 0; i + 1 < n; i += 2) if (!p[i] && !p[i + 1]) return i + 2;
    return 0;
}

/* Read one event. Its bytes come from any program that cares to write one: every length is held
 * against what is there. 0 = not as it should be. */
static int sc_read(const unsigned char* d, size_t n, int pointer, ScEvent* e) {
    size_t at = (size_t)pointer + 1, w, i;      /* the session, the status */
    memset(e, 0, sizeof *e);
    if ((pointer != 4 && pointer != 8) || n < at + 4) return 0;
    e->result = sc_u32(d + at); at += 4;
    if ((w = sc_wide(d + at, n - at)) == 0) return 0;
    for (i = 0; i + 2 < w && i / 2 + 1 < sizeof e->app; i += 2) e->app[i / 2] = d[at + i + 1] || d[at + i] < 0x20 || d[at + i] > 0x7e ? '?' : (char)d[at + i];
    at += w;
    if ((w = sc_wide(d + at, n - at)) == 0) return 0;
    e->named = w > 2;
    e->name = d + at; e->name_size = (unsigned)w;
    at += w;
    if (n - at < 8) return 0;
    e->size = sc_u32(d + at); e->whole = sc_u32(d + at + 4); at += 8;
    if (e->size > n - at) return 0;
    e->text = d + at;
    return 1;
}

enum { SC_PS, SC_PS7, SC_WSH, SC_OFFICE, SC_NET, SC_OTHER, SC_KINDS };
static int sc_kind(const char* app) {
    static const struct { const char* begins; int kind; } K[] = {
        { "PowerShell", SC_PS }, { "JScript", SC_WSH }, { "VBScript", SC_WSH }, { "OFFICE", SC_OFFICE }, { "VBA", SC_OFFICE }, { "Excel", SC_OFFICE },
        { "DotNet", SC_NET }, { "coreclr", SC_NET } };
    int i;
    if (_strnicmp(app, "PowerShell", 10) == 0 && strstr(app, "pwsh")) return SC_PS7;        /* (its place stands behind its name) */
    for (i = 0; i < (int)(sizeof K / sizeof K[0]); i++) if (_strnicmp(app, K[i].begins, strlen(K[i].begins)) == 0) return K[i].kind;
    return SC_OTHER;
}

enum { N_ALL, N_PS, N_PS7, N_WSH, N_OFFICE, N_NET, N_OTHER, N_NAMED, N_SAME, N_CUT, N_STOPPED, N_KB, N_MINUTE, N_LATE, N_LOST, N_BROKEN,
       N_BEFORE, N_NEW, N_TAKEN, N_ENDED, N_OFF, N_CPU,
       N_LOOKED, N_FILE, N_TEXT, N_FOUND, N_FULL, N_LOOK_MS, N_COUNT };
#define SC_FIRST (N_CPU + 1)        /* so many the file had at first (1.0.3.4): a line with these is a whole one */
static const char* const SC_NAMES[N_COUNT] = {
    "all", "powershell", "powershell7", "wsh", "office", "dotnet", "other",
    "named",        /* ...with a name (a file) */
    "same",         /* ...that had come within the last ten minutes */
    "cut",          /* ...of which only the beginning is there */
    "stopped",      /* ...that the antivirus stopped */
    "kb",           /* how much text, in KB */
    "minute",       /* the most in one minute */
    "late_ms",      /* the longest way from the program to here */
    "lost",         /* Windows had no room for them */
    "broken",       /* could not be read */
    "before",       /* programs that were running before a session was made: not seen */
    "new",          /* sessions made */
    "taken",        /* ...and taken over */
    "ended",        /* times somebody else ended the session */
    "off",          /* times it had been switched off */
    "cpu_ms",       /* what the reading took */
    "looked",       /* scripts that were looked at for the rules */
    "from_file",    /* ...of which the rest was read from the file */
    "only_text",    /* ...that hold the words of a rule, but only as text that does not run */
    "asked",        /* ...that the rules were asked about */
    "full",         /* ...that were not looked at: too many at once */
    "look_ms" };    /* what the looking took */
typedef struct { int day; long long n[N_COUNT]; } ScDay;    /* day = 20261231, of this PC's clock */

static int sc_most(int i) { return i == N_MINUTE || i == N_LATE; }

/* The days in the file, today's as the last one. Lines written by something else are left out. */
static int sc_load(const char* path, ScDay* d, int max) {
    FILE* f = fopen(path, "rb");
    char line[1024];
    int n = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        ScDay x = { 0 };
        char* p = line;
        char* end;
        int i;
        x.day = (int)strtol(p, &end, 10);
        if (end == p || x.day < 20200101 || x.day > 99991231) continue;     /* (the names, in the first line) */
        for (i = 0, p = end; i < N_COUNT; i++, p = end) {
            x.n[i] = strtoll(p, &end, 10);
            if (end == p || x.n[i] < 0) break;
        }
        if (i < SC_FIRST || (i < N_COUNT && x.n[i] < 0)) continue;
        if (i < N_COUNT) x.n[i] = 0;
        if (n == max) { memmove(d, d + 1, sizeof *d * (size_t)(max - 1)); n--; }
        d[n++] = x;
    }
    fclose(f);
    return n;
}

static int sc_save(const char* path, const ScDay* d, int n) {
    char tmp[MAX_PATH + 8];
    FILE* f;
    int i, k, ok;
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = fopen(tmp, "wb");
    if (!f) return 0;
    fprintf(f, "day");
    for (k = 0; k < N_COUNT; k++) fprintf(f, "\t%s", SC_NAMES[k]);
    for (i = 0; i < n; i++) {
        fprintf(f, "\n%d", d[i].day);
        for (k = 0; k < N_COUNT; k++) fprintf(f, "\t%lld", d[i].n[k]);
    }
    fprintf(f, "\n");
    ok = !ferror(f);
    if (fclose(f) != 0) ok = 0;
    if (!ok || !MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) { DeleteFileA(tmp); return 0; }
    return 1;
}

/* --------------------------- the counts --------------------------- */

static volatile LONG g_sc_stop;
static HANDLE    g_sc_thread, g_sc_look_thread;
static SRWLOCK   g_sc_lock = SRWLOCK_INIT;
static ScDay     g_sc_days[SC_DAYS];
static int       g_sc_n;
static struct { unsigned long long id; ULONGLONG at; } g_sc_same[SC_SAME];
static ULONGLONG g_sc_minute;
static long long g_sc_in_minute;

static int sc_today(void) {
    SYSTEMTIME t;
    GetLocalTime(&t);
    return t.wYear * 10000 + t.wMonth * 100 + t.wDay;
}

/* today's numbers (the lock is held) */
static ScDay* sc_day(void) {
    int day = sc_today();
    if (!g_sc_n || g_sc_days[g_sc_n - 1].day != day) {
        if (g_sc_n == SC_DAYS) { memmove(g_sc_days, g_sc_days + 1, sizeof g_sc_days[0] * (SC_DAYS - 1)); g_sc_n--; }
        memset(&g_sc_days[g_sc_n], 0, sizeof g_sc_days[0]);
        g_sc_days[g_sc_n++].day = day;
    }
    return &g_sc_days[g_sc_n - 1];
}

static void sc_add(int what, long long n) {
    AcquireSRWLockExclusive(&g_sc_lock);
    sc_day()->n[what] += n;
    ReleaseSRWLockExclusive(&g_sc_lock);
}

static unsigned long long sc_print(const unsigned char* p, unsigned n) {
    unsigned long long h = 1469598103934665603ULL ^ n;
    for (; n; n--) h = (h ^ *p++) * 1099511628211ULL;
    return h ? h : 1;
}

static unsigned long long sc_id(const ScEvent* e) { return sc_print(e->text, e->size) ^ (e->whole == e->size ? 0 : e->whole); }

/* it was not looked at: the next one like it is a new one */
static void sc_forget(const ScEvent* e) {
    unsigned long long id = sc_id(e);
    AcquireSRWLockExclusive(&g_sc_lock);
    g_sc_same[(unsigned)(id >> 32) & (SC_SAME - 1)].id = 0;
    ReleaseSRWLockExclusive(&g_sc_lock);
}

/* 1 = the same text had come within the last ten minutes */
static int sc_count(const ScEvent* e, long long late_ms, ULONGLONG now) {
    unsigned long long id = sc_id(e);
    unsigned at = (unsigned)(id >> 32) & (SC_SAME - 1);
    int same;
    ScDay* d;
    AcquireSRWLockExclusive(&g_sc_lock);
    d = sc_day();
    d->n[N_ALL]++;
    d->n[N_PS + sc_kind(e->app)]++;
    d->n[N_NAMED] += e->named;
    same = g_sc_same[at].id == id && now - g_sc_same[at].at < SC_SAME_MS;
    d->n[N_SAME] += same;
    g_sc_same[at].id = id; g_sc_same[at].at = now;
    d->n[N_CUT] += e->whole > e->size;
    d->n[N_STOPPED] += e->result >= 32768;
    d->n[N_KB] += (e->size + 1023) / 1024;
    if (now / 60000 != g_sc_minute) { g_sc_minute = now / 60000; g_sc_in_minute = 0; }
    if (++g_sc_in_minute > d->n[N_MINUTE]) d->n[N_MINUTE] = g_sc_in_minute;
    if (late_ms > d->n[N_LATE]) d->n[N_LATE] = late_ms;
    ReleaseSRWLockExclusive(&g_sc_lock);
    return same;
}

/* --------------------------- looking at one --------------------------- */

typedef struct {
    unsigned long pid;
    long long     time;             /* FILETIME */
    int           stopped, cut;
    char          app[160];
    wchar_t*      path;             /* "" = it has none. In one piece with the text */
    wchar_t*      text;
    size_t        n;                /* letters */
} ScItem;

static ScItem*   g_sc_q[SC_QUEUE];  /* a ring */
static int       g_sc_q_at, g_sc_q_n;
static size_t    g_sc_q_bytes;
static SRWLOCK   g_sc_q_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_sc_q_more = CONDITION_VARIABLE_INIT;

/* The list of what a module holds (.psd1): PowerShell reads it as data and runs nothing in it, and
 * it names every command there is. */
static int sc_is_list(const ScEvent* e) {
    static const char END[] = ".psd1";
    unsigned i;
    if (e->name_size < 14) return 0;
    for (i = 0; i < 5; i++) {
        const unsigned char* c = e->name + e->name_size - 12 + 2 * i;
        if (c[1] || (c[0] >= 'A' && c[0] <= 'Z' ? c[0] + 32 : c[0]) != END[i]) return 0;
    }
    return 1;
}

/* A copy of it waits to be looked at. 0 = there is no room. */
static int sc_put(const ScEvent* e, unsigned long pid, long long at) {
    size_t name = e->name_size <= 32768 * sizeof(wchar_t) ? e->name_size : 0;
    ScItem* it = (ScItem*)calloc(1, sizeof *it + name + 2 * sizeof(wchar_t) + e->size);
    int ok = 0;
    if (!it) return 0;
    if (e->result >= 32768 && sd_gate_stopped(pid, e->whole, e->text, e->size / sizeof(wchar_t))) { free(it); return 1; }      /* (told of already, as it was stopped) */
    it->pid = pid; it->time = at; it->stopped = e->result >= 32768; it->cut = e->whole > e->size;
    sd_copy(it->app, sizeof it->app, e->app);
    it->path = (wchar_t*)(it + 1);
    memcpy(it->path, e->name, name);
    it->text = it->path + name / sizeof(wchar_t) + 1;
    it->n = e->size / sizeof(wchar_t);
    memcpy(it->text, e->text, it->n * sizeof(wchar_t));
    AcquireSRWLockExclusive(&g_sc_q_lock);
    if (g_sc_q_n < SC_QUEUE && g_sc_q_bytes + e->size <= SC_QUEUE_BYTES) { g_sc_q[(g_sc_q_at + g_sc_q_n++) % SC_QUEUE] = it; g_sc_q_bytes += it->n * sizeof(wchar_t); ok = 1; }
    ReleaseSRWLockExclusive(&g_sc_q_lock);
    if (ok) WakeConditionVariable(&g_sc_q_more);
    else free(it);
    return ok;
}

static ScItem* sc_take(DWORD wait_ms) {
    ScItem* it = NULL;
    AcquireSRWLockExclusive(&g_sc_q_lock);
    if (!g_sc_q_n) SleepConditionVariableSRW(&g_sc_q_more, &g_sc_q_lock, wait_ms, 0);
    if (g_sc_q_n) { it = g_sc_q[g_sc_q_at]; g_sc_q_at = (g_sc_q_at + 1) % SC_QUEUE; g_sc_q_n--; g_sc_q_bytes -= it->n * sizeof(wchar_t); }
    ReleaseSRWLockExclusive(&g_sc_q_lock);
    return it;
}

/* The bytes of a script file as letters: by the mark at its front, or else read as `cp` (Windows
 * PowerShell takes the one of the PC, PowerShell 7 takes UTF-8). To be freed. */
static wchar_t* sc_letters(const unsigned char* b, size_t n, UINT cp, size_t* letters) {
    wchar_t* w;
    size_t i;
    *letters = 0;
    if (n >= 2 && ((b[0] == 0xff && b[1] == 0xfe) || (b[0] == 0xfe && b[1] == 0xff))) {
        size_t big = b[0] == 0xfe;
        w = (wchar_t*)malloc(n);
        if (!w) return NULL;
        for (i = 2; i + 1 < n; i += 2) w[i / 2 - 1] = (wchar_t)(b[i + !big] << 8 | b[i + big]);
        *letters = i / 2 - 1;
        return w;
    }
    if (n >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf) { b += 3; n -= 3; cp = CP_UTF8; }
    if (!n || (w = (wchar_t*)malloc(n * sizeof *w)) == NULL) return NULL;
    *letters = (size_t)MultiByteToWideChar(cp, 0, (const char*)b, (int)n, w, (int)n);
    return w;
}

/* Only the beginning of a script came: all of it from its file, where that is a file of this PC that
 * begins with exactly what came. (Anybody can name any file here: nobody gets to see one through us
 * that they could not show the beginning of.) To be freed; NULL = no. */
static wchar_t* sc_from_file(const ScItem* it, size_t* letters) {
    const wchar_t* p = it->path;
    wchar_t root[4];
    BY_HANDLE_FILE_INFORMATION fi;
    wchar_t* w = NULL;
    unsigned char* b;
    HANDLE f;
    DWORD n = 0;
    UINT type;
    if (!((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) || p[1] != ':' || p[2] != '\\' || wcschr(p + 2, ':')) return NULL;
    root[0] = p[0]; root[1] = ':'; root[2] = '\\'; root[3] = 0;
    type = GetDriveTypeW(root);
    if (type != DRIVE_FIXED && type != DRIVE_RAMDISK) return NULL;
    f = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_SEQUENTIAL_SCAN | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    if (GetFileType(f) == FILE_TYPE_DISK && GetFileInformationByHandle(f, &fi) && !fi.nFileSizeHigh && fi.nFileSizeLow && fi.nFileSizeLow <= SC_FILE_MAX
        && !(fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE
                                    | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
        && (b = (unsigned char*)malloc(fi.nFileSizeLow)) != NULL) {
        static const UINT CPS[] = { CP_UTF8, CP_ACP };
        int i;
        if (!ReadFile(f, b, fi.nFileSizeLow, &n, NULL)) n = 0;
        for (i = 0; n && !w && i < 2; i++) {
            w = sc_letters(b, n, CPS[i], letters);
            if (w && (*letters <= it->n || memcmp(w, it->text, it->n * sizeof *w) != 0)) { free(w); w = NULL; }
        }
        free(b);
    }
    CloseHandle(f);
    return w;
}

static void sc_field(SdEvent* e, const char* name, const char* value) {
    if (e->field_count >= SD_MAX_FIELDS) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, value);
    e->field_count++;
}

/* "PowerShell_C:\...\powershell.exe_10.0.26100.1" as the place in it; 0 = there is none. It is what the
 * program says of itself: only asked where Windows cannot tell any more. */
static int sc_app_place(const char* app, char* out, int outsz) {
    const char* p = strchr(app, '_');
    const char* end = strrchr(app, '_');
    if (!p || end <= p + 4 || p[2] != ':' || p[3] != '\\' || end - p > outsz) return 0;
    memcpy(out, p + 1, (size_t)(end - p - 1));
    out[end - p - 1] = 0;
    return 1;
}

/* What the rules are to be asked about, until they have room. The scripts behind it do not wait for
 * that: a program that loads many modules shows hundreds in a second. (The looking thread alone.) */
typedef struct { SdEvent* e; char* runs; ULONGLONG until; } ScTold;
static ScTold g_sc_told[SC_TOLD];
static int    g_sc_told_n;

static void sc_tell(void) {
    int i = 0;
    while (i < g_sc_told_n) {
        if (SC_TELL(g_sc_told[i].e, g_sc_told[i].runs)) { }
        else if (GetTickCount64() >= g_sc_told[i].until) sc_add(N_FULL, 1);
        else break;                                     /* the others behind it in their turn */
        free(g_sc_told[i].e); free(g_sc_told[i].runs);
        i++;
    }
    if (i) memmove(g_sc_told, g_sc_told + i, sizeof g_sc_told[0] * (size_t)(g_sc_told_n -= i));
}

static void sc_look(const ScItem* it) {
    size_t n = it->n;
    wchar_t* whole = it->cut && it->path[0] ? sc_from_file(it, &n) : NULL;
    int cut = it->cut && !whole, found;
    char* runs = NULL;
    SdEvent* e;
    found = sd_script_look(whole ? whole : it->text, whole ? n : it->n, cut, &runs);
    free(whole);
    AcquireSRWLockExclusive(&g_sc_lock);
    sc_day()->n[N_LOOKED]++;
    sc_day()->n[N_FILE] += whole != NULL;
    sc_day()->n[N_TEXT] += found == SD_SCRIPT_TEXT;
    sc_day()->n[N_FOUND] += found == SD_SCRIPT_RUNS;
    ReleaseSRWLockExclusive(&g_sc_lock);
    if (found == SD_SCRIPT_RUNS && (e = (SdEvent*)calloc(1, sizeof *e)) != NULL) {
        char t[SD_MAX_VALUE];
        FILETIME ft;
        SYSTEMTIME st;
        sd_copy(e->category, sizeof e->category, SD_SCRIPT_CATEGORY);
        sd_computer_name(e->host, sizeof e->host);
        ft.dwLowDateTime = (DWORD)it->time; ft.dwHighDateTime = (DWORD)(it->time >> 32);
        if (!it->time || !FileTimeToSystemTime(&ft, &st)) GetSystemTime(&st);
        snprintf(e->time, sizeof e->time, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        if (sd_who_image(it->pid, t, sizeof t) || sc_app_place(it->app, t, sizeof t)) sc_field(e, "Image", t);
        snprintf(t, sizeof t, "%lu", it->pid); sc_field(e, "ProcessId", t);
        if (it->path[0] && WideCharToMultiByte(CP_UTF8, 0, it->path, -1, t, sizeof t, NULL, NULL) > 0) sc_field(e, "ScriptPath", t);
        if (cut) sc_field(e, "ScriptCut", "yes");
        if (it->stopped) sc_field(e, "ScriptStopped", "yes");
        sc_field(e, SD_SCRIPT_FIELD, "");       /* what matched is put in here (sd_script_show) */
        if (g_sc_told_n < SC_TOLD) {
            ScTold* w = &g_sc_told[g_sc_told_n++];
            w->e = e; w->runs = runs; w->until = GetTickCount64() + SC_ROOM_SECS * 1000ULL;
            e = NULL; runs = NULL;
        } else sc_add(N_FULL, 1);
        free(e);
    }
    free(runs);
    sc_tell();
}

static DWORD WINAPI sc_looker(LPVOID arg) {
    (void)arg;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    while (!g_sc_stop) {
        ScItem* it = sc_take(g_sc_told_n ? 100 : 500);
        if (!it) { sc_tell(); continue; }
        sc_look(it);
        free(it);
    }
    return 0;
}

/* --------------------------- the session --------------------------- */

typedef struct { EVENT_TRACE_PROPERTIES p; wchar_t name[64]; wchar_t file[8]; } ScProps;

static TRACEHANDLE g_sc_session;            /* 0 = none */
static TRACEHANDLE g_sc_reader = INVALID_PROCESSTRACE_HANDLE;
static unsigned long g_sc_lost;             /* what it had lost when we last asked */

static void sc_props(ScProps* s) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    memset(s, 0, sizeof *s);
    s->p.Wnode.BufferSize = sizeof *s;
    s->p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    s->p.Wnode.ClientContext = 1;
    s->p.BufferSize = SC_BUFFER_KB;
    s->p.MinimumBuffers = si.dwNumberOfProcessors + 14;     /* (1 MB: more of them come too late for a sudden rush) */
    s->p.MaximumBuffers = si.dwNumberOfProcessors + 66;      /* (many modules loaded at once: 64 KB goes in a few scripts) */
    s->p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    s->p.FlushTimer = 1;
    s->p.LoggerNameOffset = offsetof(ScProps, name);
    s->p.LogFileNameOffset = offsetof(ScProps, file);
}

/* Let the scripts come, or leave them out while nobody reads. Programs that start meanwhile find
 * somebody listening either way. */
static ULONG sc_switch(TRACEHANDLE h, int on) {
    EVENT_FILTER_EVENT_ID id;
    EVENT_FILTER_DESCRIPTOR fd;
    ENABLE_TRACE_PARAMETERS par;
    memset(&id, 0, sizeof id); memset(&fd, 0, sizeof fd); memset(&par, 0, sizeof par);
    id.FilterIn = FALSE; id.Count = 1; id.Events[0] = SC_EVENT;
    fd.Ptr = (ULONGLONG)(ULONG_PTR)&id; fd.Size = sizeof id; fd.Type = EVENT_FILTER_TYPE_EVENT_ID;
    par.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    if (!on) { par.EnableFilterDesc = &fd; par.FilterDescCount = 1; }
    return EnableTraceEx2(h, &SC_AMSI, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 1, 0, 0, &par);
}

/* Is this session listening to it? *others: the programs that have the part loaded. */
static int sc_is_on(TRACEHANDLE h, int* others) {
    GUID guid = SC_AMSI;
    ULONG sz = 0, got = 0, rc, k;
    unsigned char* b;
    int on = 0, n = 0;
    ULONG i, at = sizeof(TRACE_GUID_INFO);
    if (others) *others = 0;
    EnumerateTraceGuidsEx(TraceGuidQueryInfo, &guid, sizeof guid, NULL, 0, &sz);
    if (!sz) return 0;
    sz += 16384;                                    /* (more may come meanwhile) */
    b = (unsigned char*)calloc(1, sz);
    if (!b) return 1;
    rc = EnumerateTraceGuidsEx(TraceGuidQueryInfo, &guid, sizeof guid, b, sz, &got);
    if (rc == ERROR_SUCCESS && got >= sizeof(TRACE_GUID_INFO)) {
        const ULONG count = ((TRACE_GUID_INFO*)b)->InstanceCount;
        for (i = 0; i < count && at + sizeof(TRACE_PROVIDER_INSTANCE_INFO) <= got; i++) {
            const TRACE_PROVIDER_INSTANCE_INFO* in = (const TRACE_PROVIDER_INSTANCE_INFO*)(b + at);
            const TRACE_ENABLE_INFO* en = (const TRACE_ENABLE_INFO*)(in + 1);
            if (in->Pid) n++;
            for (k = 0; k < in->EnableCount && (const unsigned char*)(en + k + 1) <= b + got; k++)
                if (en[k].IsEnabled && en[k].LoggerId == (USHORT)(h & 0xffff)) on = 1;
            if (!in->NextOffset) break;
            at += in->NextOffset;
        }
    } else if (rc != ERROR_SUCCESS) on = 1;         /* not known: leave it as it is */
    free(b);
    if (others) *others = n;
    return on;
}

static unsigned long sc_lost_now(TRACEHANDLE h) {
    ScProps s;
    sc_props(&s);
    if (ControlTraceW(h, NULL, &s.p, EVENT_TRACE_CONTROL_QUERY) != ERROR_SUCCESS) return g_sc_lost;
    return s.p.EventsLost + s.p.RealTimeBuffersLost;
}

/* The session of the service before this one, or a new one. 0 = there is none. */
static int sc_open(void) {
    ScProps s;
    TRACEHANDLE h = 0;
    ULONG rc;
    int others = 0;
    sc_props(&s);
    rc = StartTraceW(&h, SC_SESSION, &s.p);
    if (rc == ERROR_ALREADY_EXISTS) {
        sc_props(&s);
        rc = ControlTraceW(0, SC_SESSION, &s.p, EVENT_TRACE_CONTROL_QUERY);
        if (rc == ERROR_SUCCESS && (s.p.LogFileMode & EVENT_TRACE_REAL_TIME_MODE) && !s.file[0] && s.p.BufferSize == SC_BUFFER_KB && s.p.Wnode.HistoricalContext) {
            h = s.p.Wnode.HistoricalContext;
            g_sc_lost = s.p.EventsLost + s.p.RealTimeBuffersLost;
            if (sc_switch(h, 1) == ERROR_SUCCESS) { g_sc_session = h; sc_add(N_TAKEN, 1); return 1; }
        }
        sc_props(&s);                               /* not one of ours, or it cannot be used */
        ControlTraceW(0, SC_SESSION, &s.p, EVENT_TRACE_CONTROL_STOP);
        sc_props(&s);
        h = 0;
        rc = StartTraceW(&h, SC_SESSION, &s.p);
    }
    if (rc != ERROR_SUCCESS) return 0;
    sc_is_on(h, &others);                           /* before it is switched on: who will not be seen */
    rc = sc_switch(h, 1);
    if (rc != ERROR_SUCCESS) {
        sc_props(&s);
        ControlTraceW(h, NULL, &s.p, EVENT_TRACE_CONTROL_STOP);
        return 0;
    }
    g_sc_session = h; g_sc_lost = 0;
    sc_add(N_NEW, 1); sc_add(N_BEFORE, others);
    return 1;
}

static void WINAPI sc_event(EVENT_RECORD* r) {
    ScEvent e;
    FILETIME ft;
    long long now;
    int same, kind;
    if (!IsEqualGUID(&r->EventHeader.ProviderId, &SC_AMSI) || r->EventHeader.EventDescriptor.Id != SC_EVENT) return;
    if (!sc_read((const unsigned char*)r->UserData, r->UserDataLength, r->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER ? 4 : 8, &e)) {
        sc_add(N_BROKEN, 1);
        return;
    }
    GetSystemTimeAsFileTime(&ft);
    now = (long long)((unsigned long long)ft.dwHighDateTime << 32 | ft.dwLowDateTime);
    same = sc_count(&e, (now - r->EventHeader.TimeStamp.QuadPart) / 10000, GetTickCount64());
    kind = sc_kind(e.app);
    if ((kind != SC_PS && kind != SC_PS7) || !e.size || sc_is_list(&e)) return;
    if (same && !(e.whole > e.size && e.named)) return;     /* (of a long file only the beginning is known to be the same) */
    if (!sc_put(&e, r->EventHeader.ProcessId, r->EventHeader.TimeStamp.QuadPart)) { sc_add(N_FULL, 1); sc_forget(&e); }
}

static DWORD WINAPI sc_thread(LPVOID arg) {
    DWORD wait = 1000;
    int said = 0;
    (void)arg;
    while (!g_sc_stop) {
        EVENT_TRACE_LOGFILEW lf;
        TRACEHANDLE rd;
        ULONGLONG t = GetTickCount64();
        if (sc_open()) {
            memset(&lf, 0, sizeof lf);
            lf.LoggerName = (LPWSTR)SC_SESSION;
            lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            lf.EventRecordCallback = sc_event;
            rd = OpenTraceW(&lf);
            if (rd != INVALID_PROCESSTRACE_HANDLE) {
                g_sc_reader = rd;
                ProcessTrace(&rd, 1, NULL, NULL);   /* until it ends, or sc_rest */
                if (!g_sc_stop) { g_sc_reader = INVALID_PROCESSTRACE_HANDLE; CloseTrace(rd); }
            }
            if (g_sc_stop) break;
            g_sc_session = 0;
            sc_add(N_ENDED, 1);
            sd_log("scripts: the session ended; it is begun again");
        } else if (!said) { said = 1; sd_log("scripts: Windows gives no session; tried again now and then"); }
        /* at once the first time; one that goes down again and again is not fought with */
        wait = GetTickCount64() - t > 60000 ? 1000 : wait < 60000 ? wait * 2 : 60000;
        for (t = GetTickCount64() + wait; !g_sc_stop && GetTickCount64() < t; ) Sleep(200);
    }
    return 0;
}

static char g_sc_path[MAX_PATH];

static void sc_write(void) {
    ScDay d[SC_DAYS];
    TRACEHANDLE h = g_sc_session;
    int n;
    if (h) {
        unsigned long lost = sc_lost_now(h);
        if (lost > g_sc_lost) sc_add(N_LOST, lost - g_sc_lost);
        g_sc_lost = lost;
    }
    {
        static long long had[2];
        HANDLE th[2];
        FILETIME a, b, k, u;
        int i;
        th[0] = g_sc_thread; th[1] = g_sc_look_thread;
        for (i = 0; i < 2; i++) if (th[i] && GetThreadTimes(th[i], &a, &b, &k, &u)) {
            long long ms = (long long)((((unsigned long long)k.dwHighDateTime << 32 | k.dwLowDateTime) + ((unsigned long long)u.dwHighDateTime << 32 | u.dwLowDateTime)) / 10000);
            sc_add(i ? N_LOOK_MS : N_CPU, ms > had[i] ? ms - had[i] : 0);
            had[i] = ms;
        }
    }
    AcquireSRWLockShared(&g_sc_lock);
    n = g_sc_n;
    memcpy(d, g_sc_days, sizeof d);
    ReleaseSRWLockShared(&g_sc_lock);
    if (n && g_sc_path[0]) sc_save(g_sc_path, d, n);
}

static DWORD WINAPI sc_watch(LPVOID arg) {
    ULONGLONG saved = GetTickCount64() - SC_SAVE_MS + 30000;    /* the first time soon */
    (void)arg;
    while (!g_sc_stop) {
        TRACEHANDLE h;
        int i;
        for (i = 0; i < SC_LOOK_MS / 200 && !g_sc_stop; i++) Sleep(200);
        if (g_sc_stop) break;
        h = g_sc_session;
        if (h && !sc_is_on(h, NULL) && h == g_sc_session) { sc_add(N_OFF, 1); sc_switch(h, 1); }
        if (GetTickCount64() - saved >= SC_SAVE_MS) { saved = GetTickCount64(); sc_write(); }
    }
    return 0;
}

/* The service is going: nobody reads until the next one. The session stays, without the scripts. */
static void sc_rest(void) {
    if (InterlockedExchange(&g_sc_stop, 1) || !g_sc_thread) return;
    if (g_sc_session) sc_switch(g_sc_session, 0);
    if (g_sc_reader != INVALID_PROCESSTRACE_HANDLE) CloseTrace(g_sc_reader);
    WaitForSingleObject(g_sc_thread, 3000);
    if (g_sc_look_thread) WaitForSingleObject(g_sc_look_thread, 1000);
    sc_write();
}

/* The removal: nothing of it stays in Windows. */
void sd_scripts_end(void) {
    ScProps s;
    sc_props(&s);
    ControlTraceW(0, SC_SESSION, &s.p, EVENT_TRACE_CONTROL_STOP);
}

static void scripts_start(void) {
    static volatile LONG once;
    char* slash;
    HANDLE t;
    if (!g_uploader_quick_stop || !g_status_path[0]) return;        /* the service only: who begins it has to lay it to rest */
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    sd_copy(g_sc_path, sizeof g_sc_path, g_status_path);
    slash = strrchr(g_sc_path, '\\');
    if (!slash || (size_t)(slash - g_sc_path) + 16 >= sizeof g_sc_path) return;
    strcpy(slash + 1, "scripts.tsv");
    AcquireSRWLockExclusive(&g_sc_lock);
    g_sc_n = sc_load(g_sc_path, g_sc_days, SC_DAYS);
    ReleaseSRWLockExclusive(&g_sc_lock);
    g_sc_thread = CreateThread(NULL, 0, sc_thread, NULL, 0, NULL);
    if (!g_sc_thread) return;
    g_sc_look_thread = CreateThread(NULL, 0, sc_looker, NULL, 0, NULL);
    t = CreateThread(NULL, 0, sc_watch, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

const SdModule sd_mod_scripts = { .name = "scripts", .start = scripts_start, .on_rules = sd_script_rules, .stop = sc_rest };
