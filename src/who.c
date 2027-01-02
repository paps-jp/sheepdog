/* who.c - which programs a detection names, and who made them.
 *
 * A detection says what happened ("an encoded PowerShell command"). Whether it is worth a
 * person's time depends on who did it: the same line from a tool the organisation uses every
 * day is not the same as from a file nobody knows. So, before a detection is written down and
 * sent, three things are added to it where they can be had:
 *
 *   ParentImage    the program that started this one, when the sensor's own table had lost it
 *                  (asked of Windows by the number of the process, while it is still running)
 *   Signer         who signed the program that did it (Image)
 *   ParentSigner   ...the program that started it (ParentImage)
 *   ParentImage2   the program that started the starter, ParentImage3 the one that started that
 *   ParentSigner2  ...and who signed them (ParentSigner3)
 *                  A rule taken in from elsewhere sees names and words only; "cmd.exe started it"
 *                  says nothing, "a signed program the organisation uses started that cmd.exe"
 *                  does. Read off the sensor's own table of what started what (ksource.c
 *                  sd_proc_parent), so it is there for a starter that has ended as well. The line
 *                  stops where the table cannot tell, where a starter was only claimed
 *                  (ParentSpoofed), and after SD_WHO_STEPS. These are added after the rules were
 *                  compared: no rule can ask for them.
 *   SourceSigner   ...the program that reached into another (SourceImage)
 *   CommandLine    the whole of it, where the sensor handed over only its beginning (the driver keeps
 *                  511 letters of a command; a tool that packs a script into its command writes
 *                  thousands). What a command does cannot be judged by its first lines, so for a
 *                  detection - and only for one - the rest is read from the process itself while it
 *                  still runs, up to SD_WHOLE_MAX bytes, and goes out in place of the beginning
 *                  with CommandLineCut = "false" (that is all of it) or "true" (it was longer still).
 *                  The beginning is what Windows gave the sensor when the process was made; the rest
 *                  is what the process shows a moment later, and is taken only when it starts with
 *                  that beginning. A process that has ended already keeps its beginning, as before.
 *                  The rules were compared with the beginning: this changes what is written down
 *                  and sent about a detection, not what is detected. The PC's own page shows the
 *                  beginning, as before.
 *
 * A signer is named only when Windows accepts the signature of that very file, on a disk of
 * this PC, and the file itself is what is signed (a program out of a Store package is named by
 * what its package calls itself, which is no signature in that name: none is given for it).
 * No field = nothing can be said; the management console then treats the program as unknown,
 * which is the careful side (it never calls such a detection "known to be fine").
 *
 * Only for what the sensor of this PC reports as it happens (run_kernel sets g_who_live): an
 * old log that is read again names processes and files of another time, or of another PC.
 *
 * Asked of Windows once per file and remembered until the file changes (128 files). It runs on
 * the thread the detections are made on, after the answer to the detection (a program that is
 * to be ended is ended first), and only for detections that are recorded - at most twenty a
 * minute of each rule. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <stdlib.h>
#include <string.h>

#ifndef SD_WHO_TRUST            /* a test puts its own in */
#define SD_WHO_TRUST sd_file_trust
#endif
#ifndef SD_WHO_PARENT
#define SD_WHO_PARENT who_process_image
#endif
#ifndef SD_WHO_UP
#define SD_WHO_UP sd_proc_parent
#endif
#ifndef SD_WHO_COMMAND
#define SD_WHO_COMMAND who_process_command
#endif
#define SD_WHO_STEPS      3     /* how far up the line of starters a detection says */
#define SD_WHO_MAX        128
#define SD_WHO_RETRY_SECS 600   /* a file that could not be read is asked about again after this */

volatile LONG g_who_live;       /* 1 = the events are of this PC, now */

typedef struct {
    char path[SD_APP_PATHSZ];
    unsigned long long size, mtime;
    long long at, used;
    int sig, kind;
    char org[SD_APP_ORGSZ];
} WhoEntry;

static WhoEntry* g_who;
static int g_who_n;
static SdTrust g_who_trust;
static volatile LONG g_who_state;       /* 0 = no lock yet, 1 = being made, 2 = ready */
static CRITICAL_SECTION g_who_cs;

static void who_lock(void) {
    if (InterlockedCompareExchange(&g_who_state, 1, 0) == 0) {
        InitializeCriticalSection(&g_who_cs);
        InterlockedExchange(&g_who_state, 2);
    }
    while (g_who_state != 2) Sleep(1);
    EnterCriticalSection(&g_who_cs);
}

/* ---- pure part (tested) ---- */

/* The place of a program as the sensor names it, as a place on a disk of this PC ("C:\..."):
 * "\??\C:\..." and "\SystemRoot\..." are the same file under another name. 0 = not such a place. */
int sd_who_place(const char* image, const char* windir, char* out, int outsz) {
    const char* p = image;
    out[0] = 0;
    if (!image || !image[0]) return 0;
    if (strncmp(p, "\\??\\", 4) == 0) p += 4;
    if (_strnicmp(p, "\\SystemRoot\\", 12) == 0) {
        if (!windir || !windir[0] || (int)(strlen(windir) + strlen(p + 11)) >= outsz) return 0;
        strcpy(out, windir);
        strcat(out, p + 11);
    } else {
        if ((int)strlen(p) >= outsz) return 0;
        strcpy(out, p);
    }
    if (!(((out[0] >= 'A' && out[0] <= 'Z') || (out[0] >= 'a' && out[0] <= 'z')) && out[1] == ':' && out[2] == '\\' && out[3])) { out[0] = 0; return 0; }
    return 1;
}

/* who signed, as the detection says it: "" unless Windows accepts the signature of the file itself */
void sd_who_word(int sig, int kind, const char* org, char* out, int outsz) {
    out[0] = 0;
    if (sig == SD_SIG_OK && kind != SD_APPK_STORE && org && org[0]) sd_copy(out, outsz, org);
}

static int who_has(const SdEvent* e, const char* name) {
    const char* v = sd_event_get(e, name);
    return v && v[0];
}

static void who_set(SdEvent* e, const char* name, const char* val) {
    if (!val || !val[0] || e->field_count >= SD_MAX_FIELDS || who_has(e, name)) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, val);
    e->field_count++;
}

/* ---- asking Windows ---- */

static int who_stat(const wchar_t* path, unsigned long long* size, unsigned long long* mtime) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fa) || (fa.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return 0;
    *size = ((unsigned long long)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
    *mtime = ((unsigned long long)fa.ftLastWriteTime.dwHighDateTime << 32) | fa.ftLastWriteTime.dwLowDateTime;
    return 1;
}

static int who_own_drive(const wchar_t* path) {
    wchar_t root[4];
    UINT type;
    root[0] = path[0]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
    type = GetDriveTypeW(root);
    return type == DRIVE_FIXED || type == DRIVE_RAMDISK;
}

/* the place of the program a running process was started from; 0 = it cannot be told */
static int who_process_image(unsigned long pid, char* out, int outsz) {
    HANDLE h;
    wchar_t w[SD_APP_PATHSZ];
    DWORD n = SD_APP_PATHSZ;
    int ok = 0;
    out[0] = 0;
    if (pid < 8) return 0;
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    if (QueryFullProcessImageNameW(h, 0, w, &n) && WideCharToMultiByte(CP_UTF8, 0, w, -1, out, outsz, NULL, NULL) > 0) ok = 1;
    CloseHandle(h);
    if (!ok) out[0] = 0;
    return ok;
}

/* ...for the parts that know a program by its number only (scripts.c) */
int sd_who_image(unsigned long pid, char* out, int outsz) { return who_process_image(pid, out, outsz); }

/* ---- the whole command ---- */

/* The command a running process was started with, as UTF-16 (not ended with a 0): the number of
 * letters, 0 = it cannot be told. Windows hands it over to anybody who may ask the process
 * anything at all (class 60, from Windows 8.1 on). */
static int who_process_command(unsigned long pid, wchar_t* out, int outchars) {
    typedef LONG (WINAPI *NtQip)(HANDLE, int, PVOID, ULONG, PULONG);
    typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UStr;
    static NtQip ask;
    static unsigned char buf[sizeof(UStr) + 32768 * sizeof(wchar_t)];      /* the thread the detections are made on */
    HANDLE h;
    ULONG got = 0;
    int n = 0;
    if (pid < 8) return 0;
    if (!ask) {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        ask = nt ? (NtQip)(void*)GetProcAddress(nt, "NtQueryInformationProcess") : NULL;
        if (!ask) return 0;
    }
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    if (ask(h, 60, buf, (ULONG)sizeof buf, &got) >= 0) {
        const UStr* u = (const UStr*)buf;
        n = u->Length / (int)sizeof(wchar_t);
        if (!u->Buffer || n <= 0) n = 0;
        else {
            if (n > outchars) n = outchars;
            memcpy(out, u->Buffer, (size_t)n * sizeof(wchar_t));
        }
    }
    CloseHandle(h);
    return n;
}

static char         g_whole[SD_WHOLE_MAX];
static int          g_whole_cut;
static const SdEvent* g_whole_ev;       /* the event it was read for */
static const SdEvent* g_whole_out;      /* ...and what it goes out with (sd_whole_show) */
static int          g_whole_field;
static DWORD        g_whole_thread;

/* More of the command of the process this event is about than the event has: 1 = held, until the
 * next call. Asked only where the event's own text is as long as a sensor hands over at most. */
int sd_whole_read(const SdEvent* e) {
    static wchar_t w[32768];
    const char* v;
    const char* p;
    int i, field = -1, have, n, got = 0, same;
    g_whole_ev = g_whole_out = NULL;
    if (!e || !g_who_live || strcmp(e->category, "process_creation") != 0) return 0;
    for (i = 0; i < e->field_count; i++)
        if (_stricmp(e->fields[i].name, "CommandLine") == 0) { field = i; break; }
    p = sd_event_get(e, "ProcessId");
    if (field < 0 || !p) return 0;
    v = e->fields[field].value;
    have = (int)strlen(v);
    if (have < SD_WHOLE_FROM) return 0;                       /* the sensor had room for all of it */
    n = SD_WHO_COMMAND(strtoul(p, NULL, 10), w, 32768);
    g_whole_cut = 0;
    while (n > 0) {                                         /* as much of it as fits, cut at a whole letter */
        got = WideCharToMultiByte(CP_UTF8, 0, w, n, g_whole, SD_WHOLE_MAX - 1, NULL, NULL);
        if (got > 0) break;
        g_whole_cut = 1;
        n -= n > 64 ? n / 16 : 1;
    }
    if (n <= 0 || got <= have) return 0;
    g_whole[got] = 0;
    /* the same process, and the same command: it starts with what the sensor saw (but for the
     * last letters, where the sensor may have cut a letter in two) */
    same = have - 4;
    if (memcmp(g_whole, v, (size_t)same) != 0) return 0;
    g_whole_ev = e;
    g_whole_field = field;
    g_whole_thread = GetCurrentThreadId();
    return 1;
}

/* ...for the rules to look at (detect.c): all that was read for this event, or NULL */
const char* sd_whole_text(const SdEvent* e) {
    return (e && e == g_whole_ev && GetCurrentThreadId() == g_whole_thread) ? g_whole : NULL;
}

void sd_whole_show(const SdEvent* e) { g_whole_out = g_whole_ev ? e : NULL; }

const char* sd_whole_of(const SdEvent* e, int field, int* cut) {
    if (!e || e != g_whole_out || field != g_whole_field || GetCurrentThreadId() != g_whole_thread) return NULL;
    if (_stricmp(e->fields[field].name, "CommandLine") != 0) return NULL;      /* (a copy keeps its fields where they were) */
    if (cut) *cut = g_whole_cut;
    return g_whole;
}

/* Who signed the file at `place` ("C:\...", UTF-8): `out` gets the name, "" = nobody that can be named. */
void sd_who_signer(const char* place, char* out, int outsz) {
    wchar_t w[SD_APP_PATHSZ];
    unsigned long long size = 0, mtime = 0;
    long long now = sd_unix_now();
    int i, slot = -1;
    WhoEntry* e;
    out[0] = 0;
    if (!place || !place[0] || (int)strlen(place) >= SD_APP_PATHSZ) return;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, place, -1, w, SD_APP_PATHSZ)) return;
    if (!who_own_drive(w) || !who_stat(w, &size, &mtime)) return;
    who_lock();
    if (!g_who) g_who = (WhoEntry*)calloc(SD_WHO_MAX, sizeof(WhoEntry));
    if (!g_who) { LeaveCriticalSection(&g_who_cs); return; }
    for (i = 0; i < g_who_n; i++)
        if (_stricmp(g_who[i].path, place) == 0) { slot = i; break; }
    if (slot >= 0) {
        e = &g_who[slot];
        if (e->size == size && e->mtime == mtime && !(e->sig == SD_SIG_UNKNOWN && now - e->at >= SD_WHO_RETRY_SECS)) {
            e->used = now;
            sd_who_word(e->sig, e->kind, e->org, out, outsz);
            LeaveCriticalSection(&g_who_cs);
            return;
        }
    } else if (g_who_n < SD_WHO_MAX) {
        slot = g_who_n++;
    } else {
        slot = 0;
        for (i = 1; i < g_who_n; i++) if (g_who[i].used < g_who[slot].used) slot = i;     /* the one not asked about for the longest */
    }
    e = &g_who[slot];
    memset(e, 0, sizeof *e);
    sd_copy(e->path, sizeof e->path, place);
    e->size = size; e->mtime = mtime; e->at = e->used = now;
    e->sig = SD_WHO_TRUST(&g_who_trust, w, e->org, sizeof e->org, &e->kind);
    sd_who_word(e->sig, e->kind, e->org, out, outsz);
    LeaveCriticalSection(&g_who_cs);
}

static void who_name(SdEvent* e, const char* image_field, const char* signer_field, const char* windir) {
    char place[SD_APP_PATHSZ], org[SD_APP_ORGSZ];
    const char* image = sd_event_get(e, image_field);
    if (!image || !sd_who_place(image, windir, place, sizeof place)) return;
    sd_who_signer(place, org, sizeof org);
    who_set(e, signer_field, org);
}

/* Add what can be said about the programs this detection names (see the top of this file). */
void sd_who_enrich(SdEvent* e) {
    char windir[MAX_PATH];
    if (!e || !g_who_live) return;
    if (!GetWindowsDirectoryA(windir, MAX_PATH)) windir[0] = 0;
    if (sd_striequals(e->category, SD_SCRIPT_CATEGORY) && !who_has(e, "ParentProcessId")) {     /* (the part that found it may not ask: the table is this thread's) */
        const char* v = sd_event_get(e, "ProcessId");
        char image[SD_APP_PATHSZ], num[16];
        unsigned long up = 0;
        if (v && SD_WHO_UP(strtoul(v, NULL, 10), &up, image, sizeof image)) {
            snprintf(num, sizeof num, "%lu", up);
            who_set(e, "ParentProcessId", num);
            who_set(e, "ParentImage", image);
        }
    }
    if (!who_has(e, "ParentImage")) {
        const char* v = sd_event_get(e, "ParentProcessId");
        char image[SD_APP_PATHSZ];
        if (v && SD_WHO_PARENT(strtoul(v, NULL, 10), image, sizeof image)) who_set(e, "ParentImage", image);
    }
    {   /* what started the starter, and what started that */
        const char* v = sd_event_get(e, "ParentProcessId");
        const char* claimed = sd_event_get(e, "ParentSpoofed");
        unsigned long pid = v ? strtoul(v, NULL, 10) : 0;
        int step;
        if (claimed && _stricmp(claimed, "true") == 0) pid = 0;     /* the starter itself was only claimed */
        for (step = 2; pid && step <= SD_WHO_STEPS; step++) {
            char image[SD_APP_PATHSZ], name[SD_MAX_NAME];
            unsigned long up = 0;
            if (!SD_WHO_UP(pid, &up, image, sizeof image)) break;
            snprintf(name, sizeof name, "ParentImage%d", step);
            if (who_has(e, name)) break;
            who_set(e, name, image);
            pid = up;
        }
    }
    who_name(e, "Image", "Signer", windir);
    who_name(e, "ParentImage", "ParentSigner", windir);
    who_name(e, "ParentImage2", "ParentSigner2", windir);
    who_name(e, "ParentImage3", "ParentSigner3", windir);
    who_name(e, "SourceImage", "SourceSigner", windir);
}
