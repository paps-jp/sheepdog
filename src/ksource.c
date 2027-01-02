/* Kernel sensor consumer (user mode). Opens \\.\sheepdogsensor, drains SD_KEVENTs
 * via a METHOD_BUFFERED IOCTL, normalizes them into SdEvent, and feeds the SAME
 * detection engine / sink / uploader as the Sysmon path. ParentImage is enriched
 * here (in user mode) from a pid->image cache, keeping the kernel minimal. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <winioctl.h>
#include <tlhelp32.h>
#include "sheepdog_sensor.h"
#include <string.h>
#include <stdlib.h>

/* --- pid -> image cache for ParentImage/SourceImage enrichment ---
 * It also remembers which process started which, so that a detection can say what started the
 * starter (sd_proc_parent, used by who.c). Windows gives the number of a process that has ended
 * to a new one, so each row says when its process began (`born`): a row that began after the
 * process it is said to have started is another program with the old number, and is not believed.
 * Only the thread that reads the sensor writes in this table (the detections are made on it too).
 *
 * The numbers Windows gives are multiples of four. One has a place among PIDWAYS rows, shared with the
 * numbers PIDSETS*4 away from it; when they are all taken, the one that ended first makes room. A
 * program that still runs and is not in here (any more) is asked about (pidmap_get): without the name
 * of what started a program, no rule about that can match. */
typedef struct { unsigned long pid, ppid; unsigned long long born; int claimed, ended; char image[300]; } PidImg;
#define PIDWAYS 4
#define PIDSETS 2048
static PidImg g_pidmap[PIDSETS * PIDWAYS];
static SRWLOCK g_pidmap_lock = SRWLOCK_INIT;   /* written by the sensor's thread; who.c asks from another one too (a stopped script, gatekeep.c) */
static unsigned long long g_pid_last;       /* the `born` given last: one that is seen starting gets a later one */

/* the row of `pid`, NULL = it has none */
static PidImg* pidmap_row(unsigned long pid) {
    PidImg* p = &g_pidmap[(pid >> 2) % PIDSETS * PIDWAYS];
    int i;
    for (i = 0; i < PIDWAYS; i++) if (p[i].pid == pid && p[i].image[0]) return &p[i];
    return NULL;
}

/* born: 0 = not known. claimed: the process that made it named another as its parent (ParentSpoofed). */
static void pidmap_put(unsigned long pid, const char* image, unsigned long ppid, unsigned long long born, int claimed) {
    PidImg* set = &g_pidmap[(pid >> 2) % PIDSETS * PIDWAYS];
    PidImg* p;
    int i;
    AcquireSRWLockExclusive(&g_pidmap_lock);
    p = pidmap_row(pid);
    for (i = 0; i < PIDWAYS && !p; i++) if (!set[i].image[0]) p = &set[i];
    if (!p) {       /* no room: one that has ended goes before one that runs, and of two the one that began first */
        p = set;
        for (i = 1; i < PIDWAYS; i++)
            if (set[i].ended != p->ended ? set[i].ended : set[i].born < p->born) p = &set[i];
    }
    p->pid = pid;
    p->ppid = ppid;
    p->born = born;
    p->claimed = claimed;
    p->ended = 0;
    sd_copy(p->image, sizeof p->image, image);
    ReleaseSRWLockExclusive(&g_pidmap_lock);
}

/* It ended: its row stays (what it did may still be on its way to us) until another needs the place. */
static void pidmap_end(unsigned long pid) {
    PidImg* p;
    AcquireSRWLockExclusive(&g_pidmap_lock);
    p = pidmap_row(pid);
    if (p) p->ended = 1;
    ReleaseSRWLockExclusive(&g_pidmap_lock);
}
static unsigned long long pidmap_now(void) {
    FILETIME ft;
    unsigned long long t;
    GetSystemTimeAsFileTime(&ft);
    t = ((unsigned long long)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    if (t <= g_pid_last) t = g_pid_last + 1;    /* two in the same tick of the clock: still one after the other */
    g_pid_last = t;
    return t;
}

/* The process that started `pid`: its number and the place of its program. 0 = it cannot be told -
 * the table does not know the process or what started it, the starter was only claimed (the one
 * that made the process named another: nothing above it is real), or the starter's number belongs
 * to a program that began later (the number was given out again). Wrong the careful way: a line
 * that stops early is only shorter. */
int sd_proc_parent(unsigned long pid, unsigned long* ppid, char* image, int imagesz) {
    const PidImg* c;
    const PidImg* p;
    int ok = 0;
    if (image && imagesz > 0) image[0] = 0;
    if (!ppid || !image || pid < 8) return 0;
    AcquireSRWLockShared(&g_pidmap_lock);
    c = pidmap_row(pid);
    if (c && c->born && !c->claimed && c->ppid >= 8 && c->ppid != pid) {
        p = pidmap_row(c->ppid);
        ok = p && p->born && p->born <= c->born;
        if (ok) { *ppid = p->pid; sd_copy(image, imagesz, p->image); }
    }
    ReleaseSRWLockShared(&g_pidmap_lock);
    return ok;
}

/* What Windows says of a program that runs: its place, and when it began. 0 = it cannot be told. */
static int pid_windows(unsigned long pid, char* image, int imagesz, unsigned long long* born) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    wchar_t path[512];
    DWORD n = 512;
    FILETIME made = { 0, 0 }, gone, kt, ut;
    int ok;
    image[0] = 0;
    if (!h) return 0;
    ok = QueryFullProcessImageNameW(h, 0, path, &n) && WideCharToMultiByte(CP_UTF8, 0, path, -1, image, imagesz, NULL, NULL) > 0
         && GetProcessTimes(h, &made, &gone, &kt, &ut);
    if (ok) *born = ((unsigned long long)made.dwHighDateTime << 32) | made.dwLowDateTime;
    CloseHandle(h);
    return ok && image[0];
}
#ifndef SD_PID_WINDOWS          /* a test puts its own in */
#define SD_PID_WINDOWS pid_windows
#endif

/* The program behind a number in an event of the time `at` (0 = not known: only the table is looked
 * at). One that began after the event is another program that was given the number since. What
 * started it is not taken over from here: whether that was only claimed is not known any more. */
static const char* pidmap_get(unsigned long pid, long long at) {
    const PidImg* p = pidmap_row(pid);
    char image[sizeof p->image];
    unsigned long long born = 0;
    if (p) return p->image;
    if (pid < 8 || at <= 0 || !SD_PID_WINDOWS(pid, image, sizeof image, &born) || born > (unsigned long long)at) return NULL;
    pidmap_put(pid, image, 0, born, 0);
    p = pidmap_row(pid);
    return p ? p->image : NULL;
}

/* seed the cache with already-running processes (lsass, services, etc.) so
 * ParentImage/TargetImage resolve for processes that predate the agent. */
static void pidmap_seed(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    if (snap == INVALID_HANDLE_VALUE) return;
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            char img[300];
            unsigned long long born = 0;        /* when Windows says it began: what the order of two of them is read off */
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            img[0] = 0;
            if (h) {
                wchar_t path[512];
                DWORD n = 512;
                FILETIME made, gone, kt, ut;
                if (QueryFullProcessImageNameW(h, 0, path, &n))
                    WideCharToMultiByte(CP_UTF8, 0, path, -1, img, sizeof img, NULL, NULL);
                if (GetProcessTimes(h, &made, &gone, &kt, &ut))
                    born = ((unsigned long long)made.dwHighDateTime << 32) | made.dwLowDateTime;
                CloseHandle(h);
            }
            if (!img[0]) {  /* fallback: leading '\' so endswith rules still match */
                char base[260];
                WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, base, sizeof base, NULL, NULL);
                snprintf(img, sizeof img, "\\%s", base);
            }
            pidmap_put(pe.th32ProcessID, img, pe.th32ParentProcessID, born, 0);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

/* A string from the driver (UTF-16, at most SD_STR_MAX units) as UTF-8. One that does not fit
 * is cut at a whole character, never dropped: an empty CommandLine or Image matches no rule at
 * all, so a long command line of Japanese text (three bytes a character) would have hidden
 * everything in front of it. The buffers below hold the longest there can be; the cutting is
 * for a caller with a smaller one. */
static void w2u(const wchar_t* w, char* out, int outsz) {
    int n = (int)wcsnlen(w, SD_STR_MAX);        /* the driver ends its strings; do not count on it */
    if (outsz <= 0) return;
    while (n > 0) {
        int got = WideCharToMultiByte(CP_UTF8, 0, w, n, out, outsz - 1, NULL, NULL);
        if (got > 0) { out[got] = 0; return; }
        n -= n > 16 ? n / 8 : 1;                /* too long for the buffer: try with less of it */
    }
    out[0] = 0;
}

static void set_field(SdEvent* e, const char* name, const char* val) {
    if (!val || e->field_count >= SD_MAX_FIELDS) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, val);
    e->field_count++;
}

/* returns 1 if the event should be fed to detection, 0 otherwise */
static int kevent_to_sdevent(const SD_KEVENT* k, const char* host, SdEvent* e) {
    char img[SD_STR_MAX * 3 + 1], cl[SD_STR_MAX * 3 + 1], num[24];      /* a UTF-16 unit is at most three bytes of UTF-8 */
    memset(e, 0, sizeof *e);
    sd_copy(e->host, sizeof e->host, host);
    {
        FILETIME ft; SYSTEMTIME st; ULARGE_INTEGER u;
        u.QuadPart = k->time100ns;
        ft.dwLowDateTime = u.LowPart; ft.dwHighDateTime = u.HighPart;
        if (FileTimeToSystemTime(&ft, &st))
            snprintf(e->time, sizeof e->time, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                     st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    }

    switch (k->kind) {
    case SD_EV_PROCESS_CREATE:
        e->event_id = 1;
        sd_copy(e->category, sizeof e->category, "process_creation");
        w2u(k->image, img, sizeof img);
        w2u(k->cmdline, cl, sizeof cl);
        set_field(e, "Image", img);
        set_field(e, "CommandLine", cl);
        snprintf(num, sizeof num, "%lu", k->pid);  set_field(e, "ProcessId", num);
        snprintf(num, sizeof num, "%lu", k->ppid); set_field(e, "ParentProcessId", num);
        set_field(e, "ParentImage", pidmap_get(k->ppid, k->time100ns));  /* enriched in user mode */
        /* A driver with SD_FEAT_CREATOR_PID names the process that really made the
         * call. It differs from the parent when the caller chose the parent, which
         * malware does to hide where it came from and Windows itself does for an
         * elevated start (UAC): a rule on ParentSpoofed has to allow for that. */
        if (k->extra) {
            snprintf(num, sizeof num, "%lu", k->extra); set_field(e, "CreatorProcessId", num);
            set_field(e, "CreatorImage", pidmap_get(k->extra, k->time100ns));
            set_field(e, "ParentSpoofed", k->extra != k->ppid ? "true" : "false");
        }
        pidmap_put(k->pid, img, k->ppid, pidmap_now(), k->extra && k->extra != k->ppid);    /* remember for children */
        return 1;

    case SD_EV_THREAD_CREATE:
        if (k->extra == k->pid) return 0;   /* only cross-process (remote) threads */
        e->event_id = 8;
        sd_copy(e->category, sizeof e->category, "create_remote_thread");
        snprintf(num, sizeof num, "%lu", k->extra); set_field(e, "SourceProcessId", num);
        snprintf(num, sizeof num, "%lu", k->pid);   set_field(e, "TargetProcessId", num);
        set_field(e, "SourceImage", pidmap_get(k->extra, k->time100ns));
        set_field(e, "TargetImage", pidmap_get(k->pid, k->time100ns));
        return 1;

    case SD_EV_PROCESS_ACCESS:
        e->event_id = 10;
        sd_copy(e->category, sizeof e->category, "process_access");
        snprintf(num, sizeof num, "%lu", k->extra);   set_field(e, "SourceProcessId", num);
        snprintf(num, sizeof num, "%lu", k->pid);     set_field(e, "TargetProcessId", num);
        snprintf(num, sizeof num, "0x%lx", k->access); set_field(e, "GrantedAccess", num);
        set_field(e, "SourceImage", pidmap_get(k->extra, k->time100ns));
        set_field(e, "TargetImage", pidmap_get(k->pid, k->time100ns));
        return 1;

    case SD_EV_REGISTRY_SET:
        e->event_id = 13;
        sd_copy(e->category, sizeof e->category, "registry_event");
        w2u(k->image, img, sizeof img);
        w2u(k->cmdline, cl, sizeof cl);
        set_field(e, "TargetObject", img);      /* full key path */
        set_field(e, "Details", cl);            /* value name (Sigma-ish) */
        snprintf(num, sizeof num, "%lu", k->pid); set_field(e, "ProcessId", num);
        set_field(e, "Image", pidmap_get(k->pid, k->time100ns));
        return 1;

    case SD_EV_FILE_CREATE:
        e->event_id = 11;
        sd_copy(e->category, sizeof e->category, "file_event");
        w2u(k->image, img, sizeof img);
        set_field(e, "TargetFilename", img);
        snprintf(num, sizeof num, "%lu", k->pid); set_field(e, "ProcessId", num);
        set_field(e, "Image", pidmap_get(k->pid, k->time100ns));
        return 1;

    case SD_EV_FILE_RENAME:
        e->event_id = 15;   /* Sysmon: FileRename */
        sd_copy(e->category, sizeof e->category, "file_event");
        w2u(k->image, img, sizeof img);
        set_field(e, "TargetFilename", img);   /* post-rename path (new name) */
        set_field(e, "RenameOp", "rename");
        snprintf(num, sizeof num, "%lu", k->pid); set_field(e, "ProcessId", num);
        set_field(e, "Image", pidmap_get(k->pid, k->time100ns));
        return 1;

    case SD_EV_IMAGE_LOAD:
        /* only arrives when an agent asked the driver for it (off by default) */
        w2u(k->image, img, sizeof img);
        if (!img[0]) return 0;              /* Windows had no name: nothing a rule could match */
        if (k->access & SD_IMG_KERNEL) {
            e->event_id = 6;                /* Sysmon: DriverLoad */
            sd_copy(e->category, sizeof e->category, "driver_load");
        } else {
            e->event_id = 7;                /* Sysmon: ImageLoad */
            sd_copy(e->category, sizeof e->category, "image_load");
            snprintf(num, sizeof num, "%lu", k->pid); set_field(e, "ProcessId", num);
            set_field(e, "Image", pidmap_get(k->pid, k->time100ns));
        }
        set_field(e, "ImageLoaded", img);
        /* what Windows checked the signature as (SE_SIGNING_LEVEL_*): 0 = not checked */
        snprintf(num, sizeof num, "%lu", SD_IMG_SIGLEVEL(k->access)); set_field(e, "SignatureLevel", num);
        return 1;

    case SD_EV_PROCESS_EXIT:
        pidmap_end(k->pid);
        return 0;

    default:
        return 0;
    }
}

static volatile LONG g_kstop = 0;
static BOOL WINAPI kctrl(DWORD type) { (void)type; InterlockedExchange(&g_kstop, 1); return TRUE; }

/* ---- self-monitor (CBE-style): detect removal of our kernel callbacks ----
 * We never read kernel callback arrays (that path is BYOVD-adjacent and BSOD-
 * prone). Instead we probe the callbacks end-to-end: spawn a suspended canary
 * process (should raise a process-create event) and open it with VM_READ
 * (should raise a process-access event). If the driver does NOT report them,
 * the corresponding callback has been unhooked -> tamper alert. */
static volatile LONG g_canary_pid    = 0;
static volatile LONG g_canary_create = 0;
static volatile LONG g_canary_access = 0;
static volatile LONG g_selfmon_stop  = 0;
static HANDLE   g_selfmon_thread = NULL;
static SdEngine* g_selfmon_eng   = NULL;

/* What raises the PC's warning is in the PC's own list of detections too: its page says "what
 * was found is in the history", and for this one nothing was there (it does not come through the
 * rules, so it missed recent.c). One line an hour while it lasts: the check is made every minute. */
#ifndef SD_TAMPER_LIST
#define SD_TAMPER_LIST recent_add         /* recent.c; a test puts its own in */
#endif
#define SD_TAMPER_LIST_EVERY 3600
static long long g_tamper_listed;

static void emit_tamper(const char* detail) {
    SdRule r;
    SdEvent e;
    long long now = sd_unix_now();
    memset(&r, 0, sizeof r);
    memset(&e, 0, sizeof e);
    sd_copy(r.title, sizeof r.title, "Kernel callback tampering suspected (self-protection)");
    sd_copy(r.id, sizeof r.id, "self_tamper_callback");
    sd_copy(r.level, sizeof r.level, "high");
    sd_copy(r.ja, sizeof r.ja, "このパソコンの見守りの仕組みが、外から止められたようです");   /* as the console words it (tools/rules_export.py) */
    sd_copy(e.category, sizeof e.category, "edr_selfprotect");
    sd_computer_name(e.host, sizeof e.host);
    sd_now_iso8601(e.time, sizeof e.time);
    set_field(&e, "Detail", detail);
    sd_log("SELF-PROTECT: %s", detail);
    sink_emit(g_selfmon_eng->sink, &r, &e);
    g_selfmon_eng->hits++;
    if (now - g_tamper_listed >= SD_TAMPER_LIST_EVERY) { g_tamper_listed = now; SD_TAMPER_LIST(&r, &e, SD_ACT_NONE); }
    if (g_uploader_on) {
        char* j = (char*)malloc(SD_ALERT_JSON_MAX);
        if (j) { sd_format_alert_json(j, SD_ALERT_JSON_MAX, &r, &e); uploader_enqueue_json(j); free(j); }
    }
}

/* The processes the driver reported as started, the last of them: the loop that reads the driver
 * writes each one down. The canary is looked up here, because its number is only known when
 * CreateProcess has returned - and by then the loop may already have read its event (a busy PC:
 * this thread loses the processor in between). Looking only at "is it the canary's number" in
 * the loop missed exactly that, and said the watching had been cut when it had not. */
#define SD_MADE_N 256
static volatile LONG g_made[SD_MADE_N];
static volatile LONG g_made_at = 0;
static void made_note(LONG pid) { InterlockedExchange(&g_made[(ULONG)InterlockedIncrement(&g_made_at) % SD_MADE_N], pid); }
static int made_has(LONG pid) {
    int i;
    if (!pid) return 0;
    for (i = 0; i < SD_MADE_N; i++) if (g_made[i] == pid) return 1;
    return 0;
}

/* How many events the driver has dropped so far (its queue was full), asked for now. Only the
 * loop that reads the driver talks to it: this asks the loop, and waits a moment for the answer.
 * -1 = not known. */
static volatile LONG g_drop_now = -1;
static volatile LONG g_drop_ask = 0;
#ifndef SD_DROP_FRESH
static LONG drop_fresh(void) {
    int i;
    InterlockedExchange(&g_drop_ask, 1);
    for (i = 0; i < 40 && g_drop_ask && !g_selfmon_stop; i++) Sleep(50);
    return g_drop_ask ? -1 : g_drop_now;
}
#define SD_DROP_FRESH drop_fresh
#endif

/* What one try says. Events the driver dropped while it ran make it say nothing: the canary's
 * own events may be among them, and a full queue is a busy PC, not a cut callback. */
enum { CANARY_OK = 0, CANARY_NO_CREATE, CANARY_NO_ACCESS, CANARY_BUSY };
static int canary_verdict(int create, int access, LONG drop_before, LONG drop_after) {
    if (create && access) return CANARY_OK;
    if (drop_before >= 0 && drop_after >= 0 && drop_after != drop_before) return CANARY_BUSY;
    return create ? CANARY_NO_ACCESS : CANARY_NO_CREATE;
}

/* one try: 1 = it ran (the two flags say what was reported), 0 = it could not be started, or we are stopping */
static int canary_once(int steps, DWORD* pid) {
    wchar_t self[MAX_PATH];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    int i;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    InterlockedExchange(&g_canary_create, 0);
    InterlockedExchange(&g_canary_access, 0);
    /* our own exe, created suspended and killed before it runs a single insn */
    if (!CreateProcessW(self, NULL, NULL, NULL, FALSE,
                        CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return 0;
    InterlockedExchange(&g_canary_pid, (LONG)pi.dwProcessId);
    *pid = pi.dwProcessId;
    {   /* cross-process open with a dangerous right -> should fire the Ob callback */
        HANDLE h = OpenProcess(PROCESS_VM_READ, FALSE, pi.dwProcessId);
        if (h) CloseHandle(h);
    }
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    for (i = 0; i < steps && !g_selfmon_stop; i++) {      /* time for the events to flow */
        Sleep(200);
        if (!g_canary_create && made_has((LONG)pi.dwProcessId)) InterlockedExchange(&g_canary_create, 1);
        if (g_canary_create && g_canary_access) break;
    }
    InterlockedExchange(&g_canary_pid, 0);
    return g_selfmon_stop ? 0 : 1;     /* stopping: the events had no time to arrive, that is not tampering */
}

/* The check, once a minute. It says "cut" only when three tries in a row saw nothing AND the
 * driver dropped nothing meanwhile: the first try waits 2.8 s, the next two 8 s (a busy PC hands
 * the events on late). This warning is shown to the person in red and mailed; said wrongly a few
 * times a week (every time the PC was busy building or installing) it would not be believed
 * the day it is true. */
#define SD_CANARY_TRIES 3
static void run_canary(void) {
    int tries, v = CANARY_OK;
    DWORD pid = 0;
    for (tries = 0; tries < SD_CANARY_TRIES; tries++) {
        LONG d0 = SD_DROP_FRESH(), d1;
        if (!canary_once(tries ? 40 : 14, &pid)) return;
        d1 = (g_canary_create && g_canary_access) ? d0 : SD_DROP_FRESH();
        v = canary_verdict(g_canary_create, g_canary_access, d0, d1);
        if (v == CANARY_OK) break;
        if (v == CANARY_BUSY) {
            sd_log("self-monitor: not judged: the driver dropped events while the check ran (%ld -> %ld, its queue was full). Checked again in a minute",
                   d0, d1);
            return;                    /* neither fine nor cut: what the page says of the last check stays */
        }
        sd_log("self-monitor: canary %lu: %s was not reported (try %d of %d)", pid,
               v == CANARY_NO_CREATE ? "its start" : "the access to it", tries + 1, SD_CANARY_TRIES);
    }
    if (v == CANARY_NO_CREATE)
        emit_tamper("process-create callback did not fire for canary (PsSetCreateProcessNotifyRoutine removed?)");
    else if (v == CANARY_NO_ACCESS)
        emit_tamper("object callback did not fire for canary access (ObRegisterCallbacks removed?)");
    else
        sd_log("self-monitor: callbacks intact (canary %lu verified)", pid);
    {   /* the PC's own page says when this was last done, and how it went */
        char at[24];
        snprintf(at, sizeof at, "%lld", sd_unix_now());
        status_setv("check_at", at, "check", v == CANARY_OK ? "ok" : "bad", NULL);
    }
}

static DWORD WINAPI selfmon_thread(LPVOID arg) {
    int first = 1, i;
    (void)arg;
    while (!g_selfmon_stop) {
        int steps = first ? 10 : 300;   /* first probe at ~2s, then every ~60s */
        first = 0;
        for (i = 0; i < steps && !g_selfmon_stop; i++) Sleep(200);
        if (g_selfmon_stop) break;
        run_canary();
    }
    return 0;
}

void run_kernel_stop(void) { InterlockedExchange(&g_kstop, 1); }

/* New rules are on disk (update.c): the loop below reads them at its next turn. */
static volatile LONG g_kreload = 0;
void run_kernel_reload(void) { InterlockedExchange(&g_kreload, 1); }

static HANDLE open_sensor(void) {
    return CreateFileW(SD_WIN32_PATH, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, 0, NULL);
}

/* 1 = the kernel sensor's device can be opened. The driver is demand-start,
 * so when it is installed but not loaded this starts it first. */
int kernel_sensor_ensure(void) {
    HANDLE dev = open_sensor();
    SC_HANDLE scm, svc;
    int i;
    if (dev != INVALID_HANDLE_VALUE) { CloseHandle(dev); return 1; }

    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    svc = OpenServiceA(scm, "sheepdogsensor", SERVICE_START);
    if (!svc) { CloseServiceHandle(scm); return 0; }          /* not installed (or not admin) */
    if (!StartServiceA(svc, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
        sd_log("kernel sensor: start failed (err %lu)", GetLastError());
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    for (i = 0; i < 15; i++) {            /* up to ~3s for the device to appear */
        dev = open_sensor();
        if (dev != INVALID_HANDLE_VALUE) { CloseHandle(dev); return 1; }
        Sleep(200);
    }
    return 0;
}

/* ---- registry places the rules look at beyond the driver's own list ----
 * A freshly loaded driver reports value writes under the places a program uses to stay on the
 * PC (autoruns, services, logon, ...). The rules about documents also look at where Word,
 * Excel and the others keep what protects against a document's macros: whether macros run,
 * the protected view, the folders whose documents are trusted. From 1.1.0.0 the driver takes
 * a list (SD_FEAT_REG_KEYS), so these are added to the list it has - added, never taken away,
 * and what is already there is left as it is (the driver keeps its list across a restart of
 * the service). A key's path is matched by a part of it, A-Z in any case:
 *   ...\Software\Microsoft\Office\16.0\Word\Security                         VBAWarnings, AccessVBOM
 *   ...\Software\Microsoft\Office\16.0\Word\Security\ProtectedView           Disable...InPV
 *   ...\Software\Microsoft\Office\16.0\Word\Security\Trusted Locations\...   Path
 * Not all of \Microsoft\Office\: the programs write there all the time. */
static const wchar_t* const SD_OFFICE_REG_KEYS[] = {
    L"\\Word\\Security", L"\\Excel\\Security", L"\\PowerPoint\\Security", L"\\Access\\Security",
    L"\\Outlook\\Security", L"\\Publisher\\Security", L"\\Visio\\Security", L"\\OneNote\\Security",
};

/* Adds to `rk` (the list in effect) what of `want` is not in it. Returns how many were added;
 * -1 = the list is not one to build on (no entries, more than there can be, one without its end)
 * or has no room for all of them: nothing is to be sent. */
static int reg_keys_add(SD_REG_KEYS* rk, const wchar_t* const* want, int nwant) {
    unsigned long i;
    int w, added = 0;
    if (rk->count == 0 || rk->count > SD_REG_KEYS_MAX) return -1;
    for (i = 0; i < rk->count; i++) {
        rk->key[i][SD_REG_KEY_CHARS - 1] = 0;
        if (!rk->key[i][0]) return -1;
    }
    for (w = 0; w < nwant; w++) {
        for (i = 0; i < rk->count; i++) if (_wcsicmp(rk->key[i], want[w]) == 0) break;
        if (i < rk->count) continue;
        if (rk->count >= SD_REG_KEYS_MAX || wcslen(want[w]) >= SD_REG_KEY_CHARS) return -1;
        wcscpy(rk->key[rk->count++], want[w]);
        added++;
    }
    return added;
}

/* 1 = the places are watched (now, or already), 0 = this driver takes no list (older build),
 * -1 = it should have worked and did not. Detection goes on either way: the rules about those
 * places just never see an event. */
static int sensor_watch_keys(HANDLE dev, unsigned long features) {
    SD_REG_KEYS* rk;
    DWORD ret = 0;
    int added, rc = -1;
    if (!(features & SD_FEAT_REG_KEYS)) {
        sd_log("kernel sensor: this build takes no list of registry places; the settings of Word and Excel are not watched");
        return 0;
    }
    rk = (SD_REG_KEYS*)calloc(1, sizeof *rk);
    if (!rk) return -1;
    if (!DeviceIoControl(dev, SD_IOCTL_GET_REG_KEYS, NULL, 0, rk, sizeof *rk, &ret, NULL) || ret < sizeof *rk) {
        sd_log("kernel sensor: cannot read the registry places it watches (err %lu); the settings of Word and Excel are not watched", GetLastError());
        free(rk);
        return -1;
    }
    added = reg_keys_add(rk, SD_OFFICE_REG_KEYS, (int)(sizeof SD_OFFICE_REG_KEYS / sizeof SD_OFFICE_REG_KEYS[0]));
    if (added < 0) {
        sd_log("kernel sensor: the list of registry places (%lu) cannot be added to; the settings of Word and Excel are not watched", rk->count);
    } else if (added == 0) {
        sd_log("kernel sensor: the settings of Word and Excel are watched already (%lu registry places)", rk->count);
        rc = 1;
    } else {
        rk->size = sizeof *rk;
        rk->reserved[0] = rk->reserved[1] = 0;
        if (DeviceIoControl(dev, SD_IOCTL_SET_REG_KEYS, rk, sizeof *rk, NULL, 0, &ret, NULL)) {
            sd_log("kernel sensor: the settings of Word and Excel are watched (%lu registry places, %d added)", rk->count, added);
            rc = 1;
        } else {
            sd_log("kernel sensor: it did not take the list of registry places (err %lu); the settings of Word and Excel are not watched", GetLastError());
        }
    }
    free(rk);
    return rc;
}

/* What the agent asks of the driver each time it starts (the driver keeps its
 * configuration in memory only): driver loads on top of whatever is in effect.
 * Image loads are off in the driver by default because every process start
 * maps dozens of DLLs; drivers alone are a handful per boot, and a driver
 * brought in to switch protection off is what the rules look for.
 * Returns 1 = asked and accepted, 0 = this driver cannot (older build),
 * -1 = it should have worked and did not. Detection goes on either way. */
static int sensor_configure(void) {
    HANDLE dev = CreateFileW(SD_WIN32_PATH, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, 0, NULL);
    SD_DRIVER_INFO di;
    SD_CONFIG cfg;
    DWORD ret = 0;
    int rc = -1;
    if (dev == INVALID_HANDLE_VALUE) {
        sd_log("kernel sensor: cannot open it to set what is watched (err %lu); driver loads are not reported", GetLastError());
        return -1;
    }
    memset(&di, 0, sizeof di);
    if (!DeviceIoControl(dev, SD_IOCTL_GET_INFO, NULL, 0, &di, sizeof di, &ret, NULL) || ret < SD_DRIVER_INFO_MIN) {
        sd_log("kernel sensor: an older build that does not tell its version; driver loads are not reported");
        status_setv("drv_ver", "", NULL);
        CloseHandle(dev);
        return 0;
    }
    {
        char ver[24];
        snprintf(ver, sizeof ver, "%lu.%lu.%lu.%lu",
                 (di.version >> 24) & 0xFF, (di.version >> 16) & 0xFF, (di.version >> 8) & 0xFF, di.version & 0xFF);
        status_setv("drv_ver", ver, NULL);
    }
    sd_log("kernel sensor: version %lu.%lu.%lu.%lu, ABI %lu, features 0x%lx",
           (di.version >> 24) & 0xFF, (di.version >> 16) & 0xFF, (di.version >> 8) & 0xFF, di.version & 0xFF,
           di.abi, di.features);
    sensor_watch_keys(dev, di.features);        /* its own matter: whatever comes of it, the rest goes on */
    if (!(di.features & SD_FEAT_CONFIG) || !(di.features & SD_FEAT_IMAGE_LOAD)) {
        sd_log("kernel sensor: this build does not report driver loads");
        CloseHandle(dev);
        return 0;
    }
    memset(&cfg, 0, sizeof cfg);
    ret = 0;
    if (!DeviceIoControl(dev, SD_IOCTL_GET_CONFIG, NULL, 0, &cfg, sizeof cfg, &ret, NULL) || ret < sizeof cfg) {
        sd_log("kernel sensor: cannot read what is watched (err %lu); driver loads are not reported", GetLastError());
        CloseHandle(dev);
        return -1;
    }
    /* keep what is in effect (kinds, rights, queue length) and add to it. Drivers
     * only: with the flag off the driver would hand over every DLL as well. */
    cfg.size = sizeof cfg;
    cfg.event_mask |= SD_EV_BIT(SD_EV_IMAGE_LOAD);
    cfg.flags = (cfg.flags & SD_CFG_F_KNOWN) | SD_CFG_F_IMAGE_KERNEL_ONLY;
    cfg.generation = 0;
    cfg.reserved[0] = cfg.reserved[1] = 0;
    if (DeviceIoControl(dev, SD_IOCTL_SET_CONFIG, &cfg, sizeof cfg, NULL, 0, &ret, NULL)) {
        sd_log("kernel sensor: driver loads are reported (kinds 0x%lx)", cfg.event_mask);
        rc = 1;
    } else {
        sd_log("kernel sensor: it did not take the request to report driver loads (err %lu)", GetLastError());
    }
    CloseHandle(dev);
    return rc;
}

int run_kernel(const char* rules_path, const char* out_path) {
    SdRuleSet* rs;
    SdSink     sink;
    SdEngine   eng;
    HANDLE     dev;
    SD_KEVENT* batch;
    char       host[128];
    const int  BN = 64;
    int        fails = 0, rc = 0;
    ULONGLONG  next_health = 0;      /* when to ask the driver for its count of dropped events again */
    LONG       last_drop = -1;       /* the count the page was last told */

    sd_computer_name(host, sizeof host);

    rs = (SdRuleSet*)malloc(sizeof *rs);
    if (!rs) return 1;
    if (rules_load(rules_path, rs) < 0) { free(rs); return 1; }
    sd_log("loaded %d rules from %s", rs->rule_count, rules_path);
    sd_copy(g_rules_version, sizeof g_rules_version, rs->version);
    sd_modules_rules(rs);
    InterlockedExchange(&g_kreload, 0);

    kernel_sensor_ensure();
    dev = open_sensor();
    if (dev == INVALID_HANDLE_VALUE) {
        sd_log("kernel sensor: cannot open device (err %lu). Is sheepdog-sensor.sys loaded, and are you admin?",
               GetLastError());
        free(rs);
        return 1;
    }
    if (sink_open(&sink, out_path, 1) != 0) { CloseHandle(dev); free(rs); return 1; }

    batch = (SD_KEVENT*)malloc(sizeof(SD_KEVENT) * BN);
    if (!batch) { sink_close(&sink); CloseHandle(dev); free(rs); return 1; }

    eng.rs = rs; eng.sink = &sink; eng.seen = 0; eng.hits = 0;
    sensor_configure();   /* ask for driver loads; an older driver goes on without them */
    pidmap_seed();   /* resolve pre-existing processes (lsass, services, ...) */
    InterlockedExchange(&g_who_live, 1);   /* what is detected from here on is of this PC, now (who.c) */
    uploader_start();
    g_selfmon_eng = &eng;
    g_selfmon_stop = 0;
    g_selfmon_thread = CreateThread(NULL, 0, selfmon_thread, NULL, 0, NULL);
    status_mark_running("kernel");
    SetConsoleCtrlHandler(kctrl, TRUE);
    sd_log("sheepdog kernel sensor active -> %s (self-monitor on). Ctrl-C to stop.", out_path);

    while (!g_kstop) {
        DWORD ret = 0;
        if (InterlockedExchange(&g_kreload, 0)) {
            /* only this thread matches events against the rules, so the set can be
             * swapped between two batches. A file that does not load changes nothing. */
            SdRuleSet* fresh = (SdRuleSet*)malloc(sizeof *fresh);
            if (fresh && rules_load(rules_path, fresh) > 0) {
                eng.rs = fresh;
                free(rs);
                rs = fresh;
                sd_copy(g_rules_version, sizeof g_rules_version, rs->version);
                sd_modules_rules(rs);
                sd_log("loaded %d rules from %s (version %s), replacing the ones in use", rs->rule_count, rules_path,
                       rs->version[0] ? rs->version : "not stated");
            } else {
                free(fresh);
                sd_log("rules: %s could not be read again; the rules in use stay", rules_path);
            }
        }
        /* once a minute: how many events the driver had to drop (its queue was full) */
        /* ...and whenever the self-check asks (drop_fresh) */
        if (GetTickCount64() >= next_health || g_drop_ask) {
            LONG d = 0;
            DWORD got = 0;
            int ok;
            next_health = GetTickCount64() + 60000;
            ok = DeviceIoControl(dev, SD_IOCTL_GET_DROPPED, NULL, 0, &d, sizeof d, &got, NULL) && got >= sizeof d;
            InterlockedExchange(&g_drop_now, ok ? d : -1);
            InterlockedExchange(&g_drop_ask, 0);
            if (ok && d != last_drop) {
                char n[16];
                if (last_drop >= 0 && d > last_drop) sd_log("kernel sensor: %ld events dropped so far (its queue was full)", d);
                snprintf(n, sizeof n, "%ld", d);
                status_setv("drv_drop", n, NULL);
                last_drop = d;
            }
        }
        if (DeviceIoControl(dev, SD_IOCTL_GET_EVENTS, NULL, 0,
                            batch, sizeof(SD_KEVENT) * BN, &ret, NULL)) {
            fails = 0;
            int n = (int)(ret / sizeof(SD_KEVENT)), i;
            for (i = 0; i < n; i++) {
                SdEvent ev;
                LONG cp = g_canary_pid;   /* self-monitor: mark canary events seen */
                if (batch[i].kind == SD_EV_PROCESS_CREATE) made_note((LONG)batch[i].pid);
                if (cp) {
                    if (batch[i].kind == SD_EV_PROCESS_CREATE && (LONG)batch[i].pid == cp)
                        InterlockedExchange(&g_canary_create, 1);
                    else if (batch[i].kind == SD_EV_PROCESS_ACCESS && (LONG)batch[i].pid == cp)
                        InterlockedExchange(&g_canary_access, 1);
                }
                if (kevent_to_sdevent(&batch[i], host, &ev))
                    engine_on_event(&ev, &eng);
            }
            if (n == 0) Sleep(30);
        } else {
            /* the driver went away (unloaded / removed): stop claiming to watch */
            if (++fails >= 100) {      /* ~5s of consecutive failures */
                sd_log("kernel sensor: device stopped answering (err %lu)", GetLastError());
                rc = 2;
                break;
            }
            Sleep(50);
        }
    }
    g_selfmon_stop = 1;         /* first: the self-check must not fire while we are on the way out */
    status_mark_running("none");

    /* it uses eng and the sink below: wait for it to be really gone (it looks at the stop flag every 200 ms) */
    if (g_selfmon_thread) { WaitForSingleObject(g_selfmon_thread, INFINITE); CloseHandle(g_selfmon_thread); g_selfmon_thread = NULL; }
    free(batch);
    uploader_stop();
    sink_close(&sink);
    CloseHandle(dev);
    sd_log("stopped. seen=%llu hits=%llu", eng.seen, eng.hits);
    free(rs);
    return rc;   /* 0 = stop requested, 2 = the sensor was lost */
}
