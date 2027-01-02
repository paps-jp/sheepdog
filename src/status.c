/* Endpoint status shared between the monitoring process (service / console,
 * may be LocalSystem) and the per-user tray + local page.
 *
 *   <exedir>\status.json   written by the monitoring side: isolation, the
 *                          tenant's contact person, last successful heartbeat
 *   Global\sheepdog-agent  named mutex held while a monitoring process lives
 *
 * status_client_state() folds those plus the local alert file into the one
 * state the tray icon and the local page both show, so they never disagree. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>

#define SD_AGENT_MUTEX      "Global\\sheepdog-agent"
#define SD_STATUS_MUTEX     "Global\\sheepdog-status"   /* serialises writers of status.json */
#define SD_ATTENTION_SECS   (24 * 60 * 60)   /* a high alert keeps the warning up this long, when the server does not
                                              * say whether it was dealt with (status_attention) */
#define SD_ALIVE_EVERY      30               /* the monitoring process stamps alive_at this often */
#define SD_ALIVE_STALE      150              /* ...and is considered gone after this long */

static const char* const KEYS[] = {
    "isolated", "isolated_at", "server_ok", "contact_name", "contact_phone",
    "last_high_at", "sensor", "alive_at", "auth", "pending",
    /* how the driver is doing, for the PC's own page (written by the monitoring process, ksource.c) */
    "drv_ver", "drv_drop", "check_at", "check",
    /* a message from the contact (heartbeat); how the last sending of diagnostic information went */
    "notice", "notice_at", "diag_at", "diag",
    /* whether the console still holds an open important notice of this PC (heartbeat, upload.c) */
    "open", "open_at",
    /* one person's own PCs: there is no contact to send them to; and whether the AI's reading is
     * there to be had (heartbeat, upload.c) */
    "solo", "ai_invite",
    /* "all of it is dealt with", asked from this PC's own page (upload.c): when, and how many (or "fail") */
    "dealt_at", "dealt",
    /* whether support may look at what was found here (share.c): what holds, when it was last asked for on this PC's page, "1" = that was not done */
    "share", "share_at", "share_bad",
    /* what this PC is mainly used for (purpose.c): what holds, whether to ask, what was wished for, when it was last chosen here, "1" = not done, "1" = an administrator chose */
    "purpose", "purpose_ask", "purpose_wish", "purpose_at", "purpose_bad", "purpose_held",
    /* used without registering (upload.c); the issue of the rules the server last called the newest */
    "local", "rules_ok"
};
enum { K_ISOLATED, K_ISOLATED_AT, K_SERVER_OK, K_CONTACT_NAME, K_CONTACT_PHONE,
       K_LAST_HIGH_AT, K_SENSOR, K_ALIVE_AT, K_AUTH, K_PENDING,
       K_DRV_VER, K_DRV_DROP, K_CHECK_AT, K_CHECK,
       K_NOTICE, K_NOTICE_AT, K_DIAG_AT, K_DIAG,
       K_OPEN, K_OPEN_AT, K_SOLO, K_AI_INVITE, K_DEALT_AT, K_DEALT,
       K_SHARE, K_SHARE_AT, K_SHARE_BAD,
       K_PURPOSE, K_PURPOSE_ASK, K_PURPOSE_WISH, K_PURPOSE_AT, K_PURPOSE_BAD, K_PURPOSE_HELD, K_LOCAL, K_RULES_OK };
#define NKEYS ((int)(sizeof KEYS / sizeof KEYS[0]))
#define VALSZ 500   /* a contact name is up to 80 characters, a notice up to 120: 480 bytes of UTF-8 at most */

long long sd_unix_now(void) {
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (long long)(u.QuadPart / 10000000ULL) - 11644473600LL;
}

static char* read_file_tail(const char* path, long maxbytes) {
    HANDLE h = CreateFileA(path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    LARGE_INTEGER sz, pos;
    long len;
    char* buf;
    DWORD rd = 0;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    if (!GetFileSizeEx(h, &sz)) { CloseHandle(h); return NULL; }
    pos.QuadPart = 0;
    len = (sz.QuadPart > maxbytes) ? maxbytes : (long)sz.QuadPart;
    if (sz.QuadPart > maxbytes) pos.QuadPart = sz.QuadPart - maxbytes;
    SetFilePointerEx(h, pos, NULL, FILE_BEGIN);
    buf = (char*)malloc((size_t)len + 1);
    if (!buf) { CloseHandle(h); return NULL; }
    if (!ReadFile(h, buf, (DWORD)len, &rd, NULL)) rd = 0;
    buf[rd] = 0;
    CloseHandle(h);
    return buf;
}

char* sd_file_tail(const char* path, long maxbytes) { return read_file_tail(path, maxbytes); }

/* ------------------------------ status.json ------------------------------ */

static void load_all(char vals[][VALSZ]) {
    char* data = read_file_tail(g_status_path, 8192);
    int i;
    /* the file exists but could not be read this instant (being replaced):
     * wait rather than treat every value as empty and write that back */
    for (i = 0; !data && i < 5 && GetFileAttributesA(g_status_path) != INVALID_FILE_ATTRIBUTES; i++) {
        Sleep(40);
        data = read_file_tail(g_status_path, 8192);
    }
    for (i = 0; i < NKEYS; i++) {
        vals[i][0] = 0;
        if (data) sd_json_str(data, KEYS[i], vals[i], VALSZ);
    }
    free(data);
}

int status_get(const char* key, char* out, int outsz) {
    char* data = read_file_tail(g_status_path, 8192);
    int ok = 0;
    if (outsz > 0) out[0] = 0;
    if (data) ok = sd_json_str(data, key, out, outsz);
    free(data);
    return ok;
}

/* Merge key/value pairs into status.json. Arguments: key, value, ..., NULL.
 * Read-modify-write through a temp file + rename, so a reader in another
 * process sees either the old or the new file, never a torn one. */
void status_setv(const char* key, ...) {
    char vals[sizeof KEYS / sizeof KEYS[0]][VALSZ];
    char tmp[MAX_PATH + 8];
    char esc[VALSZ * 2 + 8];
    va_list ap;
    FILE* f;
    HANDLE lock;
    int i;

    /* writers: the uploader thread, the alive stamp, the alert sink and a
     * separate `sheepdog isolate` process. Without the lock two of them can
     * each read the old file and the later rename drops the other's change. */
    static volatile LONG cs_state;          /* 0 = no, 1 = being made, 2 = ready */
    static CRITICAL_SECTION cs;             /* the threads of this process */
    static ULONGLONG lock_bad_until;        /* someone sits on the named lock: do not wait for it again until then */
    /* Values of this process that did not reach the file: the replace fails
     * while any reader (the tray, the local page, a scanner) has status.json
     * open at that instant. "sensor" is written once per start, so a lost
     * write left the tray saying "stopped" for as long as the service ran.
     * They go out with the next write. */
    static char pend_val[sizeof KEYS / sizeof KEYS[0]][VALSZ];
    static unsigned char pend_set[sizeof KEYS / sizeof KEYS[0]];
    unsigned char mine[sizeof KEYS / sizeof KEYS[0]];
    int owned = 0, written = 0, tries;
    DWORD err = 0;

    if (!g_status_path[0]) return;          /* no data folder known: do not drop a ".tmp" into the current folder */

    if (InterlockedCompareExchange(&cs_state, 1, 0) == 0) {
        InitializeCriticalSection(&cs);
        InterlockedExchange(&cs_state, 2);
    }
    while (cs_state != 2) Sleep(1);
    EnterCriticalSection(&cs);

    /* The named lock is for the other process (`sheepdog isolate`). Any user
     * can create that name first and never let go, and this is called from the
     * thread that reads the sensor: so wait for it at most once a minute. */
    lock = CreateMutexA(NULL, FALSE, SD_STATUS_MUTEX);
    /* created by the service (SYSTEM): an administrator's command line cannot
     * ask for full access to it, but can still wait on it */
    if (!lock) lock = OpenMutexA(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, SD_STATUS_MUTEX);
    if (lock) {
        ULONGLONG now = GetTickCount64();
        DWORD w = WaitForSingleObject(lock, now < lock_bad_until ? 0 : 3000);
        owned = (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED);
        if (!owned && now >= lock_bad_until) {
            sd_log("status: %s is held by another process; writing without it", SD_STATUS_MUTEX);
            lock_bad_until = now + 60000;
        }
    }

    load_all(vals);
    memset(mine, 0, sizeof mine);
    for (i = 0; i < NKEYS; i++)             /* what an earlier call could not write */
        if (pend_set[i]) sd_copy(vals[i], VALSZ, pend_val[i]);
    va_start(ap, key);
    while (key) {
        const char* v = va_arg(ap, const char*);
        for (i = 0; i < NKEYS; i++)
            if (strcmp(KEYS[i], key) == 0) { sd_copy(vals[i], VALSZ, v ? v : ""); mine[i] = 1; }
        key = va_arg(ap, const char*);
    }
    va_end(ap);

    snprintf(tmp, sizeof tmp, "%s.tmp", g_status_path);
    f = fopen(tmp, "wb");
    if (!f) {
        sd_log("status: cannot write %s", tmp);
    } else {
        fputc('{', f);
        for (i = 0; i < NKEYS; i++) {
            sd_json_escape(esc, sizeof esc, vals[i]);
            fprintf(f, "%s\"%s\":\"%s\"", i ? "," : "", KEYS[i], esc);
        }
        fputs("}\n", f);
        fclose(f);
        /* a reader holds the file for well under a millisecond: try again briefly
         * (this runs on the thread that reads the sensor, so not for long) */
        for (tries = 0; tries < 8 && !written; tries++) {
            if (MoveFileExA(tmp, g_status_path, MOVEFILE_REPLACE_EXISTING)) { written = 1; break; }
            err = GetLastError();
            if (err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION) break;
            Sleep(25);
        }
        if (!written)
            sd_log("status: replace %s failed %lu; the values go out with the next write", g_status_path, err);
    }
    for (i = 0; i < NKEYS; i++) {
        if (written) pend_set[i] = 0;
        else if (mine[i]) { sd_copy(pend_val[i], VALSZ, vals[i]); pend_set[i] = 1; }
    }
    if (lock) { if (owned) ReleaseMutex(lock); CloseHandle(lock); }
    LeaveCriticalSection(&cs);
}

/* ------------------------------ liveness ------------------------------ */

static volatile LONG g_monitoring;   /* this process is a monitoring process */
static HANDLE        g_alive_thread;
static HANDLE        g_agent_mutex;    /* held (never closed) for the life of the monitoring process */

static void hold_agent_mutex(void) {
    static int logged;
    if (g_agent_mutex) return;
    g_agent_mutex = CreateMutexA(NULL, FALSE, SD_AGENT_MUTEX);
    if (!g_agent_mutex && !logged) {
        logged = 1;     /* someone else holds the name with a closed ACL: retried from the alive thread */
        sd_log("status: cannot create %s (err %lu)", SD_AGENT_MUTEX, GetLastError());
    }
}

static void stamp_alive(void) {
    char at[32];
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    status_setv("alive_at", at, NULL);
}

static DWORD WINAPI alive_thread(LPVOID arg) {
    long long last = sd_unix_now();
    (void)arg;
    for (;;) {
        Sleep(5000);   /* short ticks: catch up quickly after the PC wakes from sleep */
        hold_agent_mutex();
        if (!g_monitoring) continue;
        if (sd_unix_now() - last >= SD_ALIVE_EVERY) { stamp_alive(); last = sd_unix_now(); }
    }
}

/* Call when a sensor is delivering events ("kernel", "sysmon") or when the
 * process is up but has no sensor ("none"). */
void status_mark_running(const char* sensor) {
    char at[32];
    int active = strcmp(sensor, "none") != 0;
    hold_agent_mutex();
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    status_setv("sensor", sensor, "alive_at", at, NULL);
    InterlockedExchange(&g_monitoring, active);
    if (active) sd_modules_start();    /* every part of the agent begins its own work (modules.c): the counts for the
                                        * page, what Windows does to protect the PC, the running programs, ... */
    if (active) ask_start();           /* ...and the page of the PC may ask for things (ask.c) */
    if (!g_alive_thread) g_alive_thread = CreateThread(NULL, 0, alive_thread, NULL, 0, NULL);
}

int status_monitoring(void) { return g_monitoring != 0; }

const char* status_sensor(char* out, int outsz) {
    status_get("sensor", out, outsz);
    return out;
}

/* Called by the alert sink. Only a live monitoring process records it, so a
 * rule replay (`sheepdog test`) never turns the icon red. */
void status_note_alert(const char* level) {
    char at[32];
    if (!g_monitoring) return;
    if (_stricmp(level, "high") != 0 && _stricmp(level, "critical") != 0) return;
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    status_setv("last_high_at", at, NULL);
}

static int agent_mutex_exists(void) {
    HANDLE h = OpenMutexA(SYNCHRONIZE, FALSE, SD_AGENT_MUTEX);
    if (h) { CloseHandle(h); return 1; }
    /* a mutex made by LocalSystem refuses a standard user: it still exists */
    return GetLastError() == ERROR_ACCESS_DENIED;
}

/* The process exists (mutex), it has a sensor, and it stamped the file
 * recently (so it is not hung, and the mutex is not someone else's). */
static int agent_running(const char* sensor, const char* alive_at) {
    if (!agent_mutex_exists()) return 0;
    if (!sensor[0] || strcmp(sensor, "none") == 0) return 0;
    return sd_unix_now() - _strtoi64(alive_at, NULL, 10) <= SD_ALIVE_STALE;
}

/* ------------------------------ derived state ------------------------------ */

/* The isolation filters belong to the running service: they are gone when it
 * stops and after a reboot, and the service writes the flag again when it has
 * put them back. So a flag written before this boot is stale (and so is one of
 * a service that is not running: see status_client_state). */
static int isolation_current(const char* flag, const char* at) {
    long long t, boot;
    if (strcmp(flag, "1") != 0) return 0;
    t = _strtoi64(at, NULL, 10);
    boot = sd_unix_now() - (long long)(GetTickCount64() / 1000);
    return t >= boot - 60;
}

int status_delivering(const SdClientState* st) {
    return st->server[0] && !st->auth_rejected && !st->pending &&
           st->server_ok > 0 && sd_unix_now() - st->server_ok <= 300;
}

int status_attention(const SdClientState* st, long long now) {
    if (st->open_known) return st->open_important || st->last_high_at > st->open_at;
    return st->last_high_at > 0 && now - st->last_high_at < SD_ATTENTION_SECS;
}

void status_client_state(SdClientState* st) {
    char vals[sizeof KEYS / sizeof KEYS[0]][VALSZ];
    memset(st, 0, sizeof *st);
    load_all(vals);
    sd_copy(st->contact_name, sizeof st->contact_name, vals[K_CONTACT_NAME]);
    sd_copy(st->contact_phone, sizeof st->contact_phone, vals[K_CONTACT_PHONE]);
    sd_copy(st->sensor, sizeof st->sensor, vals[K_SENSOR]);
    st->server_ok = _strtoi64(vals[K_SERVER_OK], NULL, 10);
    st->last_high_at = _strtoi64(vals[K_LAST_HIGH_AT], NULL, 10);
    st->auth_rejected = strcmp(vals[K_AUTH], "rejected") == 0;
    st->pending = strcmp(vals[K_PENDING], "1") == 0;
    st->open_known = vals[K_OPEN][0] != 0;
    st->open_important = strcmp(vals[K_OPEN], "1") == 0;
    st->open_at = _strtoi64(vals[K_OPEN_AT], NULL, 10);
    st->solo = strcmp(vals[K_SOLO], "1") == 0;
    st->local = strcmp(vals[K_LOCAL], "1") == 0;
    sd_copy(st->rules_ok, sizeof st->rules_ok, vals[K_RULES_OK]);
    st->ai_invite = st->solo && strcmp(vals[K_AI_INVITE], "1") == 0;
    sd_copy(st->drv_ver, sizeof st->drv_ver, vals[K_DRV_VER]);
    st->drv_dropped = vals[K_DRV_DROP][0] ? _strtoi64(vals[K_DRV_DROP], NULL, 10) : -1;
    st->check_at = _strtoi64(vals[K_CHECK_AT], NULL, 10);
    st->check_bad = strcmp(vals[K_CHECK], "bad") == 0;
    st->notice_at = _strtoi64(vals[K_NOTICE_AT], NULL, 10);
    if (st->notice_at > 0) sd_copy(st->notice, sizeof st->notice, vals[K_NOTICE]);
    if (!st->notice[0]) st->notice_at = 0;
    st->diag_at = _strtoi64(vals[K_DIAG_AT], NULL, 10);
    st->diag_failed = strcmp(vals[K_DIAG], "ok") != 0;
    st->dealt_at = _strtoi64(vals[K_DEALT_AT], NULL, 10);
    st->dealt_n = (vals[K_DEALT][0] >= '0' && vals[K_DEALT][0] <= '9') ? atoi(vals[K_DEALT]) : -1;
    st->share = strcmp(vals[K_SHARE], "1") == 0 ? SD_SHARE_YES : strcmp(vals[K_SHARE], "0") == 0 ? SD_SHARE_NO
              : strcmp(vals[K_SHARE], "ask") == 0 ? SD_SHARE_ASK : SD_SHARE_UNSAID;
    st->share_at = _strtoi64(vals[K_SHARE_AT], NULL, 10);
    st->share_bad = strcmp(vals[K_SHARE_BAD], "1") == 0;
    st->purpose = (vals[K_PURPOSE][0] >= '1' && vals[K_PURPOSE][0] <= '3') ? vals[K_PURPOSE][0] - '0' : 0;
    st->purpose_ask = strcmp(vals[K_PURPOSE_ASK], "1") == 0;
    st->purpose_wish = (vals[K_PURPOSE_WISH][0] >= '1' && vals[K_PURPOSE_WISH][0] <= '3') ? vals[K_PURPOSE_WISH][0] - '0' : 0;
    st->purpose_at = _strtoi64(vals[K_PURPOSE_AT], NULL, 10);
    st->purpose_bad = strcmp(vals[K_PURPOSE_BAD], "1") == 0;
    st->purpose_held = strcmp(vals[K_PURPOSE_HELD], "1") == 0;
    if (state_load_server(st->server, sizeof st->server) != 0) st->server[0] = 0;

    /* most urgent first: each state tells the user one thing to do */
    /* isolated only while the service process is there: its filters go when it does */
    if (isolation_current(vals[K_ISOLATED], vals[K_ISOLATED_AT]) && agent_mutex_exists())
                                                                       st->kind = SD_ST_ISOLATED;
    else if (!agent_running(vals[K_SENSOR], vals[K_ALIVE_AT]))         st->kind = SD_ST_STOPPED;
    else if (!st->server[0] || st->auth_rejected)                      st->kind = SD_ST_NOT_ENROLLED;
    else if (status_attention(st, sd_unix_now()))                      st->kind = SD_ST_ATTENTION;
    else                                                               st->kind = SD_ST_OK;
}
