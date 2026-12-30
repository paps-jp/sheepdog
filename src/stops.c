/* stops.c - programs a person does not want to start: stopped the moment that person starts them.
 *
 * The list is made from the page of the PC ("do not let it start", ask.c). Each entry belongs to
 * the person who made it (their SID) and names a program by its place. When the sensor reports
 * that a program was started, and it is at such a place, and the process belongs to that person
 * (running at a desktop, not where services run) and was not started "as administrator", it is
 * ended. That is no more than the person could do with the Task Manager, done for them at once:
 * the list reaches nobody else's programs, no service, and nothing a person's own rights would
 * not reach. Windows' own files, sheepdog and
 * the browser the page is shown in cannot be put on it (a person must not lock themselves out
 * of the page that takes an entry off again).
 *
 * A program is named by where it is: one that is copied elsewhere, or that keeps each version in
 * a folder of its own, starts again. It is a list for a person's own PC, not a wall.
 *
 * The organisation's contact has a list of the same kind, made from the console (the "apps"
 * command, upload.c). Its entries belong to nobody on the PC (SD_STOP_ALL in the place of a
 * person's SID) and hold for everybody: whoever starts the program, with whatever rights, it is
 * ended. Nobody at the PC can take such an entry off; the page shows it, and says who can.
 * Windows' own files and sheepdog cannot be put on that list either.
 *
 * <data>\stops.tsv, one entry a line:  id  sid  added  count  last  place
 * A person's own entries go nowhere; the contact's list is sent when the console asks for the
 * programs of this PC. The log names entries by their id only. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <sddl.h>
#include <tlhelp32.h>
#include "sheepdog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char id[17];
    char sid[SD_SID_SZ];
    long long added, last;
    unsigned count;
    char path[SD_APP_PATHSZ];           /* UTF-8, "C:\..." */
    wchar_t wpath[SD_APP_PATHSZ];
} Stop;

static Stop* g_stops;
static volatile LONG g_stop_n;          /* read without the lock by the sensor's thread: nothing on the list, nothing to do */
static SRWLOCK g_stop_lock = SRWLOCK_INIT;
static char g_stop_file[MAX_PATH];
static int g_stop_loaded;
static int g_stop_any_rights;           /* tests only (they run with an administrator's rights, where services run): never set by the product */
#define SD_STOP_WPATH 1024              /* wide characters of a running program's place, as Windows gives it */

static void say(char* why, int whysz, const char* fmt, ...) {
    va_list ap;
    if (!why || whysz <= 0) return;
    va_start(ap, fmt);
    vsnprintf(why, (size_t)whysz, fmt, ap);
    va_end(ap);
    why[whysz - 1] = 0;
}

static void make_id(const char* sid, const char* path, char* id) {
    unsigned long long h = 1469598103934665603ULL;      /* FNV-1a over who and where, capitals folded */
    const unsigned char* p;
    for (p = (const unsigned char*)sid; *p; p++) { h ^= *p; h *= 1099511628211ULL; }
    h ^= '|'; h *= 1099511628211ULL;
    for (p = (const unsigned char*)path; *p; p++) { h ^= (*p >= 'A' && *p <= 'Z') ? (unsigned char)(*p + 32) : *p; h *= 1099511628211ULL; }
    snprintf(id, 17, "%016llx", h);
}

static int for_all(const char* sid) { return strcmp(sid, SD_STOP_ALL) == 0; }

static int sid_ok(const char* sid) {
    size_t n = sid ? strlen(sid) : 0;
    return n >= 6 && n < SD_SID_SZ && strncmp(sid, "S-1-", 4) == 0 && strspn(sid + 4, "0123456789-") == n - 4;
}

/* ---- the file ---- */

static void save_locked(void) {
    char tmp[MAX_PATH + 8];
    FILE* f;
    LONG i;
    if (!g_stop_file[0]) return;
    snprintf(tmp, sizeof tmp, "%s.tmp", g_stop_file);
    f = fopen(tmp, "wb");
    if (!f) { sd_log("stops: the list could not be written (err %lu)", GetLastError()); return; }
    for (i = 0; i < g_stop_n; i++) {
        const Stop* s = &g_stops[i];
        fprintf(f, "%s\t%s\t%lld\t%u\t%lld\t%s\n", s->id, s->sid, s->added, s->count, s->last, s->path);
    }
    fclose(f);
    if (!MoveFileExA(tmp, g_stop_file, MOVEFILE_REPLACE_EXISTING)) sd_log("stops: the list could not be replaced (err %lu)", GetLastError());
}

static void load_locked(void) {
    FILE* f;
    char line[SD_APP_PATHSZ + 256];
    LONG n = 0;
    g_stop_loaded = 1;
    if (!g_stops) g_stops = (Stop*)calloc(SD_STOPS_MAX, sizeof(Stop));
    if (!g_stops || !g_stop_file[0]) return;
    f = fopen(g_stop_file, "rb");
    if (f) {
        while (n < SD_STOPS_MAX && fgets(line, sizeof line, f)) {
            Stop* s = &g_stops[n];
            char* part[6];
            char* p = line;
            int k;
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
            for (k = 0; k < 6; k++) {
                part[k] = p;
                if (k < 5) { p = strchr(p, '\t'); if (!p) break; *p++ = 0; }
            }
            if (k < 6) continue;
            memset(s, 0, sizeof *s);
            if (!sid_ok(part[1]) || strlen(part[5]) >= SD_APP_PATHSZ
                || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, part[5], -1, s->wpath, SD_APP_PATHSZ)) continue;
            sd_copy(s->sid, sizeof s->sid, part[1]);
            sd_copy(s->path, sizeof s->path, part[5]);
            make_id(s->sid, s->path, s->id);        /* made again: the file's own word for it is not taken */
            s->added = _strtoi64(part[2], NULL, 10);
            s->count = (unsigned)strtoul(part[3], NULL, 10);
            s->last = _strtoi64(part[4], NULL, 10);
            n++;
        }
        fclose(f);
    }
    InterlockedExchange(&g_stop_n, n);
}

/* tests: the list lives in this file */
void stops_begin(const char* file) {
    AcquireSRWLockExclusive(&g_stop_lock);
    sd_copy(g_stop_file, sizeof g_stop_file, file);
    InterlockedExchange(&g_stop_n, 0);
    load_locked();
    ReleaseSRWLockExclusive(&g_stop_lock);
}

/* <data>\stops.tsv, beside the upload queue */
void stops_start(void) {
    char file[MAX_PATH], *slash;
    if (g_stop_loaded || !g_spool_path[0]) return;
    sd_copy(file, sizeof file, g_spool_path);
    slash = strrchr(file, '\\');
    if (!slash || (int)(slash - file) + 12 >= (int)sizeof file) return;
    strcpy(slash + 1, "stops.tsv");
    stops_begin(file);
    if (g_stop_n) sd_log("stops: %ld program(s) are not to start", (long)g_stop_n);
}

/* ---- whose process, and ending it ---- */

/* Open a process to ask about it and, if it is the one, to end it - the same handle for both,
 * so that what is ended is what was asked about (a number can come to mean another process).
 * Says who it belongs to, whether it is out of a person's reach (`beyond`: started with an
 * administrator's full rights, or running where services run, not at somebody's desktop), and
 * where its program is. NULL = it could not be opened (gone already, or protected). */
static HANDLE proc_open(DWORD pid, char* sid, int sidsz, int* beyond, wchar_t* image, DWORD imgcap) {
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid), tok = NULL;
    union { TOKEN_USER u; unsigned char b[128]; } tu;
    TOKEN_ELEVATION te;
    DWORD got = 0, session = 0;
    char* s = NULL;
    int ok = 0;
    if (!p) return NULL;
    if (QueryFullProcessImageNameW(p, 0, image, &imgcap) && OpenProcessToken(p, TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenUser, &tu, sizeof tu, &got) && ConvertSidToStringSidA(tu.u.User.Sid, &s)) {
            *beyond = !GetTokenInformation(tok, TokenElevation, &te, sizeof te, &got) || te.TokenIsElevated != 0      /* not known: left alone */
                      || !ProcessIdToSessionId(pid, &session) || session == 0;
            if (g_stop_any_rights) *beyond = 0;
            ok = (int)strlen(s) < sidsz;
            if (ok) strcpy(sid, s);
            LocalFree(s);
        }
        CloseHandle(tok);
    }
    if (!ok) { CloseHandle(p); return NULL; }
    return p;
}

static int end_process(HANDLE p) { return TerminateProcess(p, 1) && WaitForSingleObject(p, 3000) == WAIT_OBJECT_0; }

/* The processes of this person that run this program now (not the elevated ones): ended.
 * For the contact's list (SD_STOP_ALL): everybody's, whatever their rights. Returns how many. */
static int sweep(const char* sid, const wchar_t* wpath) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    const wchar_t* leaf = wcsrchr(wpath, L'\\');
    DWORD me = GetCurrentProcessId();
    int n = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    leaf = leaf ? leaf + 1 : wpath;
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) do {
        wchar_t image[SD_STOP_WPATH];
        char who[SD_SID_SZ];
        int beyond = 1;
        HANDLE p;
        if (pe.th32ProcessID < 8 || pe.th32ProcessID == me || _wcsicmp(pe.szExeFile, leaf) != 0) continue;
        p = proc_open(pe.th32ProcessID, who, sizeof who, &beyond, image, SD_STOP_WPATH);
        if (!p) continue;
        if ((for_all(sid) || (!beyond && strcmp(who, sid) == 0)) && _wcsicmp(image, wpath) == 0 && end_process(p)) n++;
        CloseHandle(p);
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return n;
}

/* For vault.c, when a person puts a file away from the page of the PC: the programs they have
 * running from it are ended - theirs, and no others (one that somebody else runs from the file
 * keeps it in use, and the file stays where it is). */
int stops_end_own(const char* sid, const wchar_t* wpath) { return sid_ok(sid) && !for_all(sid) ? sweep(sid, wpath) : 0; }

/* ---- the list ---- */

/* the browser the page of the PC is shown in: with it stopped, nobody could take the entry off again */
static int shows_the_page(const char* path) {
    const char* leaf = strrchr(path, '\\');
    return _stricmp(leaf ? leaf + 1 : path, "msedge.exe") == 0;
}

/* Put the program at `path` on this person's list and end the ones they have running.
 * 0 = it is on the list; `why` says "stops: on <id> stopped=<n>". */
int stops_add(const char* sid, const char* path, char* why, int whysz) {
    char dos[SD_APP_PATHSZ * 3], id[17];
    wchar_t named[SD_APP_PATHSZ], w[SD_APP_PATHSZ];
    const char* no;
    Stop* s;
    LONG i;
    DWORD n;
    int stopped;
    if (!sid_ok(sid)) { say(why, whysz, "stops: bad request"); return -1; }
    /* "X:\...", made whole ("C:\a\..\b\x.exe" is "C:\b\x.exe"): the way Windows names a running program */
    sd_dos_path(path ? path : "", dos, sizeof dos);
    if (strlen(dos) >= SD_APP_PATHSZ - 1 || strchr(dos, '\t') || strchr(dos, '\n') || strchr(dos, '\r')
        || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, dos, -1, named, SD_APP_PATHSZ)
        || !((named[0] >= L'A' && named[0] <= L'Z') || (named[0] >= L'a' && named[0] <= L'z')) || named[1] != L':' || named[2] != L'\\'
        || (n = GetFullPathNameW(named, SD_APP_PATHSZ, w, NULL)) < 4 || n >= SD_APP_PATHSZ
        || !WideCharToMultiByte(CP_UTF8, 0, w, -1, dos, SD_APP_PATHSZ, NULL, NULL)) {
        say(why, whysz, "stops: not a place on this PC's disks");
        return -1;
    }
    if ((no = vault_untouchable(dos)) != NULL) { say(why, whysz, "stops:%s", strchr(no, ':') ? strchr(no, ':') + 1 : " not possible"); return -1; }
    if (shows_the_page(dos)) { say(why, whysz, "stops: shows this page"); return -1; }
    make_id(sid, dos, id);
    AcquireSRWLockExclusive(&g_stop_lock);
    if (!g_stop_loaded) load_locked();
    if (!g_stops) { ReleaseSRWLockExclusive(&g_stop_lock); say(why, whysz, "stops: out of memory"); return -1; }
    for (i = 0; i < g_stop_n; i++) if (strcmp(g_stops[i].id, id) == 0) break;
    if (i == g_stop_n) {
        /* the people at the PC cannot fill the list: room is kept for the contact's entries */
        LONG own = 0, k;
        for (k = 0; k < g_stop_n; k++) if (!for_all(g_stops[k].sid)) own++;
        if (g_stop_n >= SD_STOPS_MAX || (!for_all(sid) && own >= SD_STOPS_MAX - SD_STOPS_ORG_ROOM)) {
            ReleaseSRWLockExclusive(&g_stop_lock);
            say(why, whysz, "stops: the list is full");
            return -1;
        }
        s = &g_stops[g_stop_n];
        memset(s, 0, sizeof *s);
        strcpy(s->id, id);
        sd_copy(s->sid, sizeof s->sid, sid);
        sd_copy(s->path, sizeof s->path, dos);
        wcscpy(s->wpath, w);
        s->added = sd_unix_now();
        InterlockedIncrement(&g_stop_n);
        save_locked();
        sd_log("stops: an entry was added (%s); %ld on the list", id, (long)g_stop_n);
    }
    ReleaseSRWLockExclusive(&g_stop_lock);
    stopped = sweep(sid, w);
    say(why, whysz, "stops: on %s stopped=%d", id, stopped);
    return 0;
}

/* Take an entry off this person's list. 0 = it is off. */
int stops_remove(const char* sid, const char* id, char* why, int whysz) {
    LONG i;
    if (!sid_ok(sid) || !id || strlen(id) != 16 || strspn(id, "0123456789abcdef") != 16) { say(why, whysz, "stops: bad request"); return -1; }
    AcquireSRWLockExclusive(&g_stop_lock);
    if (!g_stop_loaded) load_locked();
    for (i = 0; i < g_stop_n; i++) if (strcmp(g_stops[i].id, id) == 0 && strcmp(g_stops[i].sid, sid) == 0) break;
    if (i >= g_stop_n) { ReleaseSRWLockExclusive(&g_stop_lock); say(why, whysz, "stops: not on the list"); return -1; }
    memmove(&g_stops[i], &g_stops[i + 1], (size_t)(g_stop_n - i - 1) * sizeof(Stop));
    InterlockedDecrement(&g_stop_n);
    save_locked();
    ReleaseSRWLockExclusive(&g_stop_lock);
    sd_log("stops: an entry was taken off (%s)", id);
    say(why, whysz, "stops: off %s", id);
    return 0;
}

/* This person's list as JSON: [{"i":id,"p":place,"a":added,"n":times stopped,"l":last time}] */
int stops_json_for(const char* sid, char* out, int cap) {
    int len = 0, n = 0;
    LONG i;
    if (cap < 3) return 0;
    out[len++] = '[';
    AcquireSRWLockShared(&g_stop_lock);
    for (i = 0; sid && i < g_stop_n; i++) {
        const Stop* s = &g_stops[i];
        char esc[SD_APP_PATHSZ * 2 + 8];
        if (strcmp(s->sid, sid) != 0) continue;
        sd_json_escape(esc, sizeof esc, s->path);
        if (cap - len < (int)strlen(esc) + 120) break;
        len += snprintf(out + len, (size_t)(cap - len), "%s{\"i\":\"%s\",\"p\":\"%s\",\"a\":%lld,\"n\":%u,\"l\":%lld}", n ? "," : "", s->id, esc, s->added, s->count, s->last);
        n++;
    }
    ReleaseSRWLockShared(&g_stop_lock);
    out[len++] = ']';
    out[len] = 0;
    return len;
}

/* ---- the contact's list, as a person at the PC may see it ---- */

static int under_dir(const char* path, const char* dir) {
    size_t n = strlen(dir);
    return n > 0 && _strnicmp(path, dir, n) == 0 && path[n] == '\\';
}

/* this person's own folder (C:\Users\<name>), as Windows has it for their SID; 0 = not known */
static int profile_of(const char* sid, char* out, int outsz) {
    char key[160];
    wchar_t raw[MAX_PATH], w[MAX_PATH];
    DWORD cb = sizeof raw, type = 0, n;
    HKEY h;
    LONG rc;
    out[0] = 0;
    if (!sid_ok(sid) || for_all(sid)) return 0;
    snprintf(key, sizeof key, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s", sid);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE, &h) != ERROR_SUCCESS) return 0;
    rc = RegQueryValueExW(h, L"ProfileImagePath", NULL, &type, (BYTE*)raw, &cb);
    RegCloseKey(h);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || cb < 2 * sizeof(wchar_t)) return 0;
    raw[MAX_PATH - 1] = 0;
    if (cb / sizeof(wchar_t) < MAX_PATH) raw[cb / sizeof(wchar_t)] = 0;
    n = ExpandEnvironmentStringsW(raw, w, MAX_PATH);
    if (!n || n > MAX_PATH) return 0;
    return WideCharToMultiByte(CP_UTF8, 0, w, -1, out, outsz, NULL, NULL) > 1;
}

/* May this person be told that the program at `path` is on the contact's list? One in another
 * person's own folder is theirs: its name is not shown (the same line as the page's list of
 * programs draws, localui.c). `mine` = this person's folder, "" = not known. */
static int may_see(const char* path, const char* mine) {
    char users[MAX_PATH * 3], pub[MAX_PATH * 3 + 16];
    char* slash;
    if (!mine[0]) return 0;
    sd_copy(users, sizeof users, mine);
    slash = strrchr(users, '\\');
    if (!slash || slash == users) return 0;
    *slash = 0;
    if (!under_dir(path, users) || under_dir(path, mine)) return 1;
    snprintf(pub, sizeof pub, "%s\\Public", users);
    return under_dir(path, pub);
}

/* The contact's list for the page of the PC, as this person may see it: the same JSON as
 * stops_json_for. Entries in somebody else's own folder are left out. */
int stops_json_org(const char* viewer_sid, char* out, int cap) {
    char mine[MAX_PATH * 3];
    int len = 0, n = 0;
    LONG i;
    if (cap < 3) return 0;
    profile_of(viewer_sid ? viewer_sid : "", mine, sizeof mine);
    out[len++] = '[';
    AcquireSRWLockShared(&g_stop_lock);
    for (i = 0; i < g_stop_n; i++) {
        const Stop* s = &g_stops[i];
        char esc[SD_APP_PATHSZ * 2 + 8];
        if (!for_all(s->sid) || !may_see(s->path, mine)) continue;
        sd_json_escape(esc, sizeof esc, s->path);
        if (cap - len < (int)strlen(esc) + 120) break;
        len += snprintf(out + len, (size_t)(cap - len), "%s{\"i\":\"%s\",\"p\":\"%s\",\"a\":%lld,\"n\":%u,\"l\":%lld}", n ? "," : "", s->id, esc, s->added, s->count, s->last);
        n++;
    }
    ReleaseSRWLockShared(&g_stop_lock);
    out[len++] = ']';
    out[len] = 0;
    return len;
}

/* When a program was last stopped at its start for this person to know of (0 = never), and its
 * file's name: one of their own list, or one of the contact's list (*org = 1) that they may see. */
long long stops_last_for(const char* sid, char* name, int namesz, int* org) {
    char mine[MAX_PATH * 3] = "";
    long long last = 0;
    LONG i;
    if (name && namesz > 0) name[0] = 0;
    if (org) *org = 0;
    if (g_stop_n) profile_of(sid ? sid : "", mine, sizeof mine);
    AcquireSRWLockShared(&g_stop_lock);
    for (i = 0; sid && i < g_stop_n; i++) {
        const Stop* s = &g_stops[i];
        int all = for_all(s->sid);
        if (s->last > last && (all ? may_see(s->path, mine) : strcmp(s->sid, sid) == 0)) {
            const char* leaf = strrchr(s->path, '\\');
            last = s->last;
            if (name) sd_copy(name, namesz, leaf ? leaf + 1 : s->path);
            if (org) *org = all;
        }
    }
    ReleaseSRWLockShared(&g_stop_lock);
    return last;
}

/* ---- a program was started ---- */

/* what the page's list of detections says of it (recent.c); it goes nowhere else */
static const SdRule* stop_rule(int org) {
    static SdRule r[2];
    if (!r[0].id[0]) {
        sd_copy(r[0].title, sizeof r[0].title, "Stopped at its start (asked for on this PC)");
        sd_copy(r[0].ja, sizeof r[0].ja, "「起動させない」にしてあるアプリが起動したので、止めました");
        sd_copy(r[0].id, sizeof r[0].id, SD_STOP_RULE_ID);
        sd_copy(r[1].title, sizeof r[1].title, "Stopped at its start (asked for by the organisation's contact)");
        sd_copy(r[1].ja, sizeof r[1].ja, "担当者が「起動させない」にしているアプリが起動したので、止めました");
        sd_copy(r[1].id, sizeof r[1].id, SD_STOP_ORG_RULE_ID);
        sd_copy(r[0].level, sizeof r[0].level, "low");
        sd_copy(r[1].level, sizeof r[1].level, "low");
        sd_copy(r[0].category, sizeof r[0].category, "process_creation");
        sd_copy(r[1].category, sizeof r[1].category, "process_creation");
    }
    return &r[org ? 1 : 0];
}

/* The sensor saw a program start. With nothing on the list this costs one comparison. */
void stops_saw(const SdEvent* e) {
    char dos[SD_APP_PATHSZ], who[SD_SID_SZ], id[17] = "";
    wchar_t w[SD_APP_PATHSZ], image[SD_STOP_WPATH];
    const char* img;
    const char* pidtext;
    unsigned long pid;
    int beyond = 1, hit = 0, org = 0;
    HANDLE p;
    LONG i, at = -1;
    if (!g_stop_n) return;
    img = sd_event_get(e, "Image");
    pidtext = sd_event_get(e, "ProcessId");
    if (!img || !pidtext) return;
    pid = strtoul(pidtext, NULL, 10);
    if (pid < 8 || pid == GetCurrentProcessId()) return;
    sd_dos_path(img, dos, sizeof dos);
    if (!MultiByteToWideChar(CP_UTF8, 0, dos, -1, w, SD_APP_PATHSZ)) return;
    AcquireSRWLockShared(&g_stop_lock);
    for (i = 0; i < g_stop_n; i++) if (_wcsicmp(g_stops[i].wpath, w) == 0) { hit = 1; break; }
    ReleaseSRWLockShared(&g_stop_lock);
    if (!hit) return;
    /* somebody has this place on their list: is it their process? (asked of the process itself) */
    p = proc_open(pid, who, sizeof who, &beyond, image, SD_STOP_WPATH);
    if (!p) return;
    hit = 0;
    AcquireSRWLockExclusive(&g_stop_lock);
    /* the contact's entry first (it holds for everybody, whatever their rights), then this person's own */
    for (i = 0; i < g_stop_n; i++) {
        const Stop* s = &g_stops[i];
        if (_wcsicmp(s->wpath, image) != 0) continue;
        if (for_all(s->sid)) { at = i; org = 1; break; }
        if (at < 0 && !beyond && strcmp(s->sid, who) == 0) at = i;
    }
    if (at >= 0 && end_process(p)) {
        Stop* s = &g_stops[at];
        s->count++;
        s->last = sd_unix_now();
        strcpy(id, s->id);
        save_locked();
        hit = 1;
    }
    ReleaseSRWLockExclusive(&g_stop_lock);
    CloseHandle(p);
    if (hit) {
        sd_log("stops: a program on the %s list was stopped at its start (%s)", org ? "contact's" : "person's", id);
        recent_add(stop_rule(org), e, SD_ACT_KILLED);
    }
}

/* ---- as a part (modules.c) ---- */
/* a program was just started: one a person of this PC does not want to start is ended */
static void stops_on_event(const SdEvent* e, const SdJudged* j) {
    if (j->inside || strcmp(e->category, "process_creation") != 0) return;
    stops_saw(e);
}

/* what the page of the PC asks (ask.c). "last": when a program of this person's list was last
 * stopped at its start, and which - the tray asks every few seconds, to say so by its icon
 * ('*' = it was on the contact's list) */
static int stops_ask_last(const SdAsk* a, char* out, int cap) {
    char name[SD_APP_NAMESZ];
    int org = 0;
    long long last = stops_last_for(a->sid, name, sizeof name, &org);
    return snprintf(out, (size_t)cap, "%c%lld %s\n", org ? '*' : '+', last, name);
}
static int stops_ask_stop(const SdAsk* a, char* why, int cap)   { return stops_add(a->sid, a->what, why, cap); }
static int stops_ask_unstop(const SdAsk* a, char* why, int cap) { return stops_remove(a->sid, a->what, why, cap); }

/* its piece of "list": when one was last stopped, the contact's list (shown, not theirs to
 * change), and the person's own */
static int stops_ask_list(const char* sid, char* out, int cap) {
    char name[SD_APP_NAMESZ], esc[SD_APP_NAMESZ * 2 + 8];
    long long last = stops_last_for(sid, name, sizeof name, NULL);
    int len;
    sd_json_escape(esc, sizeof esc, name);
    len = snprintf(out, (size_t)cap, "\"last\":%lld,\"last_name\":\"%s\",\"org\":", last, esc);
    len += stops_json_org(sid, out + len, (cap - len) / 4);
    len += snprintf(out + len, (size_t)(cap - len), ",\"stops\":");
    len += stops_json_for(sid, out + len, (cap - len) / 2);
    return len;
}

static const SdAskVerb STOPS_ASKS[] = {
    { "last", SD_ASK_SAY, stops_ask_last },
    { "stop", SD_ASK_DO, stops_ask_stop },
    { "unstop", SD_ASK_DO, stops_ask_unstop },
    { NULL, 0, NULL }
};
/* A PC that is used without registering has no contact: what one had stopped here, while the PC
 * was registered, could not be released by anybody any more. */
static void stops_on_heartbeat(const char* answer, const char* server, const char* key) {
    LONG i, j;
    (void)answer; (void)server;
    if (strncmp(key, SD_LOCAL_KEY, sizeof SD_LOCAL_KEY - 1) != 0) return;
    AcquireSRWLockExclusive(&g_stop_lock);
    if (!g_stop_loaded) load_locked();
    for (i = j = 0; i < g_stop_n; i++) if (!for_all(g_stops[i].sid)) g_stops[j++] = g_stops[i];
    if (j != g_stop_n) {
        InterlockedExchange(&g_stop_n, j);
        save_locked();
        sd_log("stops: the contact's list was dropped (this PC is used without registering)");
    }
    ReleaseSRWLockExclusive(&g_stop_lock);
}

const SdModule sd_mod_stops = { "stops", stops_start, stops_on_event, NULL, stops_on_heartbeat, NULL, STOPS_ASKS, stops_ask_list };
