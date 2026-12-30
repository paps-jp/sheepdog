/* Which programs are running on this PC, who made each of them, and when sheepdog first saw
 * it there. For the PC's own page ("動いているアプリ"): something to look at. Nothing is
 * stopped, removed or reported because of what is found here, and it is sent nowhere by itself: only
 * while an administrator has the page of this PC open does the list go to the server.
 *
 *   Global\sheepdog-apps        the list as of the last look, in shared memory (like live.c):
 *                               made by the monitoring process, readable by the signed-in users
 *   <data folder>\apps.jsonl    every program seen so far and when it was first seen; SYSTEM and
 *                               Administrators only. Lines are added, a later line about the same
 *                               program replaces an earlier one, and now and then it is written
 *                               again whole.
 *
 * "The same program" is told by who signed it: a signed program is its signer and its file name,
 * wherever it sits (an update that moves it into a folder named after the new version is still
 * the same program). One without a signature Windows accepts is its full path - nothing else about
 * it can be relied on.
 *
 * Which program started which is kept too ("Claude -> cmd.exe"): the last few that were noticed
 * starting it, each named the same way (so it outlives an update of the one that started it).
 * Windows' own launchers - the desktop, the services - are left out: they start nearly everything
 * and say nothing. It is what Windows says started the process, no more than that.
 *
 * Who made a file is asked of Windows once per file (sd_file_trust, verify.c) and remembered until
 * the file changes; a look is then a list of the processes and one stat per program. The first
 * look after an installation is the baseline: what runs then was there before the record began,
 * and is marked so, instead of being called new. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <tlhelp32.h>
#include <string.h>
#include <stdlib.h>

#ifndef SD_APPS_NAME           /* a test uses a block of its own */
#define SD_APPS_NAME       "Global\\sheepdog-apps"
#endif
#define SD_APPS_MAGIC      0x32505041u      /* "APP2": a row says what started it */
#define SD_APPS_FIRST_SECS 15               /* after the start: let the PC finish starting */
#define SD_APPS_EVERY_SECS 10
#define SD_APPS_BASE_SECS  180              /* what is seen this soon after the record began was there before */
#define SD_APPS_RETRY_SECS 600              /* a file that could not be read is tried again after this */
#define SD_APPS_TOUCH_SECS (7 * 86400)      /* "still in use" is written to the file this often, not at every look */
#define SD_KNOWN_MAX       2000             /* programs remembered; past it the one unseen longest goes */
#define SD_SEEN_MAX        768              /* files whose answer is remembered */
#define SD_APPS_QUEUE      64
#define SD_APPS_FILE_MAX   (8 * 1024 * 1024)

/* --------------------------- pure (tested) part --------------------------- */

typedef struct {
    long long first;            /* unix time it was first seen */
    long long last;             /* ...and last */
    long long saved;            /* `last` as the file has it */
    unsigned char sig, kind, base, pad;
    unsigned long long by[SD_APP_BY];   /* what started it (known_id), the one noticed last first; 0 = none */
    char path[SD_APP_PATHSZ];   /* where it was last seen */
    char name[SD_APP_NAMESZ];
    char org[SD_APP_ORGSZ];
} SdKnown;

typedef struct {
    SdKnown* k;
    int n, cap;
    long long since;            /* unix time the record began, 0 = there is none yet */
    int lines;                  /* lines the file has (to know when to write it again whole) */
} SdKnownSet;

static const char* file_of(const char* path) {
    const char* b = path;
    const char* p;
    for (p = path; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
    return b;
}

/* a signer with a name: the program is told by the two together */
static int by_signer(int sig, const char* org) { return sig == SD_SIG_OK && org && org[0]; }

/* the entry for this program, -1 = it has not been seen before. A program out of a package is
 * named by what the package calls its publisher, which is not a signature in that name: it is
 * never taken for the program of a signer of the same name, nor the other way round. */
static int known_find(const SdKnownSet* s, int sig, int kind, const char* org, const char* path) {
    int i, store = kind == SD_APPK_STORE;
    if (by_signer(sig, org)) {
        const char* file = file_of(path);
        for (i = 0; i < s->n; i++)
            if (by_signer(s->k[i].sig, s->k[i].org) && (s->k[i].kind == SD_APPK_STORE) == store
                && strcmp(s->k[i].org, org) == 0 && _stricmp(file_of(s->k[i].path), file) == 0) return i;
        /* a file that could not be read the last time is the same file now that it can */
        for (i = 0; i < s->n; i++)
            if (s->k[i].sig == SD_SIG_UNKNOWN && _stricmp(s->k[i].path, path) == 0) return i;
        return -1;
    }
    for (i = 0; i < s->n; i++)
        if (!by_signer(s->k[i].sig, s->k[i].org) && _stricmp(s->k[i].path, path) == 0) return i;
    return -1;
}

/* A number for "this program", made of what tells it from the others (see known_find): the same
 * after an update that moves it. Never 0. */
static unsigned long long known_id(const SdKnown* k) {
    unsigned long long h = 1469598103934665603ULL;
    const char* p;
    int signer = by_signer(k->sig, k->org);
    h = (h ^ (unsigned char)(!signer ? 'F' : k->kind == SD_APPK_STORE ? 'P' : 'S')) * 1099511628211ULL;
    if (signer) {
        for (p = k->org; *p; p++) h = (h ^ (unsigned char)*p) * 1099511628211ULL;
        h = (h ^ (unsigned char)'|') * 1099511628211ULL;
    }
    for (p = signer ? file_of(k->path) : k->path; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
        h = (h ^ c) * 1099511628211ULL;
    }
    return h ? h : 1;
}

/* Is it worth saying that this program started another? Not for the ones of Windows that start
 * nearly everything: the desktop, the services, the session. */
static int known_starts(const SdKnown* k) {
    static const char* const quiet[] = { "explorer.exe", "services.exe", "svchost.exe", "userinit.exe", "winlogon.exe", "wininit.exe",
                                         "smss.exe", "csrss.exe", "lsass.exe", "sihost.exe", "taskhostw.exe", "taskeng.exe", "dllhost.exe",
                                         "runtimebroker.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe", NULL };
    const char* file = file_of(k->path);
    int i;
    if (k->sig != SD_SIG_OK || k->kind != SD_APPK_WINDOWS) return 1;
    for (i = 0; quiet[i]; i++) if (_stricmp(file, quiet[i]) == 0) return 0;
    return 1;
}

/* `who` was noticed starting the program of entry `k`. 1 = that is new: it goes to the front,
 * and the one noticed longest ago goes. (One that is on the list already stays where it is:
 * two that take turns do not make the file grow.) */
static int known_by(SdKnown* k, const SdKnown* who) {
    unsigned long long id;
    int i;
    if (k == who || !known_starts(who)) return 0;
    id = known_id(who);
    if (id == known_id(k)) return 0;
    for (i = 0; i < SD_APP_BY; i++) if (k->by[i] == id) return 0;
    for (i = SD_APP_BY - 1; i > 0; i--) k->by[i] = k->by[i - 1];
    k->by[0] = id;
    return 1;
}

static int known_room(SdKnownSet* s) {
    if (s->n < s->cap) return 1;
    if (s->cap >= SD_KNOWN_MAX) return 0;
    {
        int cap = s->cap ? s->cap * 2 : 128;
        SdKnown* k;
        if (cap > SD_KNOWN_MAX) cap = SD_KNOWN_MAX;
        k = (SdKnown*)realloc(s->k, sizeof(SdKnown) * (size_t)cap);
        if (!k) return 0;
        s->k = k; s->cap = cap;
    }
    return 1;
}

/* Room for one more: when there is none, the program unseen for the longest goes and the last
 * entry takes its place. Returns 0 = there was room, n = entry n-1 went, -1 = no memory at all. */
static int known_make_room(SdKnownSet* s) {
    int j, old = 0;
    if (known_room(s)) return 0;
    if (s->n == 0) return -1;
    for (j = 1; j < s->n; j++) if (s->k[j].last < s->k[old].last) old = j;
    s->k[old] = s->k[s->n - 1];
    s->n--;
    return old + 1;
}

/* A program was seen at `now`. Returns its entry (-1 = no memory for it); *is_new = it was not
 * known before; *evicted = n when entry n-1 had to go to make room: the entry that was last is
 * at n-1 now, and the new one is where that was. */
static int known_note(SdKnownSet* s, long long now, const char* path, int sig, int kind, const char* org, const char* name,
                      int* is_new, int* evicted) {
    int i = known_find(s, sig, kind, org, path);
    SdKnown* k;
    if (is_new) *is_new = 0;
    if (evicted) *evicted = 0;
    if (i < 0) {
        int went = known_make_room(s);
        if (went < 0) return -1;
        if (evicted) *evicted = went;
        i = s->n++;
        k = &s->k[i];
        memset(k, 0, sizeof *k);
        k->first = now;
        k->base = s->since > 0 && now - s->since < SD_APPS_BASE_SECS;
        if (is_new) *is_new = 1;
    }
    k = &s->k[i];
    k->last = now;
    k->sig = (unsigned char)sig;
    k->kind = (unsigned char)kind;
    sd_copy(k->path, sizeof k->path, path);
    sd_copy(k->org, sizeof k->org, org ? org : "");
    if (name && name[0]) sd_copy(k->name, sizeof k->name, name);
    return i;
}

/* ---- the file ---- */

static int line_int(const char* text, const char* key, long long* out) {
    char want[16];
    const char* p;
    char* end;
    snprintf(want, sizeof want, "\"%s\":", key);
    p = strstr(text, want);
    if (!p) return 0;
    p += strlen(want);
    *out = _strtoi64(p, &end, 10);
    return end != p;
}

/* the numbers first: a name with `"f":` in it comes after them and is never read as one */
static int known_line(const SdKnown* k, char* out, int outsz) {
    char p[2 * SD_APP_PATHSZ + 4], n[2 * SD_APP_NAMESZ + 4], o[2 * SD_APP_ORGSZ + 4];
    char y[SD_APP_BY * 17 + 12];
    int i, at = 0;
    sd_json_escape(p, sizeof p, k->path);
    sd_json_escape(n, sizeof n, k->name);
    sd_json_escape(o, sizeof o, k->org);
    y[0] = 0;
    for (i = 0; i < SD_APP_BY && k->by[i]; i++)
        at += snprintf(y + at, sizeof y - (size_t)at, "%s%016llx", i ? "," : "\"y\":\"", k->by[i]);
    if (at) snprintf(y + at, sizeof y - (size_t)at, "\",");
    return snprintf(out, outsz, "{\"f\":%lld,\"l\":%lld,\"b\":%d,\"s\":%d,\"k\":%d,%s\"p\":\"%s\",\"n\":\"%s\",\"o\":\"%s\"}\n",
                    k->first, k->last, k->base != 0, k->sig, k->kind, y, p, n, o);
}

static int known_parse(const char* line, SdKnown* k) {
    long long v;
    memset(k, 0, sizeof *k);
    if (!line_int(line, "f", &v) || v <= 0) return 0;
    k->first = v;
    k->last = line_int(line, "l", &v) && v >= k->first ? v : k->first;
    k->saved = k->last;
    if (line_int(line, "b", &v)) k->base = v != 0;
    if (line_int(line, "s", &v) && v >= SD_SIG_UNKNOWN && v <= SD_SIG_BAD) k->sig = (unsigned char)v;
    if (line_int(line, "k", &v) && v >= SD_APPK_OTHER && v <= SD_APPK_STORE) k->kind = (unsigned char)v;
    {   /* what started it: before the place in the line, so a place with `"y":"` in it is not read as this */
        const char* y = strstr(line, "\"y\":\"");
        const char* place = strstr(line, "\"p\":\"");
        int i = 0;
        if (y && place && y < place) {
            y += 5;
            while (i < SD_APP_BY) {
                char* end = NULL;
                unsigned long long id = _strtoui64(y, &end, 16);
                if (end - y != 16 || !id) break;
                k->by[i++] = id;
                if (*end != ',') break;
                y = end + 1;
            }
        }
    }
    if (!sd_json_str(line, "p", k->path, sizeof k->path) || !k->path[0]) return 0;
    sd_json_str(line, "n", k->name, sizeof k->name);
    sd_json_str(line, "o", k->org, sizeof k->org);
    if (k->sig != SD_SIG_OK) { k->org[0] = 0; k->kind = SD_APPK_OTHER; }
    return 1;
}

/* 1 = the file was there (also when nothing in it could be used). */
static int known_load(const char* path, SdKnownSet* s) {
    FILE* f = fopen(path, "rb");
    char* text;
    char* line;
    char* next;
    long size;
    size_t got;
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < 0 || size > SD_APPS_FILE_MAX) { fclose(f); return 1; }       /* not ours any more: start over */
    text = (char*)malloc((size_t)size + 1);
    if (!text) { fclose(f); return 1; }
    got = fread(text, 1, (size_t)size, f);
    fclose(f);
    text[got] = 0;
    for (line = text; *line; line = next) {
        SdKnown k;
        long long v;
        next = strchr(line, '\n');
        if (next) *next++ = 0; else next = line + strlen(line);
        if (!line[0]) continue;
        s->lines++;
        if (line_int(line, "since", &v)) { if (v > 0 && (s->since == 0 || v < s->since)) s->since = v; continue; }
        if (known_parse(line, &k)) {
            int i = known_find(s, k.sig, k.kind, k.org, k.path);
            if (i >= 0) {                       /* a later line about the same program */
                long long first = s->k[i].first < k.first ? s->k[i].first : k.first;
                int base = s->k[i].base || k.base;
                s->k[i] = k;
                s->k[i].first = first;
                s->k[i].base = (unsigned char)base;
            } else if (known_make_room(s) >= 0) s->k[s->n++] = k;      /* more lines than are remembered: as when running */
        }
    }
    free(text);
    return 1;
}

static int known_append(const char* path, const SdKnown* k) {
    char line[2 * (SD_APP_PATHSZ + SD_APP_NAMESZ + SD_APP_ORGSZ) + 200];
    FILE* f = fopen(path, "ab");
    int n;
    if (!f) return 0;
    n = known_line(k, line, sizeof line);
    fwrite(line, 1, (size_t)n, f);
    fclose(f);
    return 1;
}

/* the whole record, through a temporary file: a reader (the next start) gets the old one or the new one */
static int known_write(const char* path, SdKnownSet* s) {
    char tmp[MAX_PATH + 8];
    char line[2 * (SD_APP_PATHSZ + SD_APP_NAMESZ + SD_APP_ORGSZ) + 200];
    FILE* f;
    int i;
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = fopen(tmp, "wb");
    if (!f) return 0;
    fprintf(f, "{\"since\":%lld}\n", s->since);
    for (i = 0; i < s->n; i++) {
        int n = known_line(&s->k[i], line, sizeof line);
        fwrite(line, 1, (size_t)n, f);
    }
    fclose(f);
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) { DeleteFileA(tmp); return 0; }
    for (i = 0; i < s->n; i++) s->k[i].saved = s->k[i].last;
    s->lines = s->n + 1;
    return 1;
}

/* ---- the list for the page ---- */

typedef struct {                /* a file whose answer is remembered */
    unsigned long long size, mtime;     /* of the file when it was asked about */
    long long checked;                  /* unix time */
    int known;                          /* its entry */
    unsigned int tick;                  /* the look it was last used in */
    unsigned int n;                     /* in this look: how many are running */
    long long started;                  /* ...and when the oldest of them started */
    char path[SD_APP_PATHSZ];
} SdSeen;

static void app_row(SdApp* a, const SdKnown* k, const char* path, unsigned n, long long started) {
    memset(a, 0, sizeof *a);
    a->first = k->first;
    a->started = started;
    a->n = n;
    a->sig = k->sig; a->kind = k->kind; a->base = k->base;
    sd_copy(a->path, sizeof a->path, path);
    sd_copy(a->name, sizeof a->name, k->name);
    sd_copy(a->org, sizeof a->org, k->org);
}

/* For each row, which rows are the programs that started it (a row + 1; a program that is not on
 * the list is not named). of[r] = the entry row r was made from. */
static void apps_rows_by(SdApp* rows, int n, const int* of, const SdKnownSet* s) {
    unsigned long long* id = (unsigned long long*)malloc(sizeof(unsigned long long) * ((size_t)s->n + 1));
    int* row = (int*)malloc(sizeof(int) * ((size_t)s->n + 1));
    int r, i, j;
    if (id && row) {
        for (i = 0; i < s->n; i++) { id[i] = known_id(&s->k[i]); row[i] = -1; }
        for (r = 0; r < n; r++) if (of[r] >= 0 && of[r] < s->n && row[of[r]] < 0) row[of[r]] = r;
        for (r = 0; r < n; r++) {
            const SdKnown* k = of[r] >= 0 && of[r] < s->n ? &s->k[of[r]] : NULL;
            int at = 0;
            for (i = 0; k && i < SD_APP_BY && k->by[i]; i++)
                for (j = 0; j < s->n; j++)
                    if (id[j] == k->by[i]) {
                        if (row[j] >= 0 && row[j] != r) rows[r].by[at++] = (unsigned short)(row[j] + 1);
                        break;
                    }
        }
    }
    free(id); free(row);
}

/* What the page is given: every program that is running (one row per file, with how many), then
 * the ones first seen in the last days that are not running now, newest first, as far as there
 * is room. `rows` has room for SD_APPS_MAX. Returns the number of rows; *cut = what did not fit. */
static int apps_rows(SdApp* rows, unsigned* cut, const SdKnownSet* s, const SdSeen* seen, int nseen, unsigned tick, long long now) {
    unsigned char* running = (unsigned char*)calloc((size_t)s->n + 1, 1);
    static int of[SD_APPS_MAX];         /* one caller: the thread that looks */
    int n = 0, i;
    *cut = 0;
    for (i = 0; i < nseen; i++) {
        const SdSeen* e = &seen[i];
        if (e->tick != tick || !e->n || e->known < 0 || e->known >= s->n) continue;
        if (running) running[e->known] = 1;
        if (n >= SD_APPS_MAX) { (*cut)++; continue; }
        of[n] = e->known;
        app_row(&rows[n++], &s->k[e->known], e->path, e->n, e->started);
    }
    for (;;) {                  /* the newest of the rest, one at a time: there are few */
        int best = -1;
        for (i = 0; i < s->n; i++) {
            const SdKnown* k = &s->k[i];
            if ((running && running[i]) || k->base || now - k->first >= (long long)SD_APP_NEW_DAYS * 86400) continue;
            if (best < 0 || k->first > s->k[best].first) best = i;
        }
        if (best < 0) break;
        if (running) running[best] = 1; else break;
        if (n >= SD_APPS_MAX) { (*cut)++; continue; }
        of[n] = best;
        app_row(&rows[n++], &s->k[best], s->k[best].path, 0, 0);
    }
    free(running);
    apps_rows_by(rows, n, of, s);
    return n;
}

/* ------------------------------ the writer ------------------------------ */

static SdKnownSet g_set;
static SdSeen* g_seen;
static int g_nseen;
static unsigned int g_tick;
static SdTrust g_trust;
static SdApps* g_block;
static char g_known_path[MAX_PATH];
static int g_dirty;                         /* the file is to be written again whole */
static int g_new_count;                     /* programs seen for the first time since the last line in the log */

static CRITICAL_SECTION g_q_cs;
typedef struct { char image[SD_APP_PATHSZ]; char parent[SD_APP_PATHSZ]; } SdStarted;
static SdStarted* g_q;                      /* programs just started (and what started them), waiting to be looked at */
static int g_q_n;
static volatile LONG g_apps_started;
static volatile LONG g_apps_stop;           /* never set today: the thread ends with the process */

static int file_stat(const wchar_t* path, unsigned long long* size, unsigned long long* mtime) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fa)) return 0;
    *size = ((unsigned long long)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
    *mtime = ((unsigned long long)fa.ftLastWriteTime.dwHighDateTime << 32) | fa.ftLastWriteTime.dwLowDateTime;
    return 1;
}

/* Only a file on one of this PC's own drives is opened: a program run from a shared folder is
 * listed, but nobody goes to another computer in this service's name to ask about it. */
static int on_own_drive(const wchar_t* path) {
    wchar_t root[4];
    UINT t;
    if (!path[0] || path[1] != L':' || path[2] != L'\\') return 0;
    root[0] = path[0]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
    t = GetDriveTypeW(root);
    return t == DRIVE_FIXED || t == DRIVE_REMOVABLE || t == DRIVE_CDROM || t == DRIVE_RAMDISK;
}

static void known_saved(int i, int is_new) {
    SdKnown* k;
    if (i < 0 || !g_known_path[0] || g_dirty) return;
    k = &g_set.k[i];
    if (!is_new && k->last - k->saved < SD_APPS_TOUCH_SECS) return;
    if (known_append(g_known_path, k)) { k->saved = k->last; g_set.lines++; }
}

/* The file at `wpath` (UTF-8: `path`) is running or was just started. Returns its place among
 * the remembered files, -1 = none could be had. Asks Windows about it only when it is new here
 * or has changed. */
static int apps_look(const wchar_t* wpath, const char* path, long long now) {
    unsigned long long size = 0, mtime = 0;
    int own = on_own_drive(wpath);
    int have = own && file_stat(wpath, &size, &mtime);
    int i, slot = -1, is_new = 0, evicted = 0, sig = SD_SIG_UNKNOWN, kind = SD_APPK_OTHER;
    char org[SD_APP_ORGSZ], name[SD_APP_NAMESZ];
    SdSeen* e;

    for (i = 0; i < g_nseen; i++)
        if (_stricmp(g_seen[i].path, path) == 0) { slot = i; break; }
    if (slot >= 0) {
        e = &g_seen[slot];
        if (e->known >= 0 && e->known < g_set.n && (!have || (e->size == size && e->mtime == mtime))
            && !(g_set.k[e->known].sig == SD_SIG_UNKNOWN && now - e->checked >= SD_APPS_RETRY_SECS)) {
            g_set.k[e->known].last = now;
            known_saved(e->known, 0);
            return slot;
        }
    } else if (g_nseen < SD_SEEN_MAX) {
        slot = g_nseen++;
    } else {
        for (i = 0; i < g_nseen; i++)       /* the one not used for the longest, unless it is in this look */
            if (g_seen[i].tick != g_tick && (slot < 0 || g_seen[i].tick < g_seen[slot].tick)) slot = i;
        if (slot < 0) return -1;
    }

    org[0] = name[0] = 0;
    if (own) sig = sd_file_trust(&g_trust, wpath, org, sizeof org, &kind);
    if (sig != SD_SIG_UNKNOWN) sd_file_description(wpath, name, sizeof name);
    i = known_note(&g_set, now, path, sig, kind, org, name, &is_new, &evicted);
    if (evicted) {                          /* one entry went, and the last one moved into its place */
        int j, gone = evicted - 1;
        for (j = 0; j < g_nseen; j++) {
            if (g_seen[j].known == gone) g_seen[j].known = -1;
            else if (g_seen[j].known == i) g_seen[j].known = gone;
        }
    }
    e = &g_seen[slot];
    if (_stricmp(e->path, path) != 0) { memset(e, 0, sizeof *e); sd_copy(e->path, sizeof e->path, path); }
    e->size = size; e->mtime = mtime; e->checked = now; e->known = i;
    if (i >= 0 && is_new && !g_set.k[i].base) g_new_count++;
    known_saved(i, is_new);
    return i >= 0 ? slot : -1;
}

static int apps_look_utf8(const char* path, long long now) {
    wchar_t w[SD_APP_PATHSZ];
    if (!path[0] || !MultiByteToWideChar(CP_UTF8, 0, path, -1, w, (int)(sizeof w / sizeof w[0]))) return -1;
    return apps_look(w, path, now);
}

/* The file remembered at `parent` started the one at `child` (places among the remembered
 * files, as apps_look gave them; the texts say which files were meant, in case a place has been
 * given to another file since). */
static void apps_started_by(int child, const char* child_path, int parent, const char* parent_path) {
    int kc, kp;
    if (child < 0 || parent < 0 || child >= g_nseen || parent >= g_nseen || child == parent) return;
    if (_stricmp(g_seen[child].path, child_path) != 0 || _stricmp(g_seen[parent].path, parent_path) != 0) return;
    kc = g_seen[child].known; kp = g_seen[parent].known;
    if (kc < 0 || kp < 0 || kc >= g_set.n || kp >= g_set.n || kc == kp) return;
    if (known_by(&g_set.k[kc], &g_set.k[kp])) known_saved(kc, 1);
}

typedef struct { DWORD pid, parent; int slot; unsigned long long made; } SdProc;
#define SD_PROCS_MAX 4096

/* one look at what is running */
static void apps_scan(long long now) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    static SdProc* procs;               /* the processes of this look: which started which is read off it afterwards */
    int np = 0, a, b;
    if (snap == INVALID_HANDLE_VALUE) return;
    if (!procs) procs = (SdProc*)malloc(sizeof(SdProc) * SD_PROCS_MAX);
    g_tick++;
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            wchar_t w[SD_APP_PATHSZ];
            char path[SD_APP_PATHSZ];
            DWORD n = (DWORD)(sizeof w / sizeof w[0]);
            FILETIME c, x, k, u;
            long long started = 0;
            unsigned long long made = 0;
            int slot;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (!h) continue;                   /* the kernel's own, or gone already */
            if (!QueryFullProcessImageNameW(h, 0, w, &n) || !n) { CloseHandle(h); continue; }
            if (GetProcessTimes(h, &c, &x, &k, &u)) {
                made = ((unsigned long long)c.dwHighDateTime << 32) | c.dwLowDateTime;
                started = (long long)(made / 10000000ULL) - 11644473600LL;
            }
            CloseHandle(h);
            if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, path, sizeof path, NULL, NULL)) continue;    /* too long to show */
            slot = apps_look(w, path, now);
            if (slot < 0) continue;
            if (g_seen[slot].tick != g_tick) { g_seen[slot].tick = g_tick; g_seen[slot].n = 0; g_seen[slot].started = 0; }
            g_seen[slot].n++;
            if (started > 0 && (g_seen[slot].started == 0 || started < g_seen[slot].started)) g_seen[slot].started = started;
            if (procs && np < SD_PROCS_MAX && made) {
                procs[np].pid = pe.th32ProcessID; procs[np].parent = pe.th32ParentProcessID;
                procs[np].slot = slot; procs[np].made = made;
                np++;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    /* Which started which. Windows keeps the number of the process that started one, and gives
     * that number to another process once the first has ended: only one that was there before
     * the process it is said to have started is believed. */
    for (a = 0; a < np; a++) {
        if (!procs[a].parent) continue;
        for (b = 0; b < np; b++) {
            if (procs[b].pid != procs[a].parent) continue;
            if (b != a && procs[b].made <= procs[a].made && procs[a].slot < g_nseen && procs[b].slot < g_nseen)
                apps_started_by(procs[a].slot, g_seen[procs[a].slot].path, procs[b].slot, g_seen[procs[b].slot].path);
            break;
        }
    }
}

static void apps_publish(long long now) {
    static SdApp rows[SD_APPS_MAX];
    unsigned cut = 0;
    int n;
    if (!g_block) return;
    n = apps_rows(rows, &cut, &g_set, g_seen, g_nseen, g_tick, now);
    InterlockedIncrement(&g_block->seq);            /* odd: a reader waits */
    memcpy(g_block->app, rows, sizeof(SdApp) * (size_t)n);
    g_block->n = (unsigned)n;
    g_block->cut = cut;
    g_block->at = now;
    g_block->since = g_set.since;
    g_block->size = (unsigned int)sizeof(SdApps);
    g_block->magic = SD_APPS_MAGIC;
    InterlockedIncrement(&g_block->seq);
}

static void apps_drain(long long now) {
    static SdStarted mine[SD_APPS_QUEUE];
    int n, i;
    EnterCriticalSection(&g_q_cs);
    n = g_q_n;
    memcpy(mine, g_q, sizeof mine[0] * (size_t)n);
    g_q_n = 0;
    LeaveCriticalSection(&g_q_cs);
    for (i = 0; i < n; i++) {
        char dos[SD_APP_PATHSZ], by[SD_APP_PATHSZ];
        int slot;
        sd_dos_path(mine[i].image, dos, sizeof dos);
        if (!dos[0] || dos[1] != ':') continue;                     /* a file on a drive; anything else waits for the next look */
        slot = apps_look_utf8(dos, now);
        by[0] = 0;
        if (mine[i].parent[0]) sd_dos_path(mine[i].parent, by, sizeof by);
        if (slot >= 0 && by[0] && by[1] == ':') apps_started_by(slot, dos, apps_look_utf8(by, now), by);
    }
}

static DWORD WINAPI apps_thread(LPVOID arg) {
    int i, secs = SD_APPS_EVERY_SECS;
    (void)arg;
    for (i = 0; i < SD_APPS_FIRST_SECS && !g_apps_stop; i++) Sleep(1000);
    /* never in the way of what the person is doing: the processor, the disk and the memory at the lowest priority */
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    g_seen = (SdSeen*)calloc(SD_SEEN_MAX, sizeof(SdSeen));
    if (!g_seen) return 0;
    if (!known_load(g_known_path, &g_set) || g_set.since <= 0) {
        g_set.since = sd_unix_now();        /* the record begins: the first look is the baseline */
        g_dirty = 1;
    }
    sd_log("apps: %d program(s) on record since %lld", g_set.n, g_set.since);
    g_block = (SdApps*)sd_shared_make(SD_APPS_NAME, (unsigned)sizeof(SdApps));
    if (!g_block) sd_log("apps: the page shows no list of running programs");

    while (!g_apps_stop) {
        long long now = sd_unix_now();
        if (secs >= SD_APPS_EVERY_SECS && status_monitoring()) {
            secs = 0;
            apps_scan(now);
            apps_drain(now);
            apps_publish(now);
        } else apps_drain(now);
        if (g_set.lines > 2 * g_set.n + 64) g_dirty = 1;    /* mostly lines that later ones have replaced */
        if (g_dirty && g_known_path[0] && known_write(g_known_path, &g_set)) g_dirty = 0;
        if (g_new_count) {
            /* how many, not which: the log can be sent to the server as diagnostic information, and
             * what runs on this PC stays on this PC */
            sd_log("apps: %d program(s) seen for the first time (%d on record)", g_new_count, g_set.n);
            g_new_count = 0;
        }
        Sleep(1000);
        secs++;
    }
    return 0;
}

/* A program was just started (the Image of a process_creation event, as the sensor names it),
 * by `parent` (its ParentImage; NULL or "" = not known). Any thread; costs a copy. One that ends
 * before the next look is still put on record, with what started it. */
void apps_saw(const char* image, const char* parent) {
    if (!g_apps_started || !g_q || !image || !image[0]) return;
    if (!parent) parent = "";
    EnterCriticalSection(&g_q_cs);
    if (g_q_n < SD_APPS_QUEUE && (g_q_n == 0 || strcmp(g_q[g_q_n - 1].image, image) != 0 || strcmp(g_q[g_q_n - 1].parent, parent) != 0)) {
        sd_copy(g_q[g_q_n].image, SD_APP_PATHSZ, image);
        sd_copy(g_q[g_q_n].parent, SD_APP_PATHSZ, parent);
        g_q_n++;
    }
    LeaveCriticalSection(&g_q_cs);
}

/* once per process; nothing when there is no data folder (a command line run, a test) */
void apps_start(void) {
    static volatile LONG once;
    HANDLE t;
    char* slash;
    if (!g_spool_path[0]) return;
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    sd_copy(g_known_path, sizeof g_known_path, g_spool_path);
    slash = strrchr(g_known_path, '\\');
    if (!slash || (int)(slash - g_known_path) + 12 >= (int)sizeof g_known_path) { g_known_path[0] = 0; return; }
    strcpy(slash + 1, "apps.jsonl");
    g_q = (SdStarted*)calloc(SD_APPS_QUEUE, sizeof(SdStarted));
    if (!g_q) return;
    InitializeCriticalSection(&g_q_cs);
    InterlockedExchange(&g_apps_started, 1);        /* from here on apps_saw may queue */
    t = CreateThread(NULL, 0, apps_thread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

/* ------------------------------ the reader ------------------------------ */

/* What a reader makes of a block, whoever wrote it: 1 = it is a list, with its count within
 * bounds, its texts ended and its marks among the ones the page knows. */
static int apps_sane(SdApps* out) {
    unsigned i;
    if (out->magic != SD_APPS_MAGIC || out->size != sizeof(SdApps)) return 0;
    if (out->n > SD_APPS_MAX) out->n = SD_APPS_MAX;
    for (i = 0; i < out->n; i++) {
        SdApp* a = &out->app[i];
        a->path[SD_APP_PATHSZ - 1] = 0; a->name[SD_APP_NAMESZ - 1] = 0; a->org[SD_APP_ORGSZ - 1] = 0;
        if (a->sig > SD_SIG_BAD) a->sig = SD_SIG_UNKNOWN;
        if (a->sig != SD_SIG_OK) { a->org[0] = 0; a->kind = SD_APPK_OTHER; }
        if (a->kind > SD_APPK_STORE) a->kind = SD_APPK_OTHER;
        {
            int j;
            for (j = 0; j < SD_APP_BY; j++) if (a->by[j] > out->n || a->by[j] == i + 1) a->by[j] = 0;
        }
    }
    return 1;
}

/* What started the program of row `a`, for a page: `,"y":["<key>",...]` - what that page calls
 * those rows' pictures (`key` of where they are), which is how it finds the rows. Nothing when
 * none is known. `show` = may this page name the program at that place (NULL = any). */
int apps_by_json(const SdApps* ap, const SdApp* a, unsigned long long (*key)(const char* path),
                 int (*show)(const char* path, void* arg), void* arg, char* out, int outsz) {
    int j, at = 0, n = 0;
    out[0] = 0;
    for (j = 0; j < SD_APP_BY; j++) {
        const SdApp* who;
        if (!a->by[j] || a->by[j] > ap->n || a->by[j] > SD_APPS_MAX) continue;
        who = &ap->app[a->by[j] - 1];
        if (who == a || (show && !show(who->path, arg))) continue;
        if (outsz - at < 24) break;
        at += snprintf(out + at, (size_t)(outsz - at), "%s\"%016llx\"", n++ ? "," : ",\"y\":[", key(who->path));
    }
    if (n) at += snprintf(out + at, (size_t)(outsz - at), "]");
    return at;
}

/* The block can be read by whoever is signed in on this PC (as the one of live.c): the page
 * leaves out what is in other people's folders, the block does not. Windows itself tells every
 * user the names of all running programs; what the block adds is where they are, and the ones
 * of the last days that have ended. A block per person would close that.
 *
 * 1 = a monitoring process is there and `out` holds its list as of its last look. Opened and
 * closed each time (see live.c). The writer makes `seq` odd while it writes: a copy counts only
 * when the number was even and the same before and after. */
int apps_read(SdApps* out) {
    HANDLE h = OpenFileMappingA(FILE_MAP_READ, FALSE, SD_APPS_NAME);
    const SdApps* v;
    int ok = 0, tries;
    if (!h) return 0;
    v = (const SdApps*)MapViewOfFile(h, FILE_MAP_READ, 0, 0, sizeof(SdApps));
    if (v) {
        for (tries = 0; tries < 20 && !ok; tries++) {
            LONG a = v->seq;
            if (!(a & 1)) {
                memcpy(out, v, sizeof *out);
                ok = v->seq == a;
            }
            if (!ok) Sleep(5);
        }
        UnmapViewOfFile(v);
    }
    CloseHandle(h);
    return ok && apps_sane(out);
}

/* ------------------------------ for the console ------------------------------ */

static int app_under(const char* path, const char* dir) {
    size_t n = strlen(dir);
    while (n && (dir[n - 1] == '\\' || dir[n - 1] == '/')) n--;
    return n > 0 && _strnicmp(path, dir, n) == 0 && (path[n] == '\\' || path[n] == '/');
}

/* 1 = nothing is to be done to this program, from the page of the PC or from the console: a
 * part of Windows, sheepdog itself, or the browser the page is shown in. (stops.c and vault.c
 * refuse them whatever is asked; this only keeps the buttons away.) */
int apps_fixed(const SdApp* a) {
    char dir[MAX_PATH];
    const char* leaf = strrchr(a->path, '\\');
    UINT n = GetWindowsDirectoryA(dir, MAX_PATH);
    if (a->sig == SD_SIG_OK && a->kind == SD_APPK_WINDOWS) return 1;
    if (n && n < MAX_PATH && app_under(a->path, dir)) return 1;
    if (sd_install_dir(dir, sizeof dir) && app_under(a->path, dir)) return 1;
    return _stricmp(leaf ? leaf + 1 : a->path, "msedge.exe") == 0;
}

/* The organisation's contact asked which programs run on this PC (the "apps" command,
 * upload.c): every row of the list, as a JSON list ("y" = what started it) - the same letters as the page's own
 * (localui.c), and "x":1 where nothing can be asked of it. The list leaves the PC only then.
 * free() the result; NULL = there is no list now. */
#define SD_APPS_ALL_MAX (700 * 1024)        /* the server's proxy takes 1 MB */
char* apps_json_all(int* rows, long long* since) {
    SdApps* ap = (SdApps*)malloc(sizeof(SdApps));
    char* out = (char*)malloc(SD_APPS_ALL_MAX);
    char p[SD_APP_PATHSZ * 2 + 8], nm[SD_APP_NAMESZ * 2 + 8], og[SD_APP_ORGSZ * 2 + 8], by[SD_APP_BY * 20 + 16];
    int len = 0, n = 0;
    unsigned i;
    *rows = 0;
    *since = 0;
    if (!ap || !out || !apps_read(ap)) { free(ap); free(out); return NULL; }
    out[len++] = '[';
    for (i = 0; i < ap->n && i < SD_APPS_MAX; i++) {
        const SdApp* a = &ap->app[i];
        sd_json_escape(p, sizeof p, a->path);
        sd_json_escape(nm, sizeof nm, a->name);
        sd_json_escape(og, sizeof og, a->org);
        apps_by_json(ap, a, sd_icon_key, NULL, NULL, by, sizeof by);
        if (SD_APPS_ALL_MAX - len < (int)(strlen(p) + strlen(nm) + strlen(og)) + 300) break;
        len += snprintf(out + len, (size_t)(SD_APPS_ALL_MAX - len),
                        "%s{\"s\":%d,\"k\":%d,\"c\":%u,\"t\":%lld,\"f\":%lld,\"b\":%d,\"x\":%d%s,\"p\":\"%s\",\"n\":\"%s\",\"o\":\"%s\"}",
                        n ? "," : "", a->sig, a->kind, a->n, a->started, a->first, a->base != 0, apps_fixed(a), by, p, nm, og);
        n++;
    }
    out[len++] = ']';
    out[len] = 0;
    *rows = n;
    *since = ap->since;
    free(ap);
    return out;
}

/* ---- as a part (modules.c) ---- */
/* "apps icons <key> <key> ...": the contact's page wants the pictures of some programs of the list
 * it was sent (a key is made from a program's place, icons.c). Sent as this command's data: a
 * picture that is there (a tray took it), "" for a program that has none or is not on the list
 * any more; one no tray has handed over is left out, and asked for again by the page.
 * A tray that is awake hands them over within a second, so that is waited for - but not for
 * long, and not at all once it is clear that no tray is there (nobody is signed in).
 * Only while that page is open, and only what it names. 0 = done. */
#define SD_ICON_KEYS 16
#define SD_ICON_WAIT_MS 3000        /* at most, for the trays */
#define SD_ICON_NOBODY_MS 1000      /* nothing came in this long: nobody is there */
static int icons_answer(const char* id, const char* keys, char* detail, int dsz) {
    unsigned long long want[SD_ICON_KEYS];
    const char* place[SD_ICON_KEYS];        /* into the list below; NULL = not on it */
    char* pic[SD_ICON_KEYS];                /* base64, "" = a tray found none; NULL = not there */
    const char* p = keys;
    SdApps* ap;
    char *body, *one;
    long status = 0;
    size_t cap = (size_t)SD_ICON_KEYS * (SD_ICON_B64_MAX + 64) + 128;
    int n = 0, len, sent = 0, rc, i, missing, waited = 0, came = 0;
    unsigned k;
    while (*p && n < SD_ICON_KEYS) {
        char* end = NULL;
        unsigned long long v = _strtoui64(p, &end, 16);
        if (end - p != 16 || (*end && *end != ' ')) { snprintf(detail, dsz, "apps: bad request"); return -1; }
        want[n] = v; place[n] = NULL; pic[n++] = NULL;
        p = *end ? end + 1 : end;
    }
    if (!n || *p) { snprintf(detail, dsz, "apps: bad request"); return -1; }
    ap = (SdApps*)malloc(sizeof(SdApps));
    body = (char*)malloc(cap);
    one = (char*)malloc(SD_ICON_B64_MAX + 1);
    if (!ap || !body || !one) { free(ap); free(body); free(one); snprintf(detail, dsz, "apps: out of memory"); return -1; }
    /* No list (this process has only just started): nothing is said. A program that is not on
     * the list is not answered for either - "it has no picture" is said only where a tray looked
     * and found none, because the console remembers that answer. (1.0.2.13 said it for every
     * program it was asked about in its first minute.) */
    if (!apps_read(ap)) { free(ap); free(body); free(one); snprintf(detail, dsz, "apps: no list yet"); return -1; }
    for (k = 0; k < ap->n && k < SD_APPS_MAX; k++) {
        unsigned long long key = sd_icon_key(ap->app[k].path);
        for (i = 0; i < n; i++) if (!place[i] && want[i] == key) place[i] = ap->app[k].path;
    }
    for (;;) {
        missing = 0;
        for (i = 0; i < n; i++) {
            if (!place[i] || pic[i]) continue;
            if (icons_take(place[i], one, SD_ICON_B64_MAX + 1)) { pic[i] = _strdup(one); came++; }
            if (!pic[i]) missing++;
        }
        if (!missing || waited >= SD_ICON_WAIT_MS || (waited >= SD_ICON_NOBODY_MS && !came)) break;
        Sleep(250);
        waited += 250;
    }
    len = snprintf(body, cap, "{\"oldest\":0,\"scanned\":%d,\"matched\":%d,\"events\":[", n, n - missing);
    for (i = 0; i < n; i++) {
        if (!pic[i]) continue;                  /* not on the list, or no tray handed it over: asked for again */
        len += snprintf(body + len, cap - (size_t)len, "%s{\"k\":\"%016llx\",\"i\":\"%s\"}", sent ? "," : "", want[i], pic[i] ? pic[i] : "");
        sent++;
    }
    snprintf(body + len, cap - (size_t)len, "]}");
    for (i = 0; i < n; i++) free(pic[i]);
    free(ap); free(one);
    rc = uploader_command_data(id, body, &status);
    free(body);
    if (rc != 0 || status != 200) { snprintf(detail, dsz, "apps: icons could not be sent (http %ld)", status); return -1; }
    snprintf(detail, dsz, "apps: icons %d of %d", sent, n);
    return 0;
}

/* "apps": the organisation's contact looks at the programs of this PC (apps.c) and says which
 * are not to start (stops.c). args = "list" (the rows go to the server as the data of this
 * command, with the contact's own list of what is not to start; sent only when asked for),
 * "stop <place>" (on that list: whoever starts it, it is ended; the ones running now too) or
 * "unstop <id>". A person's own list (made at the PC) is not sent and not touched. The console
 * reads `detail` (server/app/apps.py): keep the two in step. 0 = done. */
static int apps_answer(const char* id, const char* args, char* detail, int dsz) {
    static char org[96 * 1024];         /* one worker at a time */
    char* list;
    char* body;
    long long since = 0;
    long status = 0;
    size_t cap;
    int n = 0, rc;
    if (strncmp(args, "stop ", 5) == 0) return stops_add(SD_STOP_ALL, args + 5, detail, dsz);
    if (strncmp(args, "unstop ", 7) == 0) return stops_remove(SD_STOP_ALL, args + 7, detail, dsz);
    if (strncmp(args, "icons ", 6) == 0) return icons_answer(id, args + 6, detail, dsz);
    if (strcmp(args, "list") != 0) { snprintf(detail, dsz, "apps: bad request"); return -1; }
    list = apps_json_all(&n, &since);
    if (!list) { snprintf(detail, dsz, "apps: no list yet"); return -1; }
    stops_json_for(SD_STOP_ALL, org, sizeof org);
    cap = strlen(list) + strlen(org) + 160;
    body = (char*)malloc(cap);
    if (!body) { free(list); snprintf(detail, dsz, "apps: out of memory"); return -1; }
    /* the rows, then one last entry that holds the contact's list */
    list[strlen(list) - 1] = 0;         /* without its closing bracket */
    snprintf(body, cap, "{\"oldest\":%lld,\"scanned\":%d,\"matched\":%d,\"events\":%s%s{\"stops\":%s}]}",
             since > 0 ? since : 0, n, n, list, n ? "," : "", org);
    free(list);
    rc = uploader_command_data(id, body, &status);
    free(body);
    if (rc != 0 || status != 200) { snprintf(detail, dsz, "apps: found %d, could not be sent (http %ld)", n, status); return -1; }
    snprintf(detail, dsz, "apps: sent %d", n);
    return 0;
}

/* a program was just started: which programs run, and what started them */
static void apps_on_event(const SdEvent* e, const SdJudged* j) {
    if (j->inside || strcmp(e->category, "process_creation") != 0) return;
    apps_saw(sd_event_get(e, "Image"), sd_event_get(e, "ParentImage"));
}

static const SdCommandKind APPS_COMMANDS[] = { { "apps", apps_answer, 0 }, { NULL, NULL, 0 } };
const SdModule sd_mod_apps = { "apps", apps_start, apps_on_event, NULL, NULL, APPS_COMMANDS };
