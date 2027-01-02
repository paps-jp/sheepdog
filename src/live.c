/* What the monitoring process is doing right now, for the local page: how many
 * events it has checked against the rules, by kind, how many in each of the
 * last minutes, and the newest ones by name (which program did what kind of
 * thing, and whether a rule matched). All of it is what engine_on_event really
 * saw; nothing here is for show.
 *
 * The names in the log are file names of programs only: no folders, no command
 * lines, and never the file or the registry key a program wrote to. Any user
 * signed in to the PC can read this block, and a document's name is theirs.
 *
 *   Global\sheepdog-live   a small block of shared memory, made by the monitoring
 *                          process, readable by the signed-in users
 *
 * Memory, not status.json: the page reads it every two seconds, and a file would
 * be rewritten that often on every PC for years. The block lives and dies with
 * the monitoring process, so the counts start again when it starts ("since ...").
 * A session other than session 0 needs SeCreateGlobalPrivilege to make a section
 * under Global\, which standard users do not have, so the name is not theirs to
 * take first. Whoever writes it, the reader only ever shows numbers. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <sddl.h>
#include <string.h>

#define SD_LIVE_NAME  "Global\\sheepdog-live"
#define SD_LIVE_MAGIC 0x3256494cu   /* "LIV2" */
/* the monitoring process: everything; Administrators: everything; signed-in users: read */
#define SD_LIVE_SDDL  "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)"

/* --------------------------- pure (tested) part --------------------------- */

int sd_live_group(const char* category) {
    static const struct { const char* cat; int group; } MAP[] = {
        { "process_creation",     SD_LG_PROCESS },
        { "ps_script",            SD_LG_PROCESS },
        { "process_access",       SD_LG_TAMPER  },
        { "create_remote_thread", SD_LG_TAMPER  },
        { "process_tampering",    SD_LG_TAMPER  },
        { "registry_event",       SD_LG_SETTING },
        { "file_event",           SD_LG_FILE    },
        { "file_change",          SD_LG_FILE    },
        { "file_delete",          SD_LG_FILE    },
        { "hidden_text",          SD_LG_FILE    },
        { "mass_file_change",     SD_LG_FILE    },
        { "driver_load",          SD_LG_LOAD    },
        { "image_load",           SD_LG_LOAD    },
        { "network_connection",   SD_LG_NET     },
        { "dns_query",            SD_LG_NET     },
    };
    int i;
    if (!category) return SD_LG_OTHER;
    for (i = 0; i < (int)(sizeof MAP / sizeof MAP[0]); i++)
        if (strcmp(category, MAP[i].cat) == 0) return MAP[i].group;
    return SD_LG_OTHER;
}

/* One event checked at `now` (unix seconds). per_min is a ring over the last
 * SD_LIVE_MINUTES minutes; a minute nobody wrote in is cleared on the way past. */
void sd_live_note(SdLive* l, int group, long long now) {
    unsigned int m = (unsigned int)(now / 60);
    if (group < 0 || group >= SD_LG_COUNT) group = SD_LG_OTHER;
    if (m != l->minute) {
        /* the clock was set back: the ring means nothing any more, start it over */
        unsigned int k, gap = m > l->minute ? m - l->minute : SD_LIVE_MINUTES;
        if (gap > SD_LIVE_MINUTES) gap = SD_LIVE_MINUTES;
        for (k = 0; k < gap; k++) l->per_min[(m - k) % SD_LIVE_MINUTES] = 0;
        l->minute = m;
    }
    l->per_min[m % SD_LIVE_MINUTES]++;
    l->group[group]++;
    l->seen++;
    l->last_event_at = now;
}

/* events checked in the minute `ago` minutes before `now` (0 = this minute) */
unsigned int sd_live_minute(const SdLive* l, long long now, int ago) {
    unsigned int q = (unsigned int)(now / 60) - (unsigned int)ago;
    if (ago < 0 || ago >= SD_LIVE_MINUTES) return 0;
    if (q > l->minute || l->minute - q >= SD_LIVE_MINUTES) return 0;
    return l->per_min[q % SD_LIVE_MINUTES];
}

/* File name of a path ("C:\\a\\b.exe" -> "b.exe"), cut to fit at a whole UTF-8
 * character, without control characters. */
void sd_base_name(const char* path, char* out, int outsz) {
    const char* p;
    const char* base = path;
    int o = 0;
    if (outsz <= 0) return;
    out[0] = 0;
    if (!path) return;
    for (p = path; *p; p++) if (*p == '\\' || *p == '/') base = p + 1;
    for (p = base; *p; ) {
        unsigned char c = (unsigned char)*p;
        int n = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0, k;
        if (n == 0) { p++; continue; }                       /* a stray byte: left out */
        for (k = 1; k < n; k++) if (((unsigned char)p[k] & 0xC0) != 0x80) break;
        if (k < n) { p++; continue; }                        /* a character cut short: left out */
        if (o + n > outsz - 1) break;
        if (c < 0x20 || c == 0x7f) out[o++] = ' ';
        else for (k = 0; k < n; k++) out[o++] = p[k];
        p += n;
    }
    out[o] = 0;
}

/* The newest item, 0 back, or older ones; NULL when there is none that far back. */
const SdLiveItem* sd_live_item(const SdLive* l, int back) {
    unsigned int have = l->feed_n < SD_LIVE_FEED ? l->feed_n : SD_LIVE_FEED;
    if (back < 0 || (unsigned int)back >= have) return NULL;
    return &l->feed[(l->feed_n - 1 - (unsigned int)back) % SD_LIVE_FEED];
}

/* One checked event for the log. The same thing again within a minute (a
 * program that opens another a hundred times, with other things in between)
 * raises the count of its line and moves it to the top, instead of pushing
 * everything else out: the log stays newest first. */
#define SD_LIVE_LOOKBACK 12
void sd_live_feed(SdLive* l, int group, int hit, const char* who, const char* what, long long now) {
    SdLiveItem* it;
    unsigned int have = l->feed_n < SD_LIVE_FEED ? l->feed_n : SD_LIVE_FEED;
    unsigned int k, j;
    if (group < 0 || group >= SD_LG_COUNT) group = SD_LG_OTHER;
    if (!who) who = "";
    if (!what) what = "";
    for (k = 0; k < have && k < SD_LIVE_LOOKBACK; k++) {
        it = &l->feed[(l->feed_n - 1 - k) % SD_LIVE_FEED];
        if (it->group == group && it->hit == (hit != 0) && now - it->t < 60 && now >= it->t && it->count < 0xffffffffu
            && strncmp(it->who, who, SD_LIVE_NAMESZ - 1) == 0 && strncmp(it->what, what, SD_LIVE_NAMESZ - 1) == 0) {
            SdLiveItem again = *it;
            again.count++;
            again.t = now;
            for (j = k; j > 0; j--)     /* the newer ones each move one back */
                l->feed[(l->feed_n - 1 - j) % SD_LIVE_FEED] = l->feed[(l->feed_n - j) % SD_LIVE_FEED];
            l->feed[(l->feed_n - 1) % SD_LIVE_FEED] = again;
            return;
        }
    }
    it = &l->feed[l->feed_n % SD_LIVE_FEED];
    memset(it, 0, sizeof *it);
    it->t = now;
    it->count = 1;
    it->group = (unsigned char)group;
    it->hit = hit != 0;
    sd_copy(it->who, sizeof it->who, who);
    sd_copy(it->what, sizeof it->what, what);
    l->feed_n++;        /* last: a reader that sees the new count sees the item */
}

/* ------------------------------ the writer ------------------------------ */

static SdLive* g_live;     /* this process's view; NULL = not a monitoring process (or it could not be made) */
static CRITICAL_SECTION g_live_cs;     /* the sensor loop and the self-check thread both write */

/* A block of memory under Global\ that the monitoring process writes and the signed-in users may
 * read, zeroed. NULL = it could not be made (said in the log). The handle stays open for the life
 * of the process: the block goes when it does. */
void* sd_shared_make(const char* name, unsigned size) {
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    HANDLE h = NULL;
    void* v;
    DWORD err = 0;
    int i;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(SD_LIVE_SDDL, SDDL_REVISION_1, &sd, NULL)) {
        sd_log("%s: no security descriptor (err %lu)", name, GetLastError());
        return NULL;
    }
    sa.nLength = sizeof sa; sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
    /* A reader has the block open for an instant at a time, and the one of a
     * process that just ended goes with its last handle: wait that out. A block
     * that stays is somebody else's, with somebody else's access list: not used. */
    for (i = 0; i < 10; i++) {
        h = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, (DWORD)size, name);
        err = GetLastError();
        if (h && err != ERROR_ALREADY_EXISTS) break;
        if (h) { CloseHandle(h); h = NULL; }
        if (err != ERROR_ALREADY_EXISTS) break;
        Sleep(100);
    }
    LocalFree(sd);
    if (!h) { sd_log("cannot make %s (err %lu)", name, err); return NULL; }
    v = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, size);
    if (!v) { sd_log("cannot map %s (err %lu)", name, GetLastError()); CloseHandle(h); return NULL; }
    memset(v, 0, size);
    return v;
}

/* 1 = the block is there and `out` holds a copy of it. Opened and closed each time: a handle
 * kept open would keep a dead process's block (and its last numbers) alive. */
int sd_shared_read(const char* name, void* out, unsigned size) {
    HANDLE h = OpenFileMappingA(FILE_MAP_READ, FALSE, name);
    const void* v;
    int ok = 0;
    if (!h) return 0;
    v = MapViewOfFile(h, FILE_MAP_READ, 0, 0, size);
    if (v) { memcpy(out, v, size); ok = 1; UnmapViewOfFile(v); }
    CloseHandle(h);
    return ok;
}

/* Called when a sensor starts delivering. Safe to call again (a sensor that was
 * lost and came back keeps its counts). */
void live_open(void) {
    SdLive* v;
    static int tried;
    if (g_live || tried) return;
    tried = 1;
    v = (SdLive*)sd_shared_make(SD_LIVE_NAME, (unsigned)sizeof(SdLive));
    if (!v) { sd_log("live: the page shows no counts"); return; }
    InitializeCriticalSection(&g_live_cs);
    v->size = (unsigned int)sizeof(SdLive);
    v->started_at = sd_unix_now();
    v->magic = SD_LIVE_MAGIC;       /* a reader takes nothing before this */
    g_live = v;                     /* last: the other thread writes only into a finished block */
}

/* Called for every event the rules were run against; `hit` = a rule matched, and one that may be
 * spoken of here (a private one leaves the line looking like any other program that started). */
void live_event(const SdEvent* e, int rules, int hit) {
    char who[SD_LIVE_NAMESZ], what[SD_LIVE_NAMESZ];
    const char* a = NULL;
    const char* b = NULL;
    long long now;
    int group;
    if (!g_live) return;
    group = sd_live_group(e->category);
    switch (group) {
        case SD_LG_PROCESS: a = sd_event_get(e, "Image");       b = sd_event_get(e, "ParentImage"); break;
        case SD_LG_TAMPER:  a = sd_event_get(e, "SourceImage"); b = sd_event_get(e, "TargetImage"); break;
        case SD_LG_LOAD:
            a = sd_event_get(e, "Image");                       /* a driver load has no program */
            if (a) b = sd_event_get(e, "ImageLoaded"); else a = sd_event_get(e, "ImageLoaded");
            break;
        default:            a = sd_event_get(e, "Image"); break;   /* not the file or the key it wrote: see the top */
    }
    sd_base_name(a, who, sizeof who);
    sd_base_name(b, what, sizeof what);
    now = sd_unix_now();
    EnterCriticalSection(&g_live_cs);
    g_live->rules = rules > 0 ? (unsigned int)rules : 0;
    sd_live_note(g_live, group, now);
    sd_live_feed(g_live, group, hit, who, what, now);
    LeaveCriticalSection(&g_live_cs);
}

/* ------------------------------ the reader ------------------------------ */

/* 1 = a monitoring process is there and `out` holds its counts as of now. */
int live_read(SdLive* out) {
    int i;
    if (!sd_shared_read(SD_LIVE_NAME, out, (unsigned)sizeof(SdLive))) return 0;
    for (i = 0; i < SD_LIVE_FEED; i++) {        /* whoever wrote it: the names end */
        out->feed[i].who[SD_LIVE_NAMESZ - 1] = 0;
        out->feed[i].what[SD_LIVE_NAMESZ - 1] = 0;
    }
    return out->magic == SD_LIVE_MAGIC && out->size == sizeof(SdLive);
}

/* ---- as a part (modules.c): the sensor's events are counted and shown; what a part of this
 * process found itself (a new device on the network) is not one of them ---- */
static void live_on_event(const SdEvent* e, const SdJudged* j) { if (!j->inside) live_event(e, j->rules, j->shown); }
const SdModule sd_mod_live = { "live", live_open, live_on_event };
