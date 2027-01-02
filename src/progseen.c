/* progseen.c - every program of this PC, handed to the rules once with what its maker put into it.
 *
 * A rule on the name of a program's file is escaped by renaming the file. What stays is who signed
 * it, what it calls itself inside (company, product, description, the name it was built under),
 * and the name it starts by itself with. So, for every program that runs (the list apps.c keeps)
 * and every one that starts by itself (autoruns.c), those are handed to the rules, once, as an
 * event of the category program_seen:
 *
 *   Image      the program
 *   Where      running / run / once / startup / task / service
 *   Signer     who signed it: only a signature Windows accepts, never what the file says itself
 *   Names      what the file says of itself, with " | " between
 *   StartName  the name of the entry it starts from, "" when it was seen running
 *
 * A program without a signature Windows accepts that used the camera or the microphone, or captured
 * the screen (screens.c), in the last days (capuse.c) is handed to them once more, with Where = used and:
 *
 *   Signed     none / bad
 *   Used       camera / microphone / screen, with ", " between when there are more
 *   UsedAt     when it was last seen using it
 *   Starts     how it comes to run by itself, "" when nothing was found:
 *                itself    it starts by itself
 *                helper    a program that starts by itself, and has no signature either, started it
 *                command   what starts by itself is a command that names it, or a script beside it
 *
 * and the rules say which of them the administrators are to be told of: a product nobody knew comes
 * with a rules pack, not with a new agent. Windows' own programs are left out.
 *
 * It only looks. Nothing is stopped, removed or cut off. The rules for it are for the console only
 * ("private = yes"): nothing at this PC says that something was found. The log here gets counts,
 * never a name; the file below holds numbers, never a name.
 *
 * Told once: software that stays would be found again at every start of the PC. What was found
 * goes by its maker (a signed program) or by the company and product it names (another), so that
 * the five programs of one product are one finding; <data>\progseen.tsv remembers that for as long
 * as the software is there, and until SD_SW_FORGET_SECS after. It is kept for this registration
 * only: whoever the PC is registered with next is told anew. The programs that were not found are
 * judged again when the rules change, and after a restart.
 *
 * Not on a PC that is used without registering: there is no console to tell. After a later
 * registration the service starts anew, and looks then. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef SD_SW_TELL                  /* a test puts its own in */
#define SD_SW_TELL engine_inject
#define SD_SW_ROOM() (engine_waiting() < SW_QUEUE)
#endif
#ifndef SD_SW_NAMES
#define SD_SW_NAMES sd_file_names
#endif

#define SW_QUEUE        4               /* so many wait for the rules at a time: the others who hand events in need room too */
#define SW_FIRST_SECS   90              /* after the start: let the PC finish starting */
#define SW_LOOK_SECS    30              /* the programs that run */
#define SW_STARTS_SECS  (6 * 3600)      /* what starts by itself (its signatures take a while) */
#define SW_ITEMS          2048
#define SW_FOUND    256
#define SW_STARTS   400
#define SW_STARTS_AGAIN 600             /* a program used the camera or the microphone that had not before: what starts by itself is asked anew when it is older than this */
#define SD_SW_FORGET_SECS (30LL * 86400)
#define SW_TOUCH_SECS   86400           /* "still there" is written down this often */

typedef unsigned long long SwHash;

typedef struct {
    char image[SD_APP_PATHSZ];
    char where[16];
    char signer[SD_APP_ORGSZ];
    char names[2000];
    char start[420];
    char is_signed[8], starts[12], used[32], used_at[32];       /* only with where = "used" */
} SwItem;

enum { SW_WAITS, SW_ASKED, SW_DONE };
typedef struct {
    SwHash key;             /* this file, as it is now, seen in this way */
    SwHash group;           /* the product it belongs to */
    SwHash other;           /* where = "used": the product, as the other ways of being seen name it; 0 = none */
    SwHash event;           /* how the event about it is recognised when it comes back */
    int state;
    SwItem* item;           /* while it waits */
} SwSeen;

typedef struct { SwHash group; long long last, saved; } SwFound;

static SRWLOCK g_sw_lock = SRWLOCK_INIT;
static SwSeen  g_sw[SW_ITEMS];
static int     g_sw_n;
static SwFound g_found[SW_FOUND];
static int     g_found_n, g_found_dirty;
static SwHash  g_sw_tag;                /* the registration this is remembered for */
static char    g_sw_path[MAX_PATH];
static char    g_sw_rules[32];

typedef struct { char* program; char* command; char name[420]; int is_signed; } SwStart;     /* what starts by itself */
static SwStart g_starts[SW_STARTS];     /* the thread of this part alone */
static int     g_starts_n;

/* --------------------------- the pure part (tested) --------------------------- */

static SwHash sw_hash(SwHash h, const char* s) {
    if (!h) h = 1469598103934665603ULL;
    for (; s && *s; s++) h = (h ^ (unsigned char)(*s >= 'A' && *s <= 'Z' ? *s + 32 : *s)) * 1099511628211ULL;
    return (h ^ 0x1f) * 1099511628211ULL;
}

static int sw_found(SwHash group) {
    int i;
    for (i = 0; i < g_found_n; i++) if (g_found[i].group == group) return i;
    return -1;
}

static void sw_add_found(SwHash group, long long now) {
    int i = sw_found(group), k;
    if (i < 0) {
        if (g_found_n < SW_FOUND) i = g_found_n++;
        else for (i = 0, k = 1; k < SW_FOUND; k++) if (g_found[k].last < g_found[i].last) i = k;
        g_found[i].group = group;
    }
    g_found[i].last = now; g_found[i].saved = 0;
    g_found_dirty = 1;
}

static void sw_done(SwSeen* s) {
    free(s->item);
    s->item = NULL;
    s->state = SW_DONE;
}

/* what was not found is judged again; an answer that is still on its way is waited for */
static void sw_again(void) {
    int i, n = 0;
    for (i = 0; i < g_sw_n; i++) {
        if (g_sw[i].state == SW_ASKED) g_sw[n++] = g_sw[i];
        else free(g_sw[i].item);
    }
    g_sw_n = n;
}

/* 1 = this one is known here already (and what was found of it is still there) */
static int sw_known(SwHash key, long long now) {
    int i, f;
    for (i = 0; i < g_sw_n; i++) {
        if (g_sw[i].key != key) continue;
        f = sw_found(g_sw[i].group);
        if (f >= 0 && now > g_found[f].last) {
            g_found[f].last = now;
            if (now - g_found[f].saved >= SW_TOUCH_SECS) g_found_dirty = 1;
        }
        return 1;
    }
    return 0;
}

/* what the event about it is told by when it comes back */
static SwHash sw_event_id(const char* image, const char* start, const char* where) {
    return sw_hash(sw_hash(sw_hash(0, image), start), strcmp(where, "used") == 0 ? "used" : "");
}

/* A new one takes its place. `it` is this function's from now on. */
static void sw_put(SwItem* it, SwHash key, SwHash group, SwHash other, long long now) {
    SwSeen* s;
    int f;
    AcquireSRWLockExclusive(&g_sw_lock);
    if (g_sw_n >= SW_ITEMS) sw_again();
    if (g_sw_n >= SW_ITEMS) { ReleaseSRWLockExclusive(&g_sw_lock); free(it); return; }
    s = &g_sw[g_sw_n++];
    memset(s, 0, sizeof *s);
    s->item = it;
    s->key = key;
    s->group = group;
    s->other = other;
    s->event = sw_event_id(it->image, it->start, it->where);
    f = sw_found(group);
    if (f >= 0) {
        if (now > g_found[f].last) g_found[f].last = now;
        if (now - g_found[f].saved >= SW_TOUCH_SECS) g_found_dirty = 1;
        sw_done(s);
    }
    ReleaseSRWLockExclusive(&g_sw_lock);
}

static SwHash sw_group(const char* signer, const char* product, const char* path) {
    return signer[0]  ? sw_hash(sw_hash(0, "signer"), signer)
         : product[0] ? sw_hash(sw_hash(0, "product"), product)
                      : sw_hash(sw_hash(0, "place"), path);
}

/* One program was seen (one thread calls this). `size` and `mtime` are the file's: a file that
 * was replaced is another program, and so is one whose signature could not be read before. What it
 * says of itself is read only when it is new here, and without the lock: the sensor's thread
 * takes that one too, and is not to wait for a disk. */
static void sw_note(const char* path, const char* where, const char* start, int sig, int kind, const char* org,
                    unsigned long long size, unsigned long long mtime, long long now) {
    char num[64], names[1900], product[760];
    wchar_t w[SD_APP_PATHSZ];
    SwHash key, group;
    SwItem* it;
    int known;
    if (kind == SD_APPK_MS || kind == SD_APPK_WINDOWS || !path[0]) return;
    snprintf(num, sizeof num, "%llu:%llu:%d", size, mtime, sig);
    key = sw_hash(sw_hash(sw_hash(0, path), start), num);
    AcquireSRWLockExclusive(&g_sw_lock);
    known = sw_known(key, now);
    ReleaseSRWLockExclusive(&g_sw_lock);
    if (known) return;
    it = (SwItem*)calloc(1, sizeof *it);
    if (!it) return;
    names[0] = product[0] = 0;
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, w, SD_APP_PATHSZ)) SD_SW_NAMES(w, product, sizeof product, names, sizeof names);
    sd_copy(it->image, sizeof it->image, path);
    sd_copy(it->where, sizeof it->where, where);
    sd_clean_utf8(start, it->start, sizeof it->start);
    if (sig == SD_SIG_OK && kind != SD_APPK_STORE) sd_copy(it->signer, sizeof it->signer, org);
    /* (out of a Store package: what the package calls its maker is a name, not a signature in that name) */
    snprintf(it->names, sizeof it->names, "%s%s%s", names,
             sig == SD_SIG_OK && kind == SD_APPK_STORE && org[0] && names[0] ? " | " : "", sig == SD_SIG_OK && kind == SD_APPK_STORE ? org : "");
    group = sw_group(it->signer, product, path);
    sw_put(it, key, group, 0, now);
}

/* ---- a program that used the camera or the microphone: does it come to run by itself? ---- */

static const char* sw_find(const char* hay, const char* needle) {
    size_t n = strlen(needle);
    if (!n) return NULL;
    for (; *hay; hay++) if (_strnicmp(hay, needle, n) == 0) return hay;
    return NULL;
}

/* 1 = the command names the program at `path`, or a script in the folder it is in. A folder that
 * everything is put into says nothing: two files there have nothing to do with each other. */
static int sw_named_by(const char* command, const char* path) {
    static const char* const SHARED[] = { "downloads", "desktop", "documents", "temp", "tmp", "public", "windows", "system32", "syswow64" };
    static const char* const SCRIPT[] = { ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".ps1", ".wsf", ".hta" };
    char dir[SD_APP_PATHSZ];
    char* slash;
    const char* at;
    const char* leaf;
    int i;
    if (sw_find(command, path)) return 1;
    sd_copy(dir, sizeof dir, path);
    slash = strrchr(dir, '\\');
    if (!slash) return 0;
    *slash = 0;
    leaf = strrchr(dir, '\\');
    if (!leaf) return 0;                                        /* the root of a drive */
    for (i = 0; i < (int)(sizeof SHARED / sizeof SHARED[0]); i++) if (_stricmp(leaf + 1, SHARED[i]) == 0) return 0;
    slash[0] = '\\'; slash[1] = 0;
    for (at = command; (at = sw_find(at, dir)) != NULL; at++) {
        const char* p = at + strlen(dir);
        for (; *p && *p != '\\' && *p != '"'; p++) {            /* a file of that folder, not of one inside it */
            for (i = 0; i < (int)(sizeof SCRIPT / sizeof SCRIPT[0]); i++) {
                size_t n = strlen(SCRIPT[i]);
                if (_strnicmp(p, SCRIPT[i], n) == 0 && (!p[n] || p[n] == ' ' || p[n] == '"' || p[n] == '\'' || p[n] == ',')) return 1;
            }
        }
    }
    return 0;
}

/* How the program at `path` comes to run by itself: "itself" / "helper" / "command", "" = nothing
 * was found. by = the programs that were seen starting it. `name` gets the entry's name.
 * A helper counts only without a signature of its own: a browser or a shop for games that starts
 * with the PC starts whatever the person picks there. */
static const char* sw_starts(const char* path, const char* const* by, int nby, char* name, int namesz) {
    int i, k;
    name[0] = 0;
    for (i = 0; i < g_starts_n; i++) if (_stricmp(g_starts[i].program, path) == 0) { sd_copy(name, namesz, g_starts[i].name); return "itself"; }
    for (i = 0; i < g_starts_n; i++)
        for (k = 0; k < nby && !g_starts[i].is_signed; k++)
            if (_stricmp(g_starts[i].program, by[k]) == 0) { sd_copy(name, namesz, g_starts[i].name); return "helper"; }
    for (i = 0; i < g_starts_n; i++) if (sw_named_by(g_starts[i].command, path)) { sd_copy(name, namesz, g_starts[i].name); return "command"; }
    return "";
}

static void sw_starts_clear(void) {
    while (g_starts_n > 0) { g_starts_n--; free(g_starts[g_starts_n].program); free(g_starts[g_starts_n].command); }
}
static void sw_starts_add(const char* program, const char* command, const char* name, int sig) {
    SwStart* s = &g_starts[g_starts_n];
    if (g_starts_n >= SW_STARTS) return;
    s->program = _strdup(program); s->command = _strdup(command);
    if (!s->program || !s->command) { free(s->program); free(s->command); return; }
    sd_copy(s->name, sizeof s->name, name);
    s->is_signed = sig == SD_SIG_OK;
    g_starts_n++;
}

/* The program at `path` (sig: none, or one Windows does not accept) used SD_USED_* , last at `at`. */
static void sw_note_used(const char* path, int sig, int used, long long at, const char* const* by, int nby,
                         unsigned long long size, unsigned long long mtime, long long now) {
    char num[80], name[420], product[760];
    const char* starts = sw_starts(path, by, nby, name, sizeof name);
    wchar_t w[SD_APP_PATHSZ];
    SwItem* it;
    SwHash key;
    int known;
    snprintf(num, sizeof num, "%llu:%llu:%d:%d", size, mtime, sig, used);
    key = sw_hash(sw_hash(sw_hash(sw_hash(0, "used"), path), num), starts);
    AcquireSRWLockExclusive(&g_sw_lock);
    known = sw_known(key, now);
    ReleaseSRWLockExclusive(&g_sw_lock);
    if (known) return;
    it = (SwItem*)calloc(1, sizeof *it);
    if (!it) return;
    product[0] = 0;
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, w, SD_APP_PATHSZ)) SD_SW_NAMES(w, product, sizeof product, it->names, sizeof it->names);
    sd_copy(it->image, sizeof it->image, path);
    sd_copy(it->where, sizeof it->where, "used");
    sd_clean_utf8(name, it->start, sizeof it->start);
    sd_copy(it->is_signed, sizeof it->is_signed, sig == SD_SIG_BAD ? "bad" : "none");
    sd_copy(it->starts, sizeof it->starts, starts);
    snprintf(it->used, sizeof it->used, "%s%s%s%s%s", used & SD_USED_CAMERA ? "camera" : "",
             (used & SD_USED_CAMERA) && (used & SD_USED_MIC) ? ", " : "", used & SD_USED_MIC ? "microphone" : "",
             (used & (SD_USED_CAMERA | SD_USED_MIC)) && (used & SD_USED_SCREEN) ? ", " : "", used & SD_USED_SCREEN ? "screen" : "");
    {
        time_t t = (time_t)at;
        struct tm g;
        if (gmtime_s(&g, &t) == 0) strftime(it->used_at, sizeof it->used_at, "%Y-%m-%dT%H:%M:%SZ", &g);
    }
    sw_put(it, key, sw_hash(sw_hash(0, "used"), path), sw_group("", product, path), now);
}

static void sw_field(SdEvent* e, const char* name, const char* value) {
    if (e->field_count >= SD_MAX_FIELDS || !value[0]) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, value);
    e->field_count++;
}

static int sw_tell(const SwItem* it) {
    SdEvent* e = (SdEvent*)calloc(1, sizeof *e);
    int ok;
    if (!e) return 0;
    sd_copy(e->category, sizeof e->category, "program_seen");
    sd_computer_name(e->host, sizeof e->host);
    sd_now_iso8601(e->time, sizeof e->time);
    sw_field(e, "Image", it->image);
    sw_field(e, "Where", it->where);
    sw_field(e, "Signer", it->signer);
    sw_field(e, "Names", it->names);
    sw_field(e, "StartName", it->start);
    sw_field(e, "Signed", it->is_signed);
    sw_field(e, "Used", it->used);
    sw_field(e, "UsedAt", it->used_at);
    sw_field(e, "Starts", it->starts);
    ok = SD_SW_TELL(e);
    free(e);
    return ok;
}

/* Hand on what waits. Of one product one at a time: when the first is found, the others of it
 * are not told at all. Returns how many still wait. */
static int sw_pass(void) {
    int i, k, waits = 0;
    for (i = 0; i < g_sw_n; i++) {
        SwSeen* s = &g_sw[i];
        if (s->state != SW_WAITS) continue;
        if (sw_found(s->group) >= 0 || (s->other && sw_found(s->other) >= 0)) { sw_done(s); continue; }    /* (known as what it is: that says more) */
        for (k = 0; k < g_sw_n; k++) if ((g_sw[k].state == SW_ASKED && g_sw[k].group == s->group)
                                    || (s->other && g_sw[k].state != SW_DONE && g_sw[k].group == s->other)) break;
        if (k < g_sw_n || !SD_SW_ROOM() || !sw_tell(s->item)) { waits++; continue; }
        s->state = SW_ASKED;
    }
    return waits;
}

/* the rules have spoken (the sensor's thread) */
static void sw_judged(const SdEvent* e, int matched, long long now) {
    const char* image = sd_event_get(e, "Image");
    const char* start = sd_event_get(e, "StartName");
    const char* where = sd_event_get(e, "Where");
    SwHash h = sw_event_id(image ? image : "", start ? start : "", where ? where : "");
    int i;
    for (i = 0; i < g_sw_n; i++) {
        if (g_sw[i].state != SW_ASKED || g_sw[i].event != h) continue;
        if (matched) sw_add_found(g_sw[i].group, now);
        sw_done(&g_sw[i]);
        return;
    }
}

/* ------------------------------ what is remembered ------------------------------ */

static void sw_load(const char* path, SwHash tag, long long now) {
    FILE* f = fopen(path, "rb");
    char line[120];
    SwHash h;
    long long t;
    g_found_n = 0; g_found_dirty = 0; g_sw_tag = tag;
    sd_copy(g_sw_path, sizeof g_sw_path, path);
    if (!f) return;
    if (fgets(line, sizeof line, f) && sscanf(line, "for\t%llx", &h) == 1 && h == tag) {
        while (g_found_n < SW_FOUND && fgets(line, sizeof line, f)) {
            if (sscanf(line, "%llx\t%lld", &h, &t) != 2 || now - t > SD_SW_FORGET_SECS) continue;
            g_found[g_found_n].group = h;
            g_found[g_found_n].last = g_found[g_found_n].saved = t > now ? now : t;
            g_found_n++;
        }
    }
    fclose(f);
}

static int sw_save(long long now) {
    char tmp[MAX_PATH + 8];
    FILE* f;
    int i, n = 0, ok;
    for (i = 0; i < g_found_n; i++) if (now - g_found[i].last <= SD_SW_FORGET_SECS) g_found[n++] = g_found[i];
    g_found_n = n;
    if (!g_sw_path[0]) return 0;
    snprintf(tmp, sizeof tmp, "%s.tmp", g_sw_path);
    f = fopen(tmp, "wb");
    if (!f) return 0;
    fprintf(f, "for\t%016llx\n", g_sw_tag);
    for (i = 0; i < g_found_n; i++) fprintf(f, "%016llx\t%lld\n", g_found[i].group, g_found[i].last);
    ok = !ferror(f);
    if (fclose(f) != 0) ok = 0;
    if (!ok || !MoveFileExA(tmp, g_sw_path, MOVEFILE_REPLACE_EXISTING)) { DeleteFileA(tmp); return 0; }
    for (i = 0; i < g_found_n; i++) g_found[i].saved = g_found[i].last;
    g_found_dirty = 0;
    return 1;
}

/* ------------------------------ looking ------------------------------ */

/* A file on one of this PC's own drives: nobody goes to another computer in this service's name. */
static int sw_stat(const char* path, unsigned long long* size, unsigned long long* mtime) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    wchar_t w[SD_APP_PATHSZ], root[4];
    UINT t;
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, w, SD_APP_PATHSZ) || w[1] != L':' || w[2] != L'\\') return 0;
    root[0] = w[0]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
    t = GetDriveTypeW(root);
    if (t != DRIVE_FIXED && t != DRIVE_REMOVABLE && t != DRIVE_RAMDISK) return 0;
    if (!GetFileAttributesExW(w, GetFileExInfoStandard, &fa) || (fa.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return 0;
    *size = ((unsigned long long)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
    *mtime = ((unsigned long long)fa.ftLastWriteTime.dwHighDateTime << 32) | fa.ftLastWriteTime.dwLowDateTime;
    return 1;
}

static void sw_see(const char* path, const char* where, const char* start, int sig, int kind, const char* org) {
    unsigned long long size = 0, mtime = 0;
    if (kind == SD_APPK_MS || kind == SD_APPK_WINDOWS || !sw_stat(path, &size, &mtime)) return;
    sw_note(path, where, start, sig, kind, org, size, mtime, sd_unix_now());
}

static void sw_start_item(const SdStartItem* it, void* arg) {
    (void)arg;
    if (it->enabled) sw_starts_add(it->program, it->command, it->name, it->sig);
    sw_see(it->program, it->kind, it->name, it->sig, it->org_kind, it->org);
}

/* The programs of the list without a signature that used the camera or the microphone. Returns
 * what tells this set from another; tell = 0 only does that. */
static SwHash sw_used(const SdApps* a, long long now, int tell) {
    SwHash set = 0;
    unsigned int i;
    for (i = 0; i < a->n && i < SD_APPS_MAX; i++) {
        const SdApp* p = &a->app[i];
        const char* by[SD_APP_BY];
        unsigned long long size = 0, mtime = 0;
        long long at = 0;
        int used, j, n = 0;
        if (p->sig != SD_SIG_NONE && p->sig != SD_SIG_BAD) continue;
        used = capuse_of(p->path, now, &at);
        if (!used) continue;
        set += sw_hash((SwHash)used, p->path);
        if (!tell || !sw_stat(p->path, &size, &mtime)) continue;
        for (j = 0; j < SD_APP_BY; j++) if (p->by[j] && p->by[j] <= a->n && p->by[j] <= SD_APPS_MAX) by[n++] = a->app[p->by[j] - 1].path;
        sw_note_used(p->path, p->sig, used, at, by, n, size, mtime, now);
    }
    return set;
}

static DWORD WINAPI sw_thread(LPVOID arg) {
    SdApps* a = (SdApps*)calloc(1, sizeof *a);
    ULONGLONG looked = 0, starts = 0;
    SwHash used = 0;
    unsigned int i;
    int before = -1;
    (void)arg;
    if (!a) return 0;
    Sleep(SW_FIRST_SECS * 1000);
    for (;; Sleep(1000)) {
        ULONGLONG t = GetTickCount64();
        int n, waits, listed = 0;
        if (strcmp(g_sw_rules, g_rules_version) != 0) {     /* newer rules may know one that is here already */
            AcquireSRWLockExclusive(&g_sw_lock);
            sw_again();
            ReleaseSRWLockExclusive(&g_sw_lock);
            sd_copy(g_sw_rules, sizeof g_sw_rules, g_rules_version);
            looked = starts = 0;
        }
        if (!looked || t - looked >= SW_LOOK_SECS * 1000ULL) {
            looked = t;
            listed = apps_read(a);
            if (listed) for (i = 0; i < a->n && i < SD_APPS_MAX; i++)
                if (a->app[i].n) sw_see(a->app[i].path, "running", "", a->app[i].sig, a->app[i].kind, a->app[i].org);
        }
        if (!starts || t - starts >= SW_STARTS_SECS * 1000ULL) {
            starts = t;
            sw_starts_clear();
            autoruns_each(sw_start_item, NULL);
        }
        if (listed) {
            SwHash set = sw_used(a, sd_unix_now(), 0);
            if (set != used && t - starts >= SW_STARTS_AGAIN * 1000ULL) {   /* it may have been put there since */
                starts = t;
                sw_starts_clear();
                autoruns_each(sw_start_item, NULL);
            }
            used = set;
            sw_used(a, sd_unix_now(), 1);
        }
        AcquireSRWLockExclusive(&g_sw_lock);
        waits = sw_pass();
        if (g_found_dirty) sw_save(sd_unix_now());
        n = g_sw_n;
        ReleaseSRWLockExclusive(&g_sw_lock);
        if (!waits && n != before) {
            if (before < 0) sd_log("progseen: %d programs were looked at", n);
            before = n;
        }
    }
}

static void seen_start(void) {
    static volatile LONG once;
    char server[512], key[256], path[MAX_PATH];
    char* slash;
    HANDLE t;
    if (!g_spool_path[0]) return;               /* the monitoring process only */
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    if (state_load(server, sizeof server, key, sizeof key) != 0 || sd_key_is_local(key)) {
        sd_log("progseen: not looking (this PC is not registered: there is no console to tell)");
        return;
    }
    sd_copy(path, sizeof path, g_spool_path);
    slash = strrchr(path, '\\');
    if (!slash) return;
    snprintf(slash, sizeof path - (size_t)(slash - path), "\\progseen.tsv");
    sw_load(path, sw_hash(sw_hash(0, server), key), sd_unix_now());
    SecureZeroMemory(key, sizeof key);
    t = CreateThread(NULL, 0, sw_thread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

static void seen_on_event(const SdEvent* e, const SdJudged* j) {
    if (!j->inside || strcmp(e->category, "program_seen") != 0) return;
    AcquireSRWLockExclusive(&g_sw_lock);
    sw_judged(e, j->matched, sd_unix_now());
    ReleaseSRWLockExclusive(&g_sw_lock);
}

const SdModule sd_mod_progseen = { "progseen", seen_start, seen_on_event };
