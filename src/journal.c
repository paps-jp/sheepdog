/* journal.c - what the sensor saw in the last days, kept on this PC.
 *
 * What for: a detection says "this program did this". What came before it, what the program
 * started next, whether the same file ran last Tuesday - none of that is a detection, and until
 * now none of it was kept anywhere. Here it is written down, on the PC itself, for a few days.
 * When the organisation's contact asks for it at the console (the minutes around a detection, or
 * "did a file of this name, or with this fingerprint, run on this PC"), the matching lines are
 * sent, and only those. Nothing of the record leaves the PC unasked.
 *
 * What is written: every start of a program (with the fingerprint of the program's file, SHA-256);
 * every event a rule matched; changes of the settings the sensor watches; files that can run
 * (programs, scripts) being made or renamed; and of the very frequent kinds - one program
 * reaching into another - each pair of programs once in ten minutes. It is the same information
 * the sensor has always looked at (README: what is collected); documents, mail and the screen
 * are not in it.
 *
 * How long: SD_JOURNAL_DAYS days, and never more than SD_JOURNAL_MAX_BYTES on the disk (on a PC
 * where a great many programs start, that is fewer days). The record is a row of files,
 * <data>\journal\<unix time of its first line>.jsonl, one event a line; the oldest file goes
 * first. Only SYSTEM and administrators can read the folder (it is inside data\).
 *
 * A line: {"u":<unix time>,"t":"<time of the event>","c":"<kind>","m":<rules matched>,
 *          "h":"<sha-256 of the program, or empty>","f":{"<field>":"<value>",...}}
 * Every line is whole JSON and at most SD_JOURNAL_LINE bytes: a long value is cut, never a line. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <bcrypt.h>
#include "sheepdog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <share.h>

#pragma comment(lib, "bcrypt.lib")

#ifndef SD_JOURNAL_SEG_BYTES
#define SD_JOURNAL_SEG_BYTES  (8u * 1024 * 1024)            /* one file of the record */
#endif
#ifndef SD_JOURNAL_MAX_BYTES
#define SD_JOURNAL_MAX_BYTES  (200ull * 1024 * 1024)        /* all of them together */
#endif
#define SD_JOURNAL_LINE       12288
#define SD_JOURNAL_SEGS       512
#define SD_JOURNAL_PAIR_SECS  600                           /* the frequent kinds: a pair of programs once in this time */
#define SD_JOURNAL_HASH_NOW   (16ull * 1024 * 1024)         /* a larger file is fingerprinted by the helper thread, not while the sensor waits */
#define SD_JOURNAL_HASH_MAX   (2048ull * 1024 * 1024)       /* ...and one larger than this not at all */
#define SD_JOURNAL_FLUSH_SECS 3

static CRITICAL_SECTION g_cs;           /* the file being written */
static CRITICAL_SECTION g_hcs;          /* the fingerprints */
static int g_on;
static wchar_t g_dir[MAX_PATH];
static FILE* g_f;
static unsigned long long g_seg_bytes;
static long long g_seg_start, g_flushed_at, g_tidied_at;
static char g_line[SD_JOURNAL_LINE + 8];

static const char* fv(const SdEvent* e, const char* name) {
    const char* v = sd_event_get(e, name);
    return v ? v : "";
}

/* ------------------------------ the files of the record ------------------------------ */

static void seg_path(long long start, wchar_t* out) {
    _snwprintf(out, MAX_PATH, L"%ls\\%lld.jsonl", g_dir, start);
    out[MAX_PATH - 1] = 0;
}

/* the files there are, oldest first; returns how many */
static int seg_list(long long* starts, unsigned long long* sizes, int max) {
    wchar_t find[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0, i;
    _snwprintf(find, MAX_PATH, L"%ls\\*.jsonl", g_dir);
    find[MAX_PATH - 1] = 0;
    h = FindFirstFileW(find, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        wchar_t* end = NULL;
        long long s = _wcstoi64(fd.cFileName, &end, 10);
        if (s <= 0 || !end || _wcsicmp(end, L".jsonl") != 0 || (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (n == max) break;
        for (i = n; i > 0 && starts[i - 1] > s; i--) { starts[i] = starts[i - 1]; sizes[i] = sizes[i - 1]; }
        starts[i] = s;
        sizes[i] = ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

/* Old files go: one whose every line is older than the days kept (the next file begins before
 * that time), and the oldest ones while all together are larger than allowed. Never the newest. */
static void jn_tidy(long long now) {
    static long long starts[SD_JOURNAL_SEGS];
    static unsigned long long sizes[SD_JOURNAL_SEGS];
    int n = seg_list(starts, sizes, SD_JOURNAL_SEGS), i, first = 0;
    unsigned long long total = 0;
    wchar_t p[MAX_PATH];
    for (i = 0; i < n; i++) total += sizes[i];
    while (first < n - 1 && (starts[first + 1] < now - (long long)SD_JOURNAL_DAYS * 86400 || total > SD_JOURNAL_MAX_BYTES)) {
        seg_path(starts[first], p);
        if (!DeleteFileW(p)) break;
        total -= sizes[first];
        first++;
    }
}

/* The file to write to: the newest while it has room, otherwise a new one. Called with g_cs held. */
static int seg_open(long long now) {
    static long long starts[SD_JOURNAL_SEGS];
    static unsigned long long sizes[SD_JOURNAL_SEGS];
    wchar_t p[MAX_PATH];
    int n;
    if (g_f) { fclose(g_f); g_f = NULL; }
    n = seg_list(starts, sizes, SD_JOURNAL_SEGS);
    if (n > 0 && sizes[n - 1] + SD_JOURNAL_LINE < SD_JOURNAL_SEG_BYTES) {
        g_seg_start = starts[n - 1];
        g_seg_bytes = sizes[n - 1];
    } else {
        g_seg_start = n > 0 && now <= starts[n - 1] ? starts[n - 1] + 1 : now;
        g_seg_bytes = 0;
    }
    seg_path(g_seg_start, p);
    g_f = _wfsopen(p, L"ab", _SH_DENYNO);
    if (!g_f) return 0;
    setvbuf(g_f, NULL, _IOFBF, 64 * 1024);
    jn_tidy(now);
    g_tidied_at = now;
    return 1;
}

/* ------------------------------ a line ------------------------------ */

typedef struct { char* b; int cap, len; } JnBuf;

static void jb_raw(JnBuf* j, const char* s) {
    while (*s && j->len < j->cap - 1) j->b[j->len++] = *s++;
    j->b[j->len] = 0;
}

/* a value as the inside of a JSON string: whole UTF-8 characters only, no control characters,
 * and it stops while `keep` bytes are still free (what must follow always fits) */
static void jb_text(JnBuf* j, const char* s, int keep) {
    const unsigned char* p = (const unsigned char*)(s ? s : "");
    while (*p) {
        unsigned c = *p;
        int n = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0, k;
        if (n == 0) { p++; continue; }
        for (k = 1; k < n; k++) if ((p[k] & 0xC0) != 0x80) break;
        if (k < n) { p++; continue; }
        if (j->len + 6 >= j->cap - keep) break;
        if (c == '"' || c == '\\') { j->b[j->len++] = '\\'; j->b[j->len++] = (char)c; }
        else if (c < 0x20 || c == 0x7f) j->b[j->len++] = ' ';
        else for (k = 0; k < n; k++) j->b[j->len++] = (char)p[k];
        p += n;
    }
    j->b[j->len] = 0;
}

static int jn_format(char* out, int cap, const SdEvent* e, int matched, long long now, const char* hex) {
    JnBuf j;
    char num[64];
    int i, first = 1;
    j.b = out; j.cap = cap; j.len = 0; out[0] = 0;
    snprintf(num, sizeof num, "{\"u\":%lld,\"t\":\"", now);
    jb_raw(&j, num);
    jb_text(&j, e->time, 512);
    jb_raw(&j, "\",\"c\":\"");
    jb_text(&j, e->category, 512);
    snprintf(num, sizeof num, "\",\"m\":%d,\"h\":\"", matched > 0 ? matched : 0);
    jb_raw(&j, num);
    jb_text(&j, hex, 512);
    jb_raw(&j, "\",\"f\":{");
    for (i = 0; i < e->field_count; i++) {
        if (j.cap - j.len < 400) break;                 /* no room for another name and a useful part of its value */
        if (!e->fields[i].value[0]) continue;
        jb_raw(&j, first ? "\"" : ",\"");
        jb_text(&j, e->fields[i].name, 200);
        jb_raw(&j, "\":\"");
        {   /* a place as Windows' kernel names it (\Device\HarddiskVolume3\...) is written as people know it (C:\...) */
            const char* v = e->fields[i].value;
            if (v[0] == '\\' && (strncmp(v, "\\??\\", 4) == 0 || _strnicmp(v, "\\Device\\", 8) == 0)) {
                static char dos[SD_MAX_VALUE];             /* with g_cs held */
                sd_dos_path(v, dos, sizeof dos);
                v = dos;
            }
            jb_text(&j, v, 16);
        }
        jb_raw(&j, "\"");
        first = 0;
    }
    jb_raw(&j, "}}");
    return j.len;
}

/* with g_cs held */
static void jn_write(const char* line, int len, long long now) {
    if (!g_f || g_seg_bytes + (unsigned)len + 1 > SD_JOURNAL_SEG_BYTES) {
        if (g_f && g_seg_bytes + (unsigned)len + 1 > SD_JOURNAL_SEG_BYTES) {
            /* this file is full: the next one begins now */
            static long long starts[SD_JOURNAL_SEGS];
            static unsigned long long sizes[SD_JOURNAL_SEGS];
            wchar_t p[MAX_PATH];
            int n;
            fclose(g_f); g_f = NULL;
            n = seg_list(starts, sizes, SD_JOURNAL_SEGS);
            g_seg_start = n > 0 && now <= starts[n - 1] ? starts[n - 1] + 1 : now;
            g_seg_bytes = 0;
            seg_path(g_seg_start, p);
            g_f = _wfsopen(p, L"ab", _SH_DENYNO);
            if (g_f) setvbuf(g_f, NULL, _IOFBF, 64 * 1024);
            jn_tidy(now);
            g_tidied_at = now;
        } else if (!seg_open(now)) return;
        if (!g_f) return;
    }
    fwrite(line, 1, (size_t)len, g_f);
    fputc('\n', g_f);
    g_seg_bytes += (unsigned)len + 1;
    if (now - g_flushed_at >= SD_JOURNAL_FLUSH_SECS) { fflush(g_f); g_flushed_at = now; }
    if (now - g_tidied_at >= 3600) { jn_tidy(now); g_tidied_at = now; }
}

/* ------------------------------ which events are written ------------------------------ */

/* a file Windows runs or reads as a program */
static int ext_runs(const char* path) {
    static const char* const ext[] = { "exe", "dll", "sys", "scr", "com", "pif", "cpl", "msi", "msp", "ps1", "psm1", "bat", "cmd",
                                       "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "jar", "iso", "img", "vhd", "vhdx", "xll", "ocx", NULL };
    const char* dot = strrchr(path, '.');
    int i;
    if (!dot || strchr(dot, '\\') || strchr(dot, '/')) return 0;
    for (i = 0; ext[i]; i++) if (_stricmp(dot + 1, ext[i]) == 0) return 1;
    return 0;
}

/* The very frequent kinds: this pair (who, to whom) at most once in SD_JOURNAL_PAIR_SECS. A table
 * of what was written last; two pairs landing on the same place only means one more line. */
static struct { unsigned h; long long at; } g_pair[1024];
static int pair_due(const char* kind, const char* a, const char* b, long long now) {
    unsigned h = 2166136261u, slot;
    const char* part[3];
    int i;
    part[0] = kind; part[1] = a; part[2] = b;
    for (i = 0; i < 3; i++) {
        const unsigned char* p = (const unsigned char*)part[i];
        for (; *p; p++) { unsigned c = *p >= 'A' && *p <= 'Z' ? *p + 32u : *p; h = (h ^ c) * 16777619u; }
        h = (h ^ 0x1f) * 16777619u;
    }
    if (!h) h = 1;
    slot = h % (sizeof g_pair / sizeof g_pair[0]);
    if (g_pair[slot].h == h && now - g_pair[slot].at < SD_JOURNAL_PAIR_SECS && now >= g_pair[slot].at) return 0;
    g_pair[slot].h = h; g_pair[slot].at = now;
    return 1;
}

static int jn_wants(const SdEvent* e, int matched, long long now) {
    const char* c = e->category;
    if (matched > 0) return 1;
    if (strcmp(c, "process_creation") == 0) return 1;
    if (strcmp(c, SD_SCRIPT_CATEGORY) == 0) return 0;   /* a script no rule matched leaves no trace */
    if (strcmp(c, "program_seen") == 0) return 0;       /* progseen.c hands every program over once: only what was found is worth a line */
    if (strcmp(c, "file_event") == 0) return ext_runs(fv(e, "TargetFilename"));
    if (strcmp(c, "process_access") == 0 || strcmp(c, "create_remote_thread") == 0)
        return pair_due(c, fv(e, "SourceImage"), fv(e, "TargetImage"), now);
    if (strcmp(c, "image_load") == 0) return pair_due(c, fv(e, "Image"), fv(e, "ImageLoaded"), now);
    return 1;
}

/* ------------------------------ the fingerprint of a program's file ------------------------------
 * SHA-256 of the file a program was started from: the one thing that says "the same file" on
 * every PC, whatever it is called there. Worked out once per file (remembered with the file's
 * size and time; a changed file is worked out again). */
typedef struct { char path[600]; unsigned long long size, mtime; char hex[65]; } JnHash;
static JnHash g_hash[256];
static int g_hash_next;
static wchar_t g_hq[16][MAX_PATH + 40];     /* large files, waiting for the helper thread */
static int g_hq_n;
static HANDLE g_hq_event;

static int jn_wide(const char* path, wchar_t* w, int cap) {
    /* a name as Windows' kernel gives it (\Device\HarddiskVolume3\...) opens through GLOBALROOT */
    if (_strnicmp(path, "\\Device\\", 8) == 0) {
        wcscpy(w, L"\\\\?\\GLOBALROOT");
        return MultiByteToWideChar(CP_UTF8, 0, path, -1, w + 14, cap - 14) > 0;
    }
    return MultiByteToWideChar(CP_UTF8, 0, path, -1, w, cap) > 0;
}

static int jn_file_id(const wchar_t* w, unsigned long long* size, unsigned long long* mtime) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(w, GetFileExInfoStandard, &a) || (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return 0;
    *size = ((unsigned long long)a.nFileSizeHigh << 32) | a.nFileSizeLow;
    *mtime = ((unsigned long long)a.ftLastWriteTime.dwHighDateTime << 32) | a.ftLastWriteTime.dwLowDateTime;
    return 1;
}

static int jn_sha256(const wchar_t* w, char hex[65]) {
    static const char H[] = "0123456789abcdef";
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    unsigned char digest[32], *buf;
    HANDLE f;
    DWORD got = 0;
    int ok = 0, i;
    hex[0] = 0;
    f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    buf = (unsigned char*)malloc(64 * 1024);
    if (!buf) { CloseHandle(f); return 0; }
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) goto done;
    if (BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) < 0) goto done;
    for (;;) {
        if (!ReadFile(f, buf, 64 * 1024, &got, NULL)) goto done;
        if (got == 0) break;
        if (BCryptHashData(h, buf, got, 0) < 0) goto done;
    }
    if (BCryptFinishHash(h, digest, sizeof digest, 0) < 0) goto done;
    for (i = 0; i < 32; i++) { hex[i * 2] = H[digest[i] >> 4]; hex[i * 2 + 1] = H[digest[i] & 15]; }
    hex[64] = 0;
    ok = 1;
done:
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    free(buf);
    CloseHandle(f);
    return ok;
}

/* with g_hcs held */
static JnHash* hash_find(const char* path) {
    int i;
    for (i = 0; i < (int)(sizeof g_hash / sizeof g_hash[0]); i++)
        if (g_hash[i].path[0] && _stricmp(g_hash[i].path, path) == 0) return &g_hash[i];
    return NULL;
}
static void hash_put(const char* path, unsigned long long size, unsigned long long mtime, const char* hex) {
    JnHash* k = hash_find(path);
    if (!k) { k = &g_hash[g_hash_next]; g_hash_next = (g_hash_next + 1) % (int)(sizeof g_hash / sizeof g_hash[0]); }
    sd_copy(k->path, sizeof k->path, path);
    k->size = size; k->mtime = mtime;
    sd_copy(k->hex, sizeof k->hex, hex);
}

/* The fingerprint of the file at `path`, "" when it is not known (the file is gone, cannot be
 * read, or is large and the helper thread has it now: then a line of its own follows). */
static void jn_hash_of(const char* path, char hex[65]) {
    wchar_t w[MAX_PATH + 40];
    unsigned long long size = 0, mtime = 0;
    JnHash* k;
    int i, queued = 0;
    hex[0] = 0;
    if (!path[0] || strlen(path) >= sizeof g_hash[0].path || !jn_wide(path, w, MAX_PATH + 40) || !jn_file_id(w, &size, &mtime)) return;
    EnterCriticalSection(&g_hcs);
    k = hash_find(path);
    if (k && k->size == size && k->mtime == mtime) { memcpy(hex, k->hex, 65); LeaveCriticalSection(&g_hcs); return; }
    LeaveCriticalSection(&g_hcs);
    if (size > SD_JOURNAL_HASH_MAX) return;
    if (size > SD_JOURNAL_HASH_NOW) {
        EnterCriticalSection(&g_hcs);
        for (i = 0; i < g_hq_n; i++) if (_wcsicmp(g_hq[i], w) == 0) queued = 1;
        if (!queued && g_hq_n < (int)(sizeof g_hq / sizeof g_hq[0])) wcscpy(g_hq[g_hq_n++], w);
        LeaveCriticalSection(&g_hcs);
        if (g_hq_event) SetEvent(g_hq_event);
        return;
    }
    if (!jn_sha256(w, hex)) return;
    EnterCriticalSection(&g_hcs);
    hash_put(path, size, mtime, hex);
    LeaveCriticalSection(&g_hcs);
}

/* the helper thread: the large files, one after the other; each gets a line of its own */
static DWORD WINAPI jn_hash_thread(LPVOID arg) {
    (void)arg;
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    for (;;) {
        wchar_t w[MAX_PATH + 40];
        char path[600], hex[65], num[32];
        unsigned long long size = 0, mtime = 0;
        const wchar_t* shown;
        SdEvent* e;
        int len;
        long long now;
        WaitForSingleObject(g_hq_event, INFINITE);
        for (;;) {
            EnterCriticalSection(&g_hcs);
            if (g_hq_n == 0) { LeaveCriticalSection(&g_hcs); break; }
            wcscpy(w, g_hq[0]);
            LeaveCriticalSection(&g_hcs);
            shown = wcsncmp(w, L"\\\\?\\GLOBALROOT", 14) == 0 ? w + 14 : w;
            if (WideCharToMultiByte(CP_UTF8, 0, shown, -1, path, sizeof path, NULL, NULL) && jn_file_id(w, &size, &mtime) && jn_sha256(w, hex)) {
                EnterCriticalSection(&g_hcs);
                hash_put(path, size, mtime, hex);
                LeaveCriticalSection(&g_hcs);
                e = (SdEvent*)calloc(1, sizeof *e);
                if (e) {
                    sd_copy(e->category, sizeof e->category, "file_hash");
                    sd_now_iso8601(e->time, sizeof e->time);
                    sd_copy(e->fields[0].name, SD_MAX_NAME, "Image"); sd_copy(e->fields[0].value, SD_MAX_VALUE, path);
                    snprintf(num, sizeof num, "%llu", size);
                    sd_copy(e->fields[1].name, SD_MAX_NAME, "Size"); sd_copy(e->fields[1].value, SD_MAX_VALUE, num);
                    e->field_count = 2;
                    now = sd_unix_now();
                    EnterCriticalSection(&g_cs);
                    len = jn_format(g_line, SD_JOURNAL_LINE, e, 0, now, hex);
                    jn_write(g_line, len, now);
                    LeaveCriticalSection(&g_cs);
                    free(e);
                }
            }
            EnterCriticalSection(&g_hcs);                    /* done with it, whatever came of it */
            if (g_hq_n > 0) { memmove(g_hq[0], g_hq[1], sizeof g_hq[0] * (size_t)(g_hq_n - 1)); g_hq_n--; }
            LeaveCriticalSection(&g_hcs);
        }
    }
}

/* ------------------------------ writing ------------------------------ */

/* The sensor's thread: one event, after the rules looked at it (matched = how many matched). */
void journal_event(const SdEvent* e, int matched) {
    char hex[65];
    long long now;
    int len;
    if (!g_on || !e) return;
    now = sd_unix_now();
    if (!jn_wants(e, matched, now)) return;
    hex[0] = 0;
    if (strcmp(e->category, "process_creation") == 0) {
        char dos[600];
        sd_dos_path(fv(e, "Image"), dos, sizeof dos);
        jn_hash_of(dos, hex);
    }
    EnterCriticalSection(&g_cs);
    len = jn_format(g_line, SD_JOURNAL_LINE, e, matched, now, hex);
    jn_write(g_line, len, now);
    LeaveCriticalSection(&g_cs);
}

static int jn_begin(const wchar_t* dir) {
    static int made;
    HANDLE t;
    if (!made) {
        InitializeCriticalSection(&g_cs);
        InitializeCriticalSection(&g_hcs);
        g_hq_event = CreateEventW(NULL, FALSE, FALSE, NULL);
        made = 1;
        if (g_hq_event) { t = CreateThread(NULL, 0, jn_hash_thread, NULL, 0, NULL); if (t) CloseHandle(t); }
    }
    EnterCriticalSection(&g_cs);
    if (g_f) { fclose(g_f); g_f = NULL; }
    wcsncpy(g_dir, dir, MAX_PATH - 1);
    g_dir[MAX_PATH - 1] = 0;
    CreateDirectoryW(g_dir, NULL);
    g_on = (GetFileAttributesW(g_dir) != INVALID_FILE_ATTRIBUTES);
    g_seg_bytes = 0; g_seg_start = 0; g_flushed_at = 0; g_tidied_at = 0;
    LeaveCriticalSection(&g_cs);
    return g_on;
}

/* The monitoring process: from now on what the sensor sees is written down. */
void journal_start(void) {
    static volatile LONG once;
    static long long starts[SD_JOURNAL_SEGS];
    static unsigned long long sizes[SD_JOURNAL_SEGS];
    char dir[MAX_PATH], *slash;
    wchar_t w[MAX_PATH];
    unsigned long long total = 0;
    int n, i;
    if (!g_spool_path[0]) return;
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    sd_copy(dir, sizeof dir, g_spool_path);
    slash = strrchr(dir, '\\');
    if (!slash || (int)(slash - dir) + 10 >= (int)sizeof dir) return;
    strcpy(slash + 1, "journal");
    if (!MultiByteToWideChar(CP_UTF8, 0, dir, -1, w, MAX_PATH) || !jn_begin(w)) { sd_log("journal: no record is kept (the folder could not be made)"); return; }
    jn_tidy(sd_unix_now());
    n = seg_list(starts, sizes, SD_JOURNAL_SEGS);
    for (i = 0; i < n; i++) total += sizes[i];
    sd_log("journal: what the sensor sees is kept on this PC for %d days (%d file(s), %llu KB so far)", SD_JOURNAL_DAYS, n, total / 1024);
}

/* ------------------------------ asking ------------------------------ */

/* `needle` inside `hay`, letters of either case alike; NULL = not there. Both are UTF-8: only the
 * letters A-Z are folded, everything else has to be the same bytes. */
static const char* ci_find(const char* hay, const char* needle) {
    size_t n = strlen(needle), i;
    if (!n) return hay;
    for (; *hay; hay++) {
        for (i = 0; i < n; i++) {
            unsigned char a = (unsigned char)hay[i], b = (unsigned char)needle[i];
            if (!a) return NULL;
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
            if (a != b) break;
        }
        if (i == n) return hay;
    }
    return NULL;
}

/* 1 = the words are in one of the line's values (the fingerprint, a field's value) - not merely
 * in the name of a field, which every line of that kind has. `needle` is in the form it has
 * inside the line (jn_needle). */
static int jn_line_has(const char* line, const char* needle) {
    const char* from = strstr(line, "\"h\":\"");
    const char* hit;
    size_t n = strlen(needle);
    if (!n) return 1;
    if (!from) return 0;
    for (hit = ci_find(from + 4, needle); hit; hit = ci_find(hit + 1, needle)) {
        const char* q = hit + n;
        while (*q && *q != '"') { if (*q == '\\' && q[1]) q++; q++; }     /* the end of the text it is in */
        if (*q == '"' && q[1] != ':') return 1;                            /* a value ends with ", or "} */
    }
    return 0;
}

/* the words as they stand inside a line: a backslash and a quote are written with a backslash */
static void jn_needle(const char* in, char* out, int outsz) {
    JnBuf j;
    j.b = out; j.cap = outsz; j.len = 0; out[0] = 0;
    jb_text(&j, in, 0);
}

/* What the record holds between `from` and `to` (unix times) that has `needle` in it ("" =
 * everything): a JSON array of the lines, oldest first; of more than max_events, or more than
 * max_bytes, the newest. free() it. NULL = no record is kept in this process. */
char* journal_query(long long from, long long to, const char* needle, int max_events, int max_bytes, SdJournalFound* info) {
    static long long starts[SD_JOURNAL_SEGS];
    static unsigned long long sizes[SD_JOURNAL_SEGS];
    char nd[512], *buf, *out, **keep;
    int n, i, kept, first, used = 2, o = 0;
    SdJournalFound none;
    if (!info) info = &none;
    memset(info, 0, sizeof *info);
    if (!g_on || max_events < 1 || max_bytes < 64) return NULL;
    if (max_events > 2000) max_events = 2000;
    jn_needle(needle ? needle : "", nd, sizeof nd);
    EnterCriticalSection(&g_cs);
    if (g_f) fflush(g_f);
    n = seg_list(starts, sizes, SD_JOURNAL_SEGS);
    LeaveCriticalSection(&g_cs);
    buf = (char*)malloc(SD_JOURNAL_LINE + 16);
    keep = (char**)calloc((size_t)max_events, sizeof(char*));
    if (!buf || !keep) { free(buf); free(keep); return NULL; }
    info->oldest = n > 0 ? starts[0] : 0;
    for (i = 0; i < n; i++) {
        wchar_t p[MAX_PATH];
        FILE* f;
        if (starts[i] > to) break;
        if (i + 1 < n && starts[i + 1] < from) continue;       /* every line of it is older */
        seg_path(starts[i], p);
        f = _wfsopen(p, L"rb", _SH_DENYNO);
        if (!f) continue;
        while (fgets(buf, SD_JOURNAL_LINE + 16, f)) {
            size_t len = strlen(buf);
            long long u;
            if (len == 0 || buf[len - 1] != '\n') {             /* longer than a line can be, or a line still being written */
                int c;
                while ((c = fgetc(f)) != EOF && c != '\n') { }
                continue;
            }
            buf[--len] = 0;
            if (len && buf[len - 1] == '\r') buf[--len] = 0;
            if (strncmp(buf, "{\"u\":", 5) != 0 || buf[len - 1] != '}') continue;
            u = _strtoi64(buf + 5, NULL, 10);
            if (u < from || u > to) continue;
            info->scanned++;
            if (!jn_line_has(buf, nd)) continue;
            free(keep[info->matched % max_events]);
            keep[info->matched % max_events] = _strdup(buf);
            info->matched++;
        }
        fclose(f);
    }
    free(buf);
    kept = info->matched < max_events ? info->matched : max_events;
    /* the newest that fit in max_bytes */
    for (i = 0; i < kept; i++) {
        const char* s = keep[(info->matched - 1 - i) % max_events];
        int need = s ? (int)strlen(s) + 1 : 0;
        if (!s || used + need > max_bytes) break;
        used += need;
    }
    info->sent = i;
    info->cut = info->sent < info->matched;
    out = (char*)malloc((size_t)used + 8);
    if (out) {
        first = info->matched - info->sent;
        out[o++] = '[';
        for (i = 0; i < info->sent; i++) {
            const char* s = keep[(first + i) % max_events];
            size_t len = strlen(s);
            if (i) out[o++] = ',';
            memcpy(out + o, s, len);
            o += (int)len;
        }
        out[o++] = ']';
        out[o] = 0;
    }
    for (i = 0; i < max_events; i++) free(keep[i]);
    free(keep);
    return out;
}

/* ---- as a part (modules.c) ---- */
/* "journal": the organisation's contact asks what the record of the last days (journal.c)
 * holds. args = "<from> <to> <words>": two unix times, and words that have to be in a line
 * (none = every line of that time). The lines go to the server as the data of this command,
 * and nothing else of the record does. What is said back in `detail` is read by the console
 * (server/app/routes/console.py, _result_note): keep the two in step. 0 = sent. */
#define JOURNAL_ANSWER_EVENTS 500
#define JOURNAL_ANSWER_BYTES  (400 * 1024)      /* the server's proxy takes 1 MB for this address */
static int journal_answer(const char* id, const char* args, char* detail, int dsz) {
    SdJournalFound f;
    char* end = NULL;
    char* found;
    char* body;
    long status = 0;
    size_t cap;
    int rc;
    long long from = _strtoi64(args, &end, 10), to;
    to = end ? _strtoi64(end, &end, 10) : 0;
    while (end && *end == ' ') end++;
    if (from <= 0 || to < from || !end) { snprintf(detail, dsz, "journal: bad request"); return -1; }
    found = journal_query(from, to, end, JOURNAL_ANSWER_EVENTS, JOURNAL_ANSWER_BYTES, &f);
    if (!found) { snprintf(detail, dsz, "journal: no record is kept on this PC"); return -1; }
    cap = strlen(found) + 200;
    body = (char*)malloc(cap);
    if (!body) { free(found); snprintf(detail, dsz, "journal: out of memory"); return -1; }
    snprintf(body, cap, "{\"oldest\":%lld,\"scanned\":%d,\"matched\":%d,\"events\":%s}", f.oldest, f.scanned, f.matched, found);
    free(found);
    rc = uploader_command_data(id, body, &status);
    free(body);
    if (rc != 0 || status != 200) { snprintf(detail, dsz, "journal: found %d, could not be sent (http %ld)", f.matched, status); return -1; }
    snprintf(detail, dsz, "journal: sent %d of %d (looked at %d, from %lld)", f.sent, f.matched, f.scanned, f.oldest);
    return 0;
}

static int cmd_journal(const char* id, const char* args, char* detail, int dsz) {
    int rc = journal_answer(id, args, detail, dsz);
    sd_log("remote command id=%s: %s", id, detail);
    return rc;
}

/* written down for the next days (on this PC only): what the sensor saw, and what a part of
 * this process found itself */
static void journal_on_event(const SdEvent* e, const SdJudged* j) { journal_event(e, j->matched); }

static const SdCommandKind JOURNAL_COMMANDS[] = { { "journal", cmd_journal, 0 }, { NULL, NULL, 0 } };
const SdModule sd_mod_journal = { "journal", journal_start, journal_on_event, NULL, NULL, JOURNAL_COMMANDS };
