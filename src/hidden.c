/* hidden.c - text that is there but cannot be seen.
 *
 * Some characters of Unicode draw nothing: the ones that choose a variant of the character before
 * them, tags, fillers, joiners, marks of direction. A row of them can stand for any bytes at all
 * (one of 256 "variation selectors" for each byte), so a whole program fits between two quotes that
 * look empty in every editor and in every review; a short piece of code that can be seen turns it
 * back and runs it. That is how GlassWorm and its kin travel in extensions of editors, in packages
 * and in repositories (MITRE ATT&CK T1027.018).
 *
 * In ordinary text these characters stand alone or by twos and threes: after an emoji, between the
 * letters of some scripts; the flag of England is seven. Nothing ordinary has SD_HID_RUN of them in
 * a row. That is what is looked for, never what they say:
 *
 *   commands   the rules are also asked about a command with these characters taken out (detect.c):
 *              one put into the middle of a word does not hide the word
 *   files      a file of a kind that is run or read by what runs (HT_EXT) and that was just written
 *              is read once, when it has been left alone for a moment. A folder that was given its
 *              final name (how editors put an extension in place) is gone through for such files.
 *              What is found is handed to the rules as an event of the category hidden_text:
 *
 *                Image, ProcessId   who wrote the file
 *                TargetFilename     the file
 *                Hidden             long    a row of SD_HID_RUN or more
 *                                   many    no such row, but SD_HID_MANY or more in all
 *                HiddenRun          the longest row; HiddenChars: how many in all
 *                HiddenKind         which kinds, in words
 *                RunsText           yes / no: the file also holds a word that runs text as a program
 *
 * Nothing is stopped or changed, and nothing of what a file says is kept or sent. The log gets
 * counts, never a name. What is not seen: a file that was here before, one written on another PC's
 * disk, one changed without being written anew, and text hidden in another way. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <stdlib.h>
#include <string.h>

#ifndef SD_HT_TELL                  /* a test puts its own in */
#define SD_HT_TELL engine_inject
#define SD_HT_ROOM() (engine_waiting() < HT_WAITING)
#endif
#define HT_WAITING    4                     /* so many wait for the rules at a time: others hand events in too */
#define HT_QUEUE      20000                 /* files waiting to be read: putting a large package in place writes thousands */
#ifndef HT_SETTLE_MS
#define HT_SETTLE_MS  2000                  /* a file is made first and filled afterwards */
#endif
#define HT_TRIES      8                     /* still being written: looked at again after 2, 4, 8 ... 60 s */
#define HT_MAX_BYTES  (16u * 1024 * 1024)   /* of a longer file, its first part */
#define HT_WALK       20000                 /* files looked at in one folder that was renamed */
#define HT_DEPTH      24
#define HT_FRESH_SECS 3600                  /* ...of these, the ones made in the last hour */
#define HT_TOLD       256
#define HT_PATHSZ     1600                  /* packages inside packages have long places (the sensor hands over 511 letters) */
#define HT_LATER      256
#ifndef HT_ROOM_SECS
#define HT_ROOM_SECS  120                   /* waited at most for the rules to take what was found */
#endif
#define HT_SAY_MS     (6 * 3600 * 1000ULL)  /* the counts are written into the log this often */

/* --------------------------- the pure part (tested) --------------------------- */

/* The bytes of the character at `p` if it is one that cannot be seen (UTF-8), or 0; its kind. */
static int hid_char(const unsigned char* p, const unsigned char* end, unsigned* kind) {
    size_t n = (size_t)(end - p);
    if (n >= 2 && p[0] == 0xC2 && p[1] == 0xAD) { *kind = SD_HID_JOIN; return 2; }                              /* 00AD */
    if (n >= 3) {
        if (p[0] == 0xE2) {
            if (p[1] == 0x80 && p[2] >= 0x8B && p[2] <= 0x8F) { *kind = SD_HID_JOIN; return 3; }                /* 200B-200F */
            if (p[1] == 0x80 && p[2] >= 0xAA && p[2] <= 0xAE) { *kind = SD_HID_TURN; return 3; }                /* 202A-202E */
            if (p[1] == 0x81 && p[2] >= 0xA0 && p[2] <= 0xA4) { *kind = SD_HID_JOIN; return 3; }                /* 2060-2064 */
            if (p[1] == 0x81 && p[2] >= 0xA6 && p[2] <= 0xA9) { *kind = SD_HID_TURN; return 3; }                /* 2066-2069 */
        } else if (p[0] == 0xEF) {
            if (p[1] == 0xB8 && p[2] >= 0x80 && p[2] <= 0x8F) { *kind = SD_HID_VARIANT; return 3; }             /* FE00-FE0F */
            if (p[1] == 0xBB && p[2] == 0xBF) { *kind = SD_HID_JOIN; return 3; }                                /* FEFF */
            if (p[1] == 0xBE && p[2] == 0xA0) { *kind = SD_HID_FILL; return 3; }                                /* FFA0 */
        } else if (p[0] == 0xE1) {
            if (p[1] == 0x85 && (p[2] == 0x9F || p[2] == 0xA0)) { *kind = SD_HID_FILL; return 3; }              /* 115F 1160 */
            if (p[1] == 0xA0 && p[2] == 0x8E) { *kind = SD_HID_JOIN; return 3; }                                /* 180E */
        } else if (p[0] == 0xE3) {
            if (p[1] == 0x85 && p[2] == 0xA4) { *kind = SD_HID_FILL; return 3; }                                /* 3164 */
        }
    }
    if (n >= 4 && p[0] == 0xF3 && p[1] == 0xA0) {
        if ((p[2] == 0x80 || p[2] == 0x81) && p[3] >= 0x80 && p[3] <= 0xBF) { *kind = SD_HID_TAG; return 4; }   /* E0000-E007F */
        if (((p[2] >= 0x84 && p[2] <= 0x86) && p[3] >= 0x80 && p[3] <= 0xBF) || (p[2] == 0x87 && p[3] >= 0x80 && p[3] <= 0xAF)) {
            *kind = SD_HID_VARIANT; return 4;                                                                   /* E0100-E01EF */
        }
    }
    return 0;
}

/* How many there are, and the longest row of them. A mark of the encoding at the very start is not one. */
void sd_hidden_in(const char* text, size_t len, SdHidden* h) {
    const unsigned char* p = (const unsigned char*)text;
    const unsigned char* end = p + len;
    unsigned row = 0;
    memset(h, 0, sizeof *h);
    if (len >= 3 && memcmp(p, "\xEF\xBB\xBF", 3) == 0) p += 3;
    while (p < end) {
        unsigned kind = 0;
        int n;
        if (*p < 0xC2) { p++; row = 0; continue; }
        n = hid_char(p, end, &kind);
        if (!n) {
            p++;
            while (p < end && (*p & 0xC0) == 0x80) p++;     /* the rest of a character that is seen */
            row = 0;
            continue;
        }
        p += n;
        row++;
        h->all++;
        h->kinds |= kind;
        if (row > h->row) h->row = row;
    }
}

const char* sd_hidden_word(const SdHidden* h) {
    return h->row >= SD_HID_RUN ? "long" : h->all >= SD_HID_MANY ? "many" : "";
}

/* `in` without them. 1 = there were some; 0 = none, and `out` is not to be used. */
int sd_hidden_strip(const char* in, char* out, size_t outsz) {
    const unsigned char* p = (const unsigned char*)in;
    const unsigned char* end = p + strlen(in);
    size_t o = 0;
    int some = 0;
    while (p < end && o + 1 < outsz) {
        unsigned kind;
        int n = *p < 0xC2 ? 0 : hid_char(p, end, &kind);
        if (n) { p += n; some = 1; }
        else out[o++] = (char)*p++;
    }
    out[o] = 0;
    return some;
}

/* PowerShell takes the longer dashes (U+2013, U+2014, U+2015) for "-": with one of them a command
 * says the same and is written otherwise. In place. 1 = there were some. */
int sd_dash_plain(char* text) {
    const unsigned char* p = (const unsigned char*)text;
    char* o = text;
    int some = 0;
    while (*p) {
        if (p[0] == 0xE2 && p[1] == 0x80 && p[2] >= 0x93 && p[2] <= 0x95) { *o++ = '-'; p += 3; some = 1; }
        else *o++ = (char)*p++;
    }
    *o = 0;
    return some;
}

static void ht_kinds(unsigned kinds, char* out, int outsz) {
    static const struct { unsigned bit; const char* name; } K[] = {
        { SD_HID_VARIANT, "variation selectors" }, { SD_HID_TAG, "tags" }, { SD_HID_FILL, "fillers" },
        { SD_HID_JOIN, "zero-width" }, { SD_HID_TURN, "direction marks" } };
    int i, n = 0;
    out[0] = 0;
    for (i = 0; i < (int)(sizeof K / sizeof K[0]); i++)
        if ((kinds & K[i].bit) && n < outsz) n += snprintf(out + n, (size_t)(outsz - n), "%s%s", n ? ", " : "", K[i].name);
}

static int ht_letter(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }

/* Does it hold a word that runs text as a program? Asked only of a file that has something hidden. */
static int ht_runs_text(const char* text, size_t len) {
    /* any case: 1 = whichever. Function is told from the word every script is full of by its capital and its bracket */
    static const struct { const char* w; int any; } W[] = {
        { "eval", 0 }, { "Function(", 0 }, { "runInThisContext", 0 }, { "runInNewContext", 0 }, { "runInContext", 0 }, { "_compile", 0 },
        { "exec", 0 }, { "execSync", 0 }, { "iex", 1 }, { "Invoke-Expression", 1 }, { "ScriptBlock", 1 }, { "Execute", 0 }, { "ExecuteGlobal", 1 } };
    size_t i;
    int k;
    for (i = 0; i < len; i++) {
        if (i && ht_letter((unsigned char)text[i - 1]) && ht_letter((unsigned char)text[i])) continue;       /* (the start of a word) */
        for (k = 0; k < (int)(sizeof W / sizeof W[0]); k++) {
            size_t n = strlen(W[k].w);
            if (n > len - i || (W[k].any ? _strnicmp(text + i, W[k].w, n) : strncmp(text + i, W[k].w, n)) != 0) continue;
            if (strcmp(W[k].w, "exec") == 0 && i && text[i - 1] == '.') continue;       /* (a pattern's: every script has it) */
            if (W[k].w[n - 1] == '(' || i + n == len || !ht_letter((unsigned char)text[i + n])) return 1;
        }
    }
    return 0;
}

/* a file that is run, or that is read by what runs */
static int ht_wanted(const char* path) {
    static const char* const EXT[] = { "js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx", "vue", "svelte", "json", "html", "htm", "hta",
                                       "py", "pyw", "ps1", "psm1", "psd1", "vbs", "wsf", "bat", "cmd", "sh", "php", "rb", "lua", NULL };
    const char* dot = strrchr(path, '.');
    int i;
    if (!dot || strchr(dot, '\\') || strchr(dot, '/')) return 0;
    for (i = 0; EXT[i]; i++) if (_stricmp(dot + 1, EXT[i]) == 0) return 1;
    return 0;
}

/* The text of a file as UTF-8: Windows' own tools also write scripts in UTF-16. Takes `buf` over. */
static char* ht_utf8(char* buf, size_t* len) {
    size_t i, n = *len;
    char* out;
    int got;
    if (n < 4 || !((unsigned char)buf[0] == 0xFF && (unsigned char)buf[1] == 0xFE) && !((unsigned char)buf[0] == 0xFE && (unsigned char)buf[1] == 0xFF)) return buf;
    if ((unsigned char)buf[0] == 0xFE) for (i = 0; i + 1 < n; i += 2) { char c = buf[i]; buf[i] = buf[i + 1]; buf[i + 1] = c; }
    out = (char*)malloc(n / 2 * 3 + 1);
    got = out ? WideCharToMultiByte(CP_UTF8, 0, (const wchar_t*)(void*)(buf + 2), (int)((n - 2) / 2), out, (int)(n / 2 * 3), NULL, NULL) : 0;
    free(buf);
    if (got <= 0) { free(out); return NULL; }
    *len = (size_t)got;
    return out;
}

/* ------------------------------- the files that wait ------------------------------- */

typedef unsigned long long HtHash;
typedef struct { char* path; char* image; char pid[16]; ULONGLONG due; unsigned char tries, folder; } HtItem;

static SRWLOCK g_ht_lock = SRWLOCK_INIT;
static HtItem  g_ht[HT_QUEUE];              /* a ring: what comes in later is due later */
static int     g_ht_at, g_ht_n;
static HtHash  g_ht_waits[8192];            /* the paths in it, as far as they fit: one file is made, renamed and written over in a moment */
static unsigned long g_ht_lost;
static volatile LONG g_ht_on;

/* the worker's own */
static HtItem  g_later[HT_LATER];           /* still being written when they were looked at */
static HtHash  g_told[HT_TOLD];             /* this file, as it is, was told of */
static int     g_told_at;
static unsigned long g_read, g_found;

static HtHash ht_hash(const char* s, HtHash more) {
    HtHash h = 1469598103934665603ULL ^ more;
    for (; *s; s++) h = (h ^ (unsigned char)(*s >= 'A' && *s <= 'Z' ? *s + 32 : *s)) * 1099511628211ULL;
    return h ? h : 1;
}

static void ht_lost(void) { AcquireSRWLockExclusive(&g_ht_lock); g_ht_lost++; ReleaseSRWLockExclusive(&g_ht_lock); }
static void ht_drop(HtItem* it) { free(it->path); free(it->image); memset(it, 0, sizeof *it); }

/* 1 = it waits (or did already); 0 = no room */
static int ht_put(const char* path, const char* image, const char* pid, int folder, ULONGLONG now) {
    HtHash h = ht_hash(path, (HtHash)folder);
    int ok = 1;
    AcquireSRWLockExclusive(&g_ht_lock);
    if (g_ht_waits[h % 8192] != h) {
        HtItem it;
        memset(&it, 0, sizeof it);
        it.path = g_ht_n < HT_QUEUE ? _strdup(path) : NULL;
        it.image = it.path ? _strdup(image ? image : "") : NULL;
        if (!it.image) { ht_drop(&it); g_ht_lost++; ok = 0; }
        else {
            sd_copy(it.pid, sizeof it.pid, pid ? pid : "");
            it.folder = (unsigned char)folder;
            it.due = now + HT_SETTLE_MS;
            g_ht[(g_ht_at + g_ht_n) % HT_QUEUE] = it;
            g_ht_n++;
            g_ht_waits[h % 8192] = h;
        }
    }
    ReleaseSRWLockExclusive(&g_ht_lock);
    return ok;
}

/* the next one whose time has come */
static int ht_take(HtItem* out, ULONGLONG now) {
    int i, got = 0;
    for (i = 0; i < HT_LATER; i++)
        if (g_later[i].path && g_later[i].due <= now) { *out = g_later[i]; memset(&g_later[i], 0, sizeof g_later[i]); return 1; }
    AcquireSRWLockExclusive(&g_ht_lock);
    if (g_ht_n && g_ht[g_ht_at].due <= now) {
        HtHash h;
        *out = g_ht[g_ht_at];
        memset(&g_ht[g_ht_at], 0, sizeof *out);
        g_ht_at = (g_ht_at + 1) % HT_QUEUE;
        g_ht_n--;
        h = ht_hash(out->path, out->folder);
        if (g_ht_waits[h % 8192] == h) g_ht_waits[h % 8192] = 0;     /* written again from here on: read again */
        got = 1;
    }
    ReleaseSRWLockExclusive(&g_ht_lock);
    return got;
}

/* It was still being written: again in 2, 4, 8 ... 60 seconds. Many files are empty for good (a package
 * can have hundreds): those are asked about twice more, and not at all when others need the room.
 * Takes `it` over. */
static void ht_again(HtItem* it, int empty, ULONGLONG now) {
    int i, slot = -1, tries = empty ? 2 : HT_TRIES;
    if (it->tries < tries) for (i = 0; i < (empty ? HT_LATER / 2 : HT_LATER) && slot < 0; i++) if (!g_later[i].path) slot = i;
    if (slot < 0) { if (it->tries < tries && !empty) ht_lost(); ht_drop(it); return; }
    it->tries++;
    it->due = now + (it->tries >= 5 ? 60000ULL : (ULONGLONG)HT_SETTLE_MS << (it->tries - 1));
    g_later[slot] = *it;
    memset(it, 0, sizeof *it);
}

/* ------------------------------- reading them ------------------------------- */

typedef struct { SdHidden h; int runs; HtHash as_it_is; } HtSeen;

static unsigned long long ht_u64(FILETIME f) { return ((unsigned long long)f.dwHighDateTime << 32) | f.dwLowDateTime; }

static int ht_wide(const char* path, wchar_t* w, int n) {
    wchar_t root[4];
    UINT type;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, w + 4, n - 4)) return 0;
    memcpy(w, L"\\\\?\\", 4 * sizeof(wchar_t));                       /* as it is written, however long */
    if (!w[4] || w[5] != L':' || w[6] != L'\\') return 0;            /* a disk of this PC only: never over the network */
    root[0] = w[4]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
    type = GetDriveTypeW(root);
    return type == DRIVE_FIXED || type == DRIVE_RAMDISK || type == DRIVE_REMOVABLE;
}

/* 1 = read; 0 = not a file to read (gone, a link, in the cloud only, not to be opened); -1 = still being written; -2 = nothing in it (yet).
 * It is only looked at: nobody is kept from writing, renaming or deleting it meanwhile. */
static int ht_read(const wchar_t* path, HtSeen* out) {
    BY_HANDLE_FILE_INFORMATION fi;
    HANDLE f;
    FILETIME ft;
    unsigned long long size, mtime, now;
    char* buf;
    size_t len = 0;
    memset(out, 0, sizeof *out);
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_SEQUENTIAL_SCAN | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
    if (f == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_SHARING_VIOLATION ? -1 : 0;
    if (GetFileType(f) != FILE_TYPE_DISK || !GetFileInformationByHandle(f, &fi)
        || (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE
                                   | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))) { CloseHandle(f); return 0; }
    size = ((unsigned long long)fi.nFileSizeHigh << 32) | fi.nFileSizeLow;
    mtime = ht_u64(fi.ftLastWriteTime);
    GetSystemTimeAsFileTime(&ft);
    now = ht_u64(ft);
    if (!size || (mtime <= now && now - mtime < 10000ULL * (HT_SETTLE_MS / 2))) { CloseHandle(f); return size ? -1 : -2; }
    if (size > HT_MAX_BYTES) size = HT_MAX_BYTES;
    buf = (char*)malloc((size_t)size + 1);
    while (buf && len < size) {
        DWORD got = 0;
        if (!ReadFile(f, buf + len, (DWORD)(size - len), &got, NULL) || !got) break;
        len += got;
    }
    CloseHandle(f);
    if (!buf) return 0;
    buf = ht_utf8(buf, &len);
    if (!buf) return 0;
    sd_hidden_in(buf, len, &out->h);
    if (sd_hidden_word(&out->h)[0]) out->runs = ht_runs_text(buf, len);
    free(buf);
    out->as_it_is = mtime ^ (size << 20);
    return 1;
}

static void ht_field(SdEvent* e, const char* name, const char* value) {
    if (e->field_count >= SD_MAX_FIELDS || !value[0]) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, value);
    e->field_count++;
}

/* The same words for a command (detect.c) and a file. */
void sd_hidden_fields(SdEvent* e, const SdHidden* h) {
    char t[128];
    ht_field(e, "Hidden", sd_hidden_word(h));
    snprintf(t, sizeof t, "%u", h->row); ht_field(e, "HiddenRun", t);
    snprintf(t, sizeof t, "%u", h->all); ht_field(e, "HiddenChars", t);
    ht_kinds(h->kinds, t, sizeof t);     ht_field(e, "HiddenKind", t);
}

/* Hand on what was found in `path`, once for the file as it is. The event waits with the ones of the
 * other parts; the sensor's thread takes them with its next event, so there is room again soon. */
static void ht_tell(const char* path, const HtSeen* s, const HtItem* by) {
    HtHash h = ht_hash(path, s->as_it_is);
    SdEvent* e;
    int i;
    for (i = 0; i < HT_TOLD; i++) if (g_told[i] == h) return;
    e = (SdEvent*)calloc(1, sizeof *e);
    if (!e) return;
    sd_copy(e->category, sizeof e->category, "hidden_text");
    sd_computer_name(e->host, sizeof e->host);
    sd_now_iso8601(e->time, sizeof e->time);
    ht_field(e, "Image", by->image);
    ht_field(e, "ProcessId", by->pid);
    ht_field(e, "TargetFilename", path);
    sd_hidden_fields(e, &s->h);
    ht_field(e, "RunsText", s->runs ? "yes" : "no");
    for (i = 0; i < HT_ROOM_SECS * 4; i++) {
        if (SD_HT_ROOM() && SD_HT_TELL(e)) { g_told[g_told_at++ % HT_TOLD] = h; g_found++; break; }
        Sleep(250);
    }
    free(e);
}

/* 0 = done with; below 0 = again later (as ht_read says it) */
static int ht_file(const char* path, const HtItem* by) {
    wchar_t w[HT_PATHSZ + 8];
    HtSeen s;
    int r;
    if (!ht_wide(path, w, HT_PATHSZ)) return 0;
    r = ht_read(w, &s);
    if (r < 0) return r;
    if (r) {
        g_read++;
        if (sd_hidden_word(&s.h)[0]) ht_tell(path, &s, by);
    }
    return 0;
}

/* A folder that got its name just now: the files in it were made under another one, and are read
 * here. Links are not followed. */
static void ht_folder(const char* path, const HtItem* by, int depth, int* left) {
    wchar_t w[HT_PATHSZ + 8];
    WIN32_FIND_DATAW fd;
    HANDLE f;
    FILETIME ft;
    unsigned long long now;
    if (depth > HT_DEPTH || strlen(path) + 3 > HT_PATHSZ || !ht_wide(path, w, HT_PATHSZ)) return;
    if (depth == 0) {
        DWORD at = GetFileAttributesW(w);
        if (at == INVALID_FILE_ATTRIBUTES || !(at & FILE_ATTRIBUTE_DIRECTORY) || (at & FILE_ATTRIBUTE_REPARSE_POINT)) return;
    }
    wcscat(w, L"\\*");
    f = FindFirstFileExW(w, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    if (f == INVALID_HANDLE_VALUE) return;
    GetSystemTimeAsFileTime(&ft);
    now = ht_u64(ft);
    do {
        char name[MAX_PATH * 3], full[HT_PATHSZ];
        unsigned long long made = ht_u64(fd.ftCreationTime);
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0 || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        if (!WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, sizeof name, NULL, NULL)) continue;
        if (snprintf(full, sizeof full, "%s\\%s", path, name) >= (int)sizeof full) continue;
        if (--*left < 0) break;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ht_folder(full, by, depth + 1, left);
        else if (ht_wanted(name) && (made > now || now - made < HT_FRESH_SECS * 10000000ULL) && ht_file(full, by) < 0)
            ht_put(full, by->image, by->pid, 0, GetTickCount64());
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}

static void ht_do(HtItem* it) {
    int left = HT_WALK;
    if (it->folder) {
        ht_folder(it->path, it, 0, &left);
        if (left < 0) ht_lost();
    } else {
        int r = ht_file(it->path, it);
        if (r < 0) { ht_again(it, r == -2, GetTickCount64()); return; }
    }
    ht_drop(it);
}

static DWORD WINAPI ht_thread(LPVOID arg) {
    ULONGLONG said = GetTickCount64();
    unsigned long read = 0, lost = 0;
    (void)arg;
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);     /* the disk is somebody else's first */
    for (;;) {
        HtItem it;
        ULONGLONG t = GetTickCount64();
        if (ht_take(&it, t)) ht_do(&it);
        else Sleep(500);
        if (t - said >= HT_SAY_MS) {
            said = t;
            if (g_read != read || g_ht_lost != lost)
                sd_log("hidden: %lu files were read, %lu held hidden text, %lu could not be looked at (too many at a time)", g_read, g_found, g_ht_lost);
            read = g_read; lost = g_ht_lost;
        }
    }
}

static void hidden_start(void) {
    static volatile LONG once;
    HANDLE t;
    if (!g_spool_path[0]) return;               /* the monitoring process only */
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    t = CreateThread(NULL, 0, ht_thread, NULL, 0, NULL);
    if (t) { InterlockedExchange(&g_ht_on, 1); CloseHandle(t); }
}

/* the sensor's thread: only a note of what to read */
static void hidden_on_event(const SdEvent* e, const SdJudged* j) {
    char path[HT_PATHSZ];
    const char* v;
    int folder;
    if (!g_ht_on || j->inside || strcmp(e->category, "file_event") != 0) return;
    v = sd_event_get(e, "TargetFilename");
    if (!v || !v[0] || strlen(v) >= HT_PATHSZ) return;
    folder = !ht_wanted(v);
    if (folder && !sd_event_get(e, "RenameOp")) return;         /* (a renamed one may be a folder: asked when its time comes) */
    sd_dos_path(v, path, sizeof path);
    ht_put(path, sd_event_get(e, "Image"), sd_event_get(e, "ProcessId"), folder, GetTickCount64());
}

const SdModule sd_mod_hidden = { "hidden", hidden_start, hidden_on_event };
