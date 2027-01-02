/* manyfiles.c - one program giving many of a person's documents a new name, and the documents gone.
 *
 * That is what ransomware cannot avoid looking like. The rules know the endings and the notes of
 * the known ones (rules\sheepdog.rules, ransom_extension_*, ransom_note); a new one brings an
 * ending nobody has seen. What it does to the files stays the same, in one of two ways:
 *
 *   renamed    the document is written over and gets a new name:    report.docx -> report.docx.k7q
 *   made anew  a second file is written and the document deleted:   report.docx.k7q, then no report.docx
 *
 * The kernel sensor reports both beginnings already (a file made, a file renamed; of a rename, the
 * new name only). It does not report what is deleted, and need not: whether report.docx is still
 * there is asked of the disk, a moment later. One question answers both ways:
 *
 *   "is there a file named after a document, is that document gone, and does the file begin with
 *    what looks like nothing at all?"
 *
 * A copy, a backup, a conversion leave the document where it was. So does a program that saves by
 * way of a second file (Word, Excel): the document is back before it is asked about. Files that
 * never had a document beside them (the templates of a source tree, notes.txt.tpl) and documents
 * somebody gave another name by hand still begin with text, or as their kind begins; what was
 * encrypted begins with bytes that are all equally frequent (mf_scrambled).
 *
 * Three things are kept apart, each counted for one program (by its place, not its number: some
 * start a process for every file):
 *
 *   MF_STRANGE   a document's whole name with something unfamiliar behind it. Counted as proof
 *                once the document is gone and the file is scrambled.
 *   MF_PACKED    ...with the ending of a packer, of an encryption tool, of a backup behind it
 *                (gzip deletes what it packed). Counted once the document is gone.
 *   MF_SAME      a name that says nothing of a document, but the same unfamiliar ending each time
 *                (report.k7q, 8f31c0.k7q), in a place where people keep files. Proof is a
 *                scrambled file that was made long before it got this name, or beside which a
 *                document of the same name was seen that is gone now. Without it, it takes more.
 *
 * What is told to the rules is one event (category mass_file_change):
 *   Image, ProcessId, Signer
 *   TargetFilename   the folder of the first one, and the ending: C:\Users\x\Documents\*.k7q.
 *                    Never the name of a document: it is nobody's business what a person's files
 *                    are called, and it is not needed to see what happened.
 *   Files            how many were counted when this was told
 *   Ending           unfamiliar / familiar
 *   Originals        gone / unseen (no proof) / remote (documents on a disk of another computer:
 *                    this service cannot look there, only the names are known)
 *   Way              renamed / made / both
 *   Doer             unsigned / tool (cmd, PowerShell, python, ...) / signed / hand (Explorer)
 * and the rules decide what that is worth.
 *
 * What it costs: nothing is marked, no disk is gone through. For a file made or renamed, its name
 * is looked at (on the sensor's thread, without asking Windows anything); only one that looks like
 * the above is noted, at most MF_ITEMS of one program wait to be asked about, and of each the first
 * 4 KB are read once (here, and forgotten: nothing of them is kept or sent). While nothing is
 * noted, the thread of this part sleeps without waking.
 *
 * What is not seen: documents that keep their names; a program that gives every file another
 * ending and another name; one that waits long between the files; one that leaves the beginning of
 * the files alone (recorded as "unseen" at most); and files of a shared folder of
 * this PC that another PC changes (the sensor does not report what Windows does for the network).
 * Nothing is stopped: the first ones are lost by the time there is something to count. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <stdlib.h>
#include <string.h>

#ifndef SD_MF_TELL                  /* a test puts its own in */
#define SD_MF_TELL engine_inject
#endif
#ifndef SD_MF_SIGNER
#define SD_MF_SIGNER sd_who_signer
#endif

#define MF_ENOUGH     10            /* so many documents gone */
#define MF_ENOUGH_UNSEEN 20         /* so many where there is no proof */
#define MF_WINDOW_MS  300000ULL     /* ...within this, from the first one on */
#define MF_HOLD_MS    600000ULL     /* a program is not told of again for this long */
#ifndef MF_SETTLE_MS
#define MF_SETTLE_MS  1000          /* the document is asked about first after this, then after 2, 4, 8 ... times as long */
#endif
#define MF_TRIES      7             /* (1 + 2 + 4 + ... + 64 s: a large document takes its time) */
#define MF_HEAD       4096          /* so much of a file's beginning is looked at */
#define MF_OLD_SECS   120           /* made so long before it got its name: it was somebody's file already */
#define MF_GROUPS     32
#define MF_ITEMS      64            /* of one group, waiting to be asked about */
#define MF_PATHSZ     1600          /* (the sensor hands over 511 letters) */
#define MF_ENDSZ      40

enum { MF_NO = 0, MF_STRANGE, MF_PACKED, MF_SAME };
enum { MF_RENAMED = 1, MF_MADE = 2 };

/* --------------------------- the pure part (tested) --------------------------- */

/* what people keep: of these, the loss is counted */
static const char* const MF_DOCS[] = {
    "doc", "docx", "docm", "dot", "dotx", "rtf", "odt", "xls", "xlsx", "xlsm", "xlsb", "xltx", "ods", "csv", "ppt", "pptx",
    "pptm", "ppsx", "odp", "pdf", "txt", "one", "pub", "vsd", "vsdx", "mpp", "jtd", "jtt", "xdw", "xbd", "msg", "eml", "pst", "ost",
    "mdb", "accdb", "sql", "sqlite", "mdf", "ldf", "fmp12", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "raw",
    "cr2", "nef", "arw", "psd", "ai", "indd", "svg", "dwg", "dxf", "jww", "mp4", "mov", "avi", "wmv", "mkv", "m4v", "mp3", "m4a",
    "wav", "flac", "zip", "7z", "rar", "vhd", "vhdx", "vmdk", "pfx",
};
/* behind a document's name these say what was done with it: packed, encrypted by the person, put by */
static const char* const MF_PACKERS[] = {
    "gz", "tgz", "bz2", "xz", "zst", "lz", "lz4", "lzma", "lzh", "br", "zipx", "cab", "tar", "gpg", "pgp", "asc", "age", "aes",
    "axx", "p7m", "p7e", "bak", "backup", "old", "orig", "org", "sav", "prev", "arc", "001", "000",
};
/* nothing to count: on the way to somewhere, or a companion of the document that stays */
static const char* const MF_PASSING[] = {
    "tmp", "temp", "part", "partial", "crdownload", "download", "opdownload", "filepart", "swp", "swo", "lock", "lck", "lnk", "url",
    "sig", "md5", "sha1", "sha256", "sha512", "json", "xml", "xmp", "yml", "yaml", "ini", "cfg", "conf", "log", "html", "htm",
    "css", "js", "ts", "md", "webp", "avif", "webm", "srt", "vtt", "thm", "thumb", "ico", "ttf", "otf", "exe", "dll", "msi", "sys",
    "bat", "cmd", "ps1", "vbs", "py", "pyc", "pyd", "jar", "class", "c", "h", "cc", "cpp", "hpp", "cs", "java", "go", "rs", "rb",
    "php", "obj", "o", "lib", "a", "pdb", "ilk", "idb", "map", "cache", "dat", "db", "db-wal", "db-shm", "db-journal", "sqlite-wal",
    "sqlite-shm", "sqlite-journal", "bin", "pak", "res", "rc", "idx", "pack", "rev", "etl", "evtx", "mui", "cat", "inf", "iso",
    "aac", "ogg", "opus", "epub", "mobi", "ics", "vcf", "key", "pem", "crt", "cer", "p12", "wim", "dmp", "blf", "regtrans-ms",
};
/* where programs keep their own: names there come and go by the thousand */
static const char* const MF_NOT_HERE[] = {
    "\\appdata\\", "\\programdata\\", "\\program files\\", "\\program files (x86)\\", "\\windows\\", "\\$recycle.bin\\",
    "\\$windows.~", "\\system volume information\\", "\\node_modules\\", "\\.git\\", "\\.svn\\", "\\.vs\\", "\\.cache\\",
};
#ifndef SD_MF_PRIVATE               /* (a test's own folder lies in such a place) */
#define SD_MF_PRIVATE mf_private
#endif
static int mf_private(const char* low) {
    int i;
    for (i = 0; i < (int)(sizeof MF_NOT_HERE / sizeof MF_NOT_HERE[0]); i++) if (strstr(low, MF_NOT_HERE[i])) return 1;
    return 0;
}
#define MF_IN(list, s, n) mf_in(list, (int)(sizeof list / sizeof list[0]), s, n)

static int mf_in(const char* const* list, int count, const char* s, size_t n) {
    int i;
    for (i = 0; i < count; i++) if (strlen(list[i]) == n && memcmp(list[i], s, n) == 0) return 1;
    return 0;
}

static void mf_lower(char* out, int outsz, const char* in) {
    int i = 0;
    for (; in[i] && i < outsz - 1; i++) out[i] = (char)(in[i] >= 'A' && in[i] <= 'Z' ? in[i] + 32 : in[i]);
    out[i] = 0;
}

/* How long the document's ending at `s` is, when something stands behind it: "docx" of "docx.k7q",
 * of "docx_locked", of "docx[id-3]". 0 = it is none, or nothing follows. */
static size_t mf_doc_at(const char* s) {
    size_t n = 0;
    while ((s[n] >= 'a' && s[n] <= 'z') || (s[n] >= '0' && s[n] <= '9')) n++;
    return s[n] && MF_IN(MF_DOCS, s, n) ? n : 0;
}

/* What a new name says (MF_*). `low`: the whole place, in lower case. *original = how much of it is
 * the document's own place (MF_STRANGE, MF_PACKED); for MF_SAME, how much stands before the ending.
 * ending gets what was put behind, with its dot where it has one. */
static int mf_name(const char* low, size_t* original, char ending[MF_ENDSZ]) {
    const char *name = strrchr(low, '\\'), *dot, *last;
    size_t n;
    int i;
    *original = 0;
    ending[0] = 0;
    if (!name || !name[1]) return MF_NO;
    name++;
    last = strrchr(name, '.');
    if (!last || last == name || !last[1]) return MF_NO;
    if (name[0] == '~' || name[0] == '$') return MF_NO;            /* ~$report.docx, $R8X1Z2.docx: Office's own, the recycle bin's */
    n = strlen(last + 1);
    if (MF_IN(MF_DOCS, last + 1, n) || MF_IN(MF_PASSING, last + 1, n)) return MF_NO;
    if (SD_MF_PRIVATE(low)) return MF_NO;
    for (dot = strchr(name + 1, '.'); dot; dot = strchr(dot + 1, '.')) {
        size_t d = mf_doc_at(dot + 1);
        if (!d) continue;
        *original = (size_t)(dot + 1 + d - low);
        sd_copy(ending, MF_ENDSZ, low + *original);
        return MF_IN(MF_PACKERS, last + 1, n) ? MF_PACKED : MF_STRANGE;
    }
    if (MF_IN(MF_PACKERS, last + 1, n) || n >= MF_ENDSZ - 1) return MF_NO;
    for (i = 0; last[1 + i] >= '0' && last[1 + i] <= '9'; i++) { }
    if (!last[1 + i]) return MF_NO;                                /* log.1, scan.20270102: counting, not an ending */
    if (strchr(last, ' ')) return MF_NO;                           /* "Meeting no. 3 at noon": a sentence */
    *original = (size_t)(last - low);
    sd_copy(ending, MF_ENDSZ, last);
    return MF_SAME;
}

/* Do these bytes, the beginning of a file, look like nothing at all? 1 = yes, 0 = no, -1 = too few to
 * say. Text, tables and programs use some bytes far more than others. What is compressed does not,
 * and neither does what is encrypted; but a compressed file begins as its kind begins. The sum is
 * the chi-square of the 256 byte values: about 255 for bytes drawn by chance, whatever their number. */
static int mf_scrambled(const unsigned char* b, int n) {
    static const struct { int at, n; const char* is; } KINDS[] = {
        { 0, 2, "PK" }, { 0, 4, "%PDF" }, { 0, 3, "\xFF\xD8\xFF" }, { 0, 4, "\x89PNG" }, { 0, 4, "GIF8" }, { 0, 4, "\xD0\xCF\x11\xE0" },
        { 0, 4, "Rar!" }, { 0, 4, "7z\xBC\xAF" }, { 0, 4, "RIFF" }, { 0, 3, "ID3" }, { 4, 4, "ftyp" }, { 0, 2, "\x1F\x8B" },
        { 0, 3, "BZh" }, { 0, 4, "\xFD" "7zX" }, { 0, 4, "\x28\xB5\x2F\xFD" }, { 0, 4, "II*\0" }, { 0, 4, "MM\0*" }, { 0, 4, "fLaC" },
        { 0, 4, "OggS" }, { 0, 4, "\x1A\x45\xDF\xA3" }, { 0, 4, "\x30\x26\xB2\x75" }, { 0, 6, "SQLite" }, { 0, 2, "MZ" }, { 0, 4, "MSCF" },
        { 0, 5, "-----" }, { 0, 3, "\x85\x01\x0C" }, { 0, 3, "\x85\x02\x0C" }, { 0, 3, "AES" }, { 0, 6, "LUKS\xBA\xBE" }, { 0, 7, "age-enc" },
    };
    unsigned count[256];
    double sum = 0, each;
    int i;
    if (n < 1024) return -1;
    for (i = 0; i < (int)(sizeof KINDS / sizeof KINDS[0]); i++) if (memcmp(b + KINDS[i].at, KINDS[i].is, (size_t)KINDS[i].n) == 0) return 0;
    memset(count, 0, sizeof count);
    for (i = 0; i < n; i++) count[b[i]]++;
    each = n / 256.0;
    for (i = 0; i < 256; i++) sum += (count[i] - each) * (count[i] - each) / each;
    /* by chance, more than 400 comes up once in many million files. Room is left for a header of
     * their own, which many put before what they encrypted. */
    return sum < 600;
}

/* Signed by Microsoft or not: these do what they are told, so who signed them says nothing. */
static const char* const MF_TOOLS[] = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "robocopy.exe", "xcopy.exe", "certutil.exe", "tar.exe", "python.exe", "pythonw.exe", "py.exe", "node.exe",
    "java.exe", "javaw.exe", "7z.exe", "7za.exe", "7zg.exe", "rar.exe", "winrar.exe", "openssl.exe", "gpg.exe", "wsl.exe",
    "bash.exe", "msbuild.exe", "installutil.exe", "wmic.exe", "cipher.exe", "bitlockertogo.exe",
};
static const char* mf_doer(const char* place, const char* signer) {
    char low[MF_PATHSZ];
    const char* name;
    mf_lower(low, sizeof low, place);
    name = strrchr(low, '\\');
    name = name ? name + 1 : low;
    if (MF_IN(MF_TOOLS, name, strlen(name))) return "tool";
    if (!signer[0]) return "unsigned";
    if (_strnicmp(signer, "Microsoft", 9) == 0 && low[0] && strcmp(low + 1, ":\\windows\\explorer.exe") == 0) return "hand";
    return "signed";
}

/* ------------------------------- what is noted ------------------------------- */

typedef struct {
    char* path;             /* as the sensor gave it; NULL = free */
    size_t original;        /* the document's own place is this much of it */
    ULONGLONG due;
    long long at;           /* when it got this name (unix seconds) */
    unsigned char tries, way, beside;      /* beside: a document of that name was seen to lie there (MF_SAME) */
} MfItem;

typedef struct {
    char* image;            /* NULL = free */
    char  pid[16];
    int   kind;
    char  ending[MF_ENDSZ]; /* of the first one; MF_SAME: of all of them */
    char* first;            /* the first one that counted */
    ULONGLONG since, last, told_at;
    int   gone, unseen, remote, way;
    int   told;             /* 0 = no, 1 = without proof, 2 = with it */
    MfItem item[MF_ITEMS];
} MfGroup;

static MfGroup* g_mf;       /* MF_GROUPS */
static SRWLOCK g_mf_lock = SRWLOCK_INIT;
static HANDLE g_mf_wake;
static volatile LONG g_mf_on;

static void mf_free(MfGroup* g) {
    int i;
    for (i = 0; i < MF_ITEMS; i++) free(g->item[i].path);
    free(g->image);
    free(g->first);
    memset(g, 0, sizeof *g);
}

/* 1 = its time is over (the lock is held) */
static int mf_over(const MfGroup* g, ULONGLONG now) {
    if (g->told == 2) return now - g->told_at >= MF_HOLD_MS;
    return now - g->since >= (g->told ? MF_HOLD_MS : MF_WINDOW_MS);
}

static MfGroup* mf_group(const char* image, const char* pid, int kind, const char* ending, ULONGLONG now) {
    MfGroup *g, *oldest = NULL;
    int i;
    for (i = 0; i < MF_GROUPS; i++) {
        g = &g_mf[i];
        if (g->image && mf_over(g, now)) mf_free(g);
        if (g->image && g->kind == kind && _stricmp(g->image, image) == 0 && (image[0] || strcmp(g->pid, pid) == 0)
            && (kind != MF_SAME || strcmp(g->ending, ending) == 0)) return g;
    }
    for (i = 0; i < MF_GROUPS; i++) {
        g = &g_mf[i];
        if (!g->image) { oldest = g; break; }
        if (g->told == 2) continue;             /* (one that was told of is kept: it is not to be told twice) */
        /* the one that has come least far goes first, so that a crowd of small ones does not push out a large one */
        if (!oldest || g->gone < oldest->gone || (g->gone == oldest->gone && g->last < oldest->last)) oldest = g;
    }
    if (!oldest) return NULL;
    mf_free(oldest);
    oldest->image = _strdup(image);
    if (!oldest->image) return NULL;
    sd_copy(oldest->pid, sizeof oldest->pid, pid);
    sd_copy(oldest->ending, sizeof oldest->ending, ending);
    oldest->kind = kind;
    oldest->since = oldest->last = now;
    return oldest;
}

/* A file was made or got a new name (the sensor's thread). 1 = it was noted. */
static int mf_note(const char* path, const char* image, const char* pid, int way, ULONGLONG now) {
    char low[MF_PATHSZ], ending[MF_ENDSZ];
    size_t original;
    MfGroup* g;
    int kind, i, ok = 0;
    if (!path || strlen(path) >= MF_PATHSZ) return 0;
    mf_lower(low, sizeof low, path);
    kind = mf_name(low, &original, ending);
    if (!kind) return 0;
    AcquireSRWLockExclusive(&g_mf_lock);
    if (!g_mf) g_mf = (MfGroup*)calloc(MF_GROUPS, sizeof *g_mf);
    g = g_mf ? mf_group(image ? image : "", pid ? pid : "", kind, ending, now) : NULL;
    if (g && g->told < 2) {
        g->last = now;
        for (i = 0; i < MF_ITEMS && g->item[i].path; i++) { }
        /* no room: MF_ITEMS of them wait already, which is more than it takes */
        if (i < MF_ITEMS && (g->item[i].path = _strdup(path)) != NULL) {
            g->item[i].original = original;
            g->item[i].way = (unsigned char)way;
            g->item[i].tries = g->item[i].beside = 0;
            g->item[i].at = sd_unix_now();
            /* "report.k7q" made beside "report.docx": whether that is there is looked at right away */
            g->item[i].due = now + (kind == MF_SAME && way == MF_MADE ? 0 : MF_SETTLE_MS);
            ok = 1;
        }
    }
    ReleaseSRWLockExclusive(&g_mf_lock);
    return ok;
}

/* ------------------------------- asking the disk ------------------------------- */

static int mf_wide(const char* path, wchar_t* w, int n) {
    wchar_t root[4];
    UINT type;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, w + 4, n - 4)) return 0;
    memcpy(w, L"\\\\?\\", 4 * sizeof(wchar_t));
    if (!w[4] || w[5] != L':' || w[6] != L'\\') return 0;            /* a disk of this PC only: never over the network */
    root[0] = w[4]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
    type = GetDriveTypeW(root);
    return type == DRIVE_FIXED || type == DRIVE_RAMDISK || type == DRIVE_REMOVABLE;
}

/* 1 = a file is there, 0 = certainly none, -1 = Windows does not say */
static int mf_there(const wchar_t* w) {
    DWORD at = GetFileAttributesW(w), err;
    if (at != INVALID_FILE_ATTRIBUTES) return (at & FILE_ATTRIBUTE_DIRECTORY) ? 0 : 1;
    err = GetLastError();
    return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND ? 0 : -1;
}

/* Is there a document "report.*" beside "report.k7q"? (`dos` up to `stem` is "...\report") */
static int mf_beside(const char* dos, size_t stem) {
    char pat[MF_PATHSZ + 4], name[MAX_PATH * 3], low[MAX_PATH * 3];
    wchar_t w[MF_PATHSZ + 8];
    WIN32_FIND_DATAW fd;
    HANDLE f;
    int found = 0, left = 50;
    if (stem + 3 > sizeof pat) return 0;
    memcpy(pat, dos, stem);
    strcpy(pat + stem, ".*");
    if (!mf_wide(pat, w, MF_PATHSZ)) return 0;
    f = FindFirstFileExW(w, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do {
        const char* dot;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, sizeof name, NULL, NULL)) continue;
        mf_lower(low, sizeof low, name);
        dot = strrchr(low, '.');
        if (dot && MF_IN(MF_DOCS, dot + 1, strlen(dot + 1))) found = 1;
    } while (!found && --left > 0 && FindNextFileW(f, &fd));
    FindClose(f);
    return found;
}

/* The beginning of the file: as mf_scrambled says it; -2 = not now (it is still held), -1 = cannot be
 * said (too short, a link, in the cloud only). Nobody is kept from the file meanwhile.
 * *born = when it was made (unix seconds), 0 = not known. */
static int mf_head(const wchar_t* w, long long* born) {
    BY_HANDLE_FILE_INFORMATION fi;
    unsigned char b[MF_HEAD];
    DWORD n = 0;
    HANDLE f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
    *born = 0;
    if (f == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_SHARING_VIOLATION ? -2 : -1;
    if (GetFileType(f) != FILE_TYPE_DISK || !GetFileInformationByHandle(f, &fi)
        || (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE
                                   | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
        || !ReadFile(f, b, sizeof b, &n, NULL)) { CloseHandle(f); return -1; }
    CloseHandle(f);
    *born = (long long)((((unsigned long long)fi.ftCreationTime.dwHighDateTime << 32 | fi.ftCreationTime.dwLowDateTime) / 10000000ULL)) - 11644473600LL;
    return mf_scrambled(b, (int)n);
}

enum { MF_DROP, MF_AGAIN, MF_GONE, MF_UNSEEN, MF_REMOTE };
/* What became of the document (`it` belongs to the caller). */
static int mf_ask(MfItem* it, int kind) {
    char dos[MF_PATHSZ], doc[MF_PATHSZ];
    wchar_t w[MF_PATHSZ + 8], d[MF_PATHSZ + 8];
    size_t tail = strlen(it->path) - it->original, len;
    long long born;
    int there, head;
    sd_dos_path(it->path, dos, sizeof dos);
    len = strlen(dos);
    if (len <= tail) return MF_DROP;
    if (!mf_wide(dos, w, MF_PATHSZ)) return kind == MF_PACKED ? MF_DROP : kind == MF_STRANGE ? MF_REMOTE : MF_UNSEEN;
    there = mf_there(w);
    if (there <= 0) return MF_DROP;     /* the new one is gone itself (it was on the way to somewhere), or a folder */
    if (kind == MF_SAME) {
        if (mf_beside(dos, len - tail)) { it->beside = 1; return MF_AGAIN; }
        if (it->way == MF_MADE && it->tries == 0) return MF_AGAIN;      /* (it was looked at the moment it was made) */
    } else {
        memcpy(doc, dos, len - tail);
        doc[len - tail] = 0;
        if (!mf_wide(doc, d, MF_PATHSZ)) return MF_DROP;
        there = mf_there(d);
        if (there) return there > 0 ? MF_AGAIN : MF_UNSEEN;
        if (kind == MF_PACKED) return MF_GONE;      /* (what a packer wrote begins as its kind begins) */
    }
    head = mf_head(w, &born);
    if (head == -2) return MF_AGAIN;
    if (head != 1) return MF_UNSEEN;
    if (kind == MF_STRANGE || it->beside) return MF_GONE;
    return it->way == MF_RENAMED && born && born < it->at - MF_OLD_SECS ? MF_GONE : MF_UNSEEN;
}

/* -------------------------------- telling -------------------------------- */

static void mf_field(SdEvent* e, const char* name, const char* value) {
    if (e->field_count >= SD_MAX_FIELDS || !value[0]) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, value);
    e->field_count++;
}

/* "C:\Users\x\Documents\report.docx.k7q" -> "C:\Users\x\Documents\*.k7q" */
static void mf_where(const char* path, const char* ending, char* out, int outsz) {
    char dos[MF_PATHSZ];
    char* name;
    sd_dos_path(path, dos, sizeof dos);
    name = strrchr(dos, '\\');
    if (name) name[1] = 0;
    snprintf(out, outsz, "%s*%s", dos, ending);
}

/* 1 = the rules have it */
static int mf_tell(const char* image, const char* pid, const char* where, int kind, int files, const char* originals, int way) {
    SdEvent* e = (SdEvent*)calloc(1, sizeof *e);
    char place[MF_PATHSZ], signer[SD_APP_ORGSZ], n[16];
    int ok;
    if (!e) return 0;
    signer[0] = 0;
    sd_dos_path(image, place, sizeof place);
    if (place[0]) SD_MF_SIGNER(place, signer, sizeof signer);
    sd_copy(e->category, sizeof e->category, "mass_file_change");
    sd_computer_name(e->host, sizeof e->host);
    sd_now_iso8601(e->time, sizeof e->time);
    mf_field(e, "Image", image);
    mf_field(e, "ProcessId", pid);
    mf_field(e, "Signer", signer);
    mf_field(e, "TargetFilename", where);
    snprintf(n, sizeof n, "%d", files);
    mf_field(e, "Files", n);
    mf_field(e, "Ending", kind == MF_PACKED ? "familiar" : "unfamiliar");
    mf_field(e, "Originals", originals);
    mf_field(e, "Way", way == MF_RENAMED ? "renamed" : way == MF_MADE ? "made" : "both");
    mf_field(e, "Doer", mf_doer(place, signer));
    ok = SD_MF_TELL(e);
    free(e);
    return ok;
}

/* One round: every document whose time has come is asked about, and what is enough is told.
 * The disk and the signature are asked without the lock: the sensor's thread does not wait for
 * them. Only this thread takes items out and ends a telling; the sensor's thread may give a group
 * to somebody else meanwhile, which `since` and the image tell. Returns the ms until the next one
 * is due, INFINITE = nothing waits. */
static DWORD mf_round(ULONGLONG now) {
    ULONGLONG next = 0;
    int i, k;
    for (i = 0; i < MF_GROUPS; i++) {
        for (k = 0; k < MF_ITEMS; k++) {
            MfGroup* g;
            MfItem it;
            ULONGLONG since;
            int kind, r;
            AcquireSRWLockExclusive(&g_mf_lock);
            g = g_mf ? &g_mf[i] : NULL;
            if (!g || !g->image) { ReleaseSRWLockExclusive(&g_mf_lock); break; }
            if (g->told == 2 || mf_over(g, now)) {      /* nothing more is wanted of these */
                int m;
                for (m = 0; m < MF_ITEMS; m++) { free(g->item[m].path); g->item[m].path = NULL; }
                ReleaseSRWLockExclusive(&g_mf_lock);
                break;
            }
            it = g->item[k];
            if (!it.path || it.due > now) { ReleaseSRWLockExclusive(&g_mf_lock); continue; }
            memset(&g->item[k], 0, sizeof g->item[k]);
            kind = g->kind;
            since = g->since;
            ReleaseSRWLockExclusive(&g_mf_lock);

            r = mf_ask(&it, kind);

            AcquireSRWLockExclusive(&g_mf_lock);
            if (g->image && g->since == since && g->kind == kind) {
                if (r == MF_AGAIN && ++it.tries < MF_TRIES && !g->item[k].path) {
                    it.due = now + ((ULONGLONG)MF_SETTLE_MS << it.tries);
                    g->item[k] = it;
                    it.path = NULL;
                } else if (r != MF_DROP && r != MF_AGAIN) {
                    if (r == MF_GONE) g->gone++; else if (r == MF_REMOTE) g->remote++; else g->unseen++;
                    g->way |= it.way;
                    if (!g->first) { g->first = it.path; it.path = NULL; }
                }
            }
            ReleaseSRWLockExclusive(&g_mf_lock);
            free(it.path);
        }
        {   /* enough? */
            char *image = NULL, *first = NULL, pid[16], ending[MF_ENDSZ], where[MF_PATHSZ + MF_ENDSZ];
            ULONGLONG since = 0;
            int proof = 0, files = 0, way = 0, kind = 0, remote = 0;
            AcquireSRWLockExclusive(&g_mf_lock);
            if (g_mf && g_mf[i].image && g_mf[i].first) {
                MfGroup* g = &g_mf[i];
                proof = g->gone >= MF_ENOUGH;
                if ((proof && g->told < 2) || (!proof && !g->told && g->gone + g->unseen + g->remote >= MF_ENOUGH_UNSEEN)) {
                    image = _strdup(g->image);
                    first = _strdup(g->first);
                    sd_copy(pid, sizeof pid, g->pid);
                    sd_copy(ending, sizeof ending, g->ending);
                    since = g->since;
                    files = proof ? g->gone : g->gone + g->unseen + g->remote;
                    remote = g->remote > g->unseen;
                    way = g->way;
                    kind = g->kind;
                }
            }
            ReleaseSRWLockExclusive(&g_mf_lock);
            if (image && first) {
                mf_where(first, ending, where, sizeof where);
                if (mf_tell(image, pid, where, kind, files, proof ? "gone" : remote ? "remote" : "unseen", way)) {
                    sd_log("manyfiles: %d files changed by one program were handed to the rules", files);
                    AcquireSRWLockExclusive(&g_mf_lock);
                    if (g_mf[i].image && g_mf[i].since == since) { g_mf[i].told = proof ? 2 : 1; g_mf[i].told_at = now; }
                    ReleaseSRWLockExclusive(&g_mf_lock);
                } else next = now + 250;                /* no room with the rules: again in a moment */
            }
            free(image);
            free(first);
        }
    }
    AcquireSRWLockShared(&g_mf_lock);
    for (i = 0; g_mf && i < MF_GROUPS; i++)
        for (k = 0; g_mf[i].image && k < MF_ITEMS; k++)
            if (g_mf[i].item[k].path && (!next || g_mf[i].item[k].due < next)) next = g_mf[i].item[k].due;
    ReleaseSRWLockShared(&g_mf_lock);
    return !next ? INFINITE : next <= now + 50 ? 50 : (DWORD)(next - now);
}

static DWORD WINAPI mf_thread(LPVOID arg) {
    (void)arg;
    for (;;) {
        DWORD wait = mf_round(GetTickCount64());
        WaitForSingleObject(g_mf_wake, wait);
        Sleep(20);                      /* (many at a time: one round for all of them) */
    }
}

static void manyfiles_start(void) {
    static volatile LONG once;
    HANDLE t;
    if (!g_spool_path[0]) return;               /* the monitoring process only */
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    g_mf_wake = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!g_mf_wake) return;
    t = CreateThread(NULL, 0, mf_thread, NULL, 0, NULL);
    if (t) { InterlockedExchange(&g_mf_on, 1); CloseHandle(t); }
}

/* the sensor's thread: a look at the name, and a note of the few that matter */
static void manyfiles_on_event(const SdEvent* e, const SdJudged* j) {
    if (!g_mf_on || j->inside || strcmp(e->category, "file_event") != 0) return;
    if (mf_note(sd_event_get(e, "TargetFilename"), sd_event_get(e, "Image"), sd_event_get(e, "ProcessId"),
                sd_event_get(e, "RenameOp") ? MF_RENAMED : MF_MADE, GetTickCount64())) SetEvent(g_mf_wake);
}

const SdModule sd_mod_manyfiles = { "manyfiles", manyfiles_start, manyfiles_on_event };
