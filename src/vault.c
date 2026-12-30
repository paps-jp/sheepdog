/* vault.c - a program file put away where it cannot run, and from where it can be put back.
 *
 * What for: a detection names a file. Stopping the program (kill) leaves the file where it is,
 * ready to start again at the next sign-in. The organisation's contact can have it put away:
 * the programs running from it are stopped, the file is taken from its place and kept, in a
 * form that cannot be started, in <data>\vault\ (only SYSTEM and administrators get in there).
 * If it turns out to have been harmless, it is put back where it was; if not, it is deleted.
 *
 * This runs as SYSTEM on the word of a management server, on a file whose folder may belong to
 * an ordinary user of the PC. So:
 *   - only a file that can run (it begins like a program, or its name ends like a script) -
 *     never a document, whatever the server asks;
 *   - never a part of Windows (a file under the Windows folder, or one Windows signed as its
 *     own) and never a part of sheepdog;
 *   - never through a link: the file that was opened has to be the very place that was named
 *     (a folder swapped for a junction would make SYSTEM take, or write, a file elsewhere);
 *   - the file is taken away through the handle it was read through, and put back into a
 *     folder that is held open and was checked the same way, by a name relative to that folder.
 *
 * In the vault: <id>.bin (the bytes, each XORed with a constant: it is not a program any more
 * and no scanner trips over it) and <id>.txt (where it was, its size, SHA-256 and time).
 *
 * What a call says back (`why`) is read by the console (server/app/vault.py): keep in step. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winternl.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <aclapi.h>
#include "sheepdog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "advapi32.lib")

#ifndef SD_VAULT_MAX_FILE
#define SD_VAULT_MAX_FILE (512ull * 1024 * 1024)       /* one file */
#endif
#ifndef SD_VAULT_MAX_ALL
#define SD_VAULT_MAX_ALL  (2048ull * 1024 * 1024)      /* all of them */
#endif
#define SD_VAULT_SPARE    (256ull * 1024 * 1024)       /* so much stays free on the disk */
#define SD_VAULT_KEY      0x5A
#define SD_VAULT_PATH     1024                         /* wide characters of a place */
#define SD_VAULT_NOT_YOURS "vault: no such file, or not yours to move"

static wchar_t g_vdir[MAX_PATH];
static void (*g_vault_stop_hook)(unsigned long pid);   /* tests: called for each program that is stopped */

static void say(char* why, int whysz, const char* fmt, ...) {
    va_list ap;
    if (!why || whysz <= 0) return;
    va_start(ap, fmt);
    vsnprintf(why, (size_t)whysz, fmt, ap);
    va_end(ap);
    why[whysz - 1] = 0;
}

static int vault_begin(const wchar_t* dir) {
    wcsncpy(g_vdir, dir, MAX_PATH - 1);
    g_vdir[MAX_PATH - 1] = 0;
    CreateDirectoryW(g_vdir, NULL);
    return GetFileAttributesW(g_vdir) != INVALID_FILE_ATTRIBUTES;
}

/* <data>\vault, beside the upload queue */
static int vault_ready(void) {
    char dir[MAX_PATH], *slash;
    wchar_t w[MAX_PATH];
    if (g_vdir[0]) return 1;
    if (!g_spool_path[0]) return 0;
    sd_copy(dir, sizeof dir, g_spool_path);
    slash = strrchr(dir, '\\');
    if (!slash || (int)(slash - dir) + 8 >= (int)sizeof dir) return 0;
    strcpy(slash + 1, "vault");
    return MultiByteToWideChar(CP_UTF8, 0, dir, -1, w, MAX_PATH) > 0 && vault_begin(w);
}

static int id_ok(const char* id) {
    size_t n = strlen(id);
    return n >= 8 && n <= 32 && strspn(id, "0123456789abcdef") == n;
}

static void vault_file(const char* id, const wchar_t* ext, wchar_t* out) {
    _snwprintf(out, MAX_PATH, L"%ls\\%hs%ls", g_vdir, id, ext);
    out[MAX_PATH - 1] = 0;
}

/* ------------------------------ which file ------------------------------ */

/* "C:\folder\file" as Windows spells it with every part resolved, without the \\?\ in front.
 * 0 = it is not on a local disk (a share), or it could not be asked. */
static int final_path(HANDLE h, wchar_t* out, int cap) {
    wchar_t buf[SD_VAULT_PATH + 8];
    DWORD n = GetFinalPathNameByHandleW(h, buf, SD_VAULT_PATH + 8, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (n == 0 || n >= SD_VAULT_PATH + 8) return 0;
    if (wcsncmp(buf, L"\\\\?\\", 4) != 0 || !buf[4] || buf[5] != L':' || buf[6] != L'\\') return 0;     /* \\?\UNC\..., a volume without a letter */
    if ((int)wcslen(buf + 4) >= cap) return 0;
    wcscpy(out, buf + 4);
    return 1;
}

/* the place as it was named, made whole ("C:\a\..\b\x.exe" -> "C:\b\x.exe"); 0 = not "X:\..." */
static int named_path(const char* utf8, wchar_t* out, int cap) {
    char dos[SD_VAULT_PATH * 3];
    wchar_t w[SD_VAULT_PATH];
    DWORD n;
    sd_dos_path(utf8, dos, sizeof dos);
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, dos, -1, w, SD_VAULT_PATH)) return 0;
    if (!((w[0] >= L'A' && w[0] <= L'Z') || (w[0] >= L'a' && w[0] <= L'z')) || w[1] != L':' || w[2] != L'\\') return 0;
    n = GetFullPathNameW(w, (DWORD)cap, out, NULL);
    return n > 3 && n < (DWORD)cap;
}

/* \\?\ in front, so that a long place opens too */
static void long_form(const wchar_t* path, wchar_t* out, int cap) {
    _snwprintf(out, (size_t)cap, L"\\\\?\\%ls", path);
    out[cap - 1] = 0;
}

static int under(const wchar_t* path, const wchar_t* dir) {
    size_t n = wcslen(dir);
    while (n && dir[n - 1] == L'\\') n--;
    return n && _wcsnicmp(path, dir, n) == 0 && (path[n] == L'\\' || path[n] == 0);
}

/* 1 = a file Windows runs: it begins like a program ("MZ"), or its name ends like a script */
static int runs(HANDLE h, const wchar_t* path) {
    static const wchar_t* const ext[] = { L"exe", L"dll", L"sys", L"scr", L"com", L"pif", L"cpl", L"ocx", L"xll", L"msi", L"msp",
                                          L"ps1", L"psm1", L"bat", L"cmd", L"vbs", L"vbe", L"js", L"jse", L"wsf", L"wsh", L"hta", L"lnk", L"jar", NULL };
    const wchar_t* dot = wcsrchr(path, L'.');
    unsigned char head[2] = { 0, 0 };
    DWORD got = 0;
    OVERLAPPED at;
    int i;
    memset(&at, 0, sizeof at);
    if (ReadFile(h, head, 2, &got, &at) && got == 2 && head[0] == 'M' && head[1] == 'Z') return 1;
    if (!dot || wcschr(dot, L'\\')) return 0;
    for (i = 0; ext[i]; i++) if (_wcsicmp(dot + 1, ext[i]) == 0) return 1;
    return 0;
}

/* Why nothing at this place is to be touched (by where it is), or NULL. */
static const char* protected_place(const wchar_t* path) {
    wchar_t dir[MAX_PATH];
    char own[MAX_PATH];
    UINT n = GetWindowsDirectoryW(dir, MAX_PATH);
    if (n && n < MAX_PATH && under(path, dir)) return "vault: part of Windows";
    if (sd_install_dir(own, sizeof own) && MultiByteToWideChar(CP_UTF8, 0, own, -1, dir, MAX_PATH) && under(path, dir)) return "vault: part of sheepdog";
    if (g_vdir[0] && under(path, g_vdir)) return "vault: part of sheepdog";
    return NULL;
}

/* Why this file is not to be touched (by where it is, or by whose it is), or NULL. */
static const char* protected_file(const wchar_t* path) {
    char org[SD_APP_ORGSZ];
    SdTrust t;
    int kind = SD_APPK_OTHER, sig;
    const char* no = protected_place(path);
    if (no) return no;
    memset(&t, 0, sizeof t);
    sig = sd_file_trust(&t, path, org, sizeof org, &kind);
    sd_trust_close(&t);
    if (sig == SD_SIG_OK && kind == SD_APPK_WINDOWS) return "vault: part of Windows";
    return NULL;
}

/* ------------------------------ the programs running from it ------------------------------ */

static void debug_privilege(void) {
    HANDLE tok;
    TOKEN_PRIVILEGES tp;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok)) return;
    memset(&tp, 0, sizeof tp);
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid)) AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(tok);
}

/* Stop every program that was started from this file. Returns how many were stopped,
 * -1 = one of them could not be stopped. */
static int stop_running(const wchar_t* path) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    int stopped = 0, left = 0;
    DWORD me = GetCurrentProcessId();
    if (snap == INVALID_HANDLE_VALUE) return 0;
    debug_privilege();
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) do {
        wchar_t image[SD_VAULT_PATH];
        DWORD n = SD_VAULT_PATH;
        HANDLE p, k;
        if (pe.th32ProcessID < 8 || pe.th32ProcessID == me) continue;
        p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
        if (!p) continue;
        if (QueryFullProcessImageNameW(p, 0, image, &n) && _wcsicmp(image, path) == 0) {
            k = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
            if (g_vault_stop_hook) g_vault_stop_hook(pe.th32ProcessID);
            if (k && TerminateProcess(k, 1) && WaitForSingleObject(k, 5000) == WAIT_OBJECT_0) stopped++;
            else left++;
            if (k) CloseHandle(k);
        }
        CloseHandle(p);
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return left ? -1 : stopped;
}

/* ------------------------------ the vault ------------------------------ */

static unsigned long long vault_bytes(void) {
    wchar_t find[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    unsigned long long total = 0;
    _snwprintf(find, MAX_PATH, L"%ls\\*.bin", g_vdir);
    find[MAX_PATH - 1] = 0;
    h = FindFirstFileW(find, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do total += ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow; while (FindNextFileW(h, &fd));
    FindClose(h);
    return total;
}

static void new_id(char id[17]) {
    static const char H[] = "0123456789abcdef";
    unsigned char r[8];
    int i;
    if (BCryptGenRandom(NULL, r, sizeof r, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        unsigned long long t = GetTickCount64() ^ ((unsigned long long)GetCurrentProcessId() << 32) ^ (unsigned long long)sd_unix_now();
        memcpy(r, &t, 8);
    }
    for (i = 0; i < 8; i++) { id[i * 2] = H[r[i] >> 4]; id[i * 2 + 1] = H[r[i] & 15]; }
    id[16] = 0;
}

/* Copy `from` to `to`, every byte XORed with the key, and work out the SHA-256 of the bytes
 * that are (decode = 0: read; decode = 1: written) the file itself. 1 = all of it. */
static int crypt_copy(HANDLE from, HANDLE to, int decode, char hex[65], unsigned long long* total) {
    static const char H[] = "0123456789abcdef";
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    unsigned char digest[32], *buf = (unsigned char*)malloc(64 * 1024);
    DWORD got = 0, put = 0, i;
    int ok = 0;
    LARGE_INTEGER zero;
    hex[0] = 0;
    *total = 0;
    zero.QuadPart = 0;
    if (!buf) return 0;
    if (!SetFilePointerEx(from, zero, NULL, FILE_BEGIN)) goto done;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) goto done;
    if (BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) < 0) goto done;
    for (;;) {
        if (!ReadFile(from, buf, 64 * 1024, &got, NULL)) goto done;
        if (got == 0) break;
        if (!decode && BCryptHashData(h, buf, got, 0) < 0) goto done;
        for (i = 0; i < got; i++) buf[i] ^= SD_VAULT_KEY;
        if (decode && BCryptHashData(h, buf, got, 0) < 0) goto done;
        if (!WriteFile(to, buf, got, &put, NULL) || put != got) goto done;
        *total += got;
    }
    if (BCryptFinishHash(h, digest, sizeof digest, 0) < 0) goto done;
    for (i = 0; i < 32; i++) { hex[i * 2] = H[digest[i] >> 4]; hex[i * 2 + 1] = H[digest[i] & 15]; }
    hex[64] = 0;
    ok = FlushFileBuffers(to) != 0;
done:
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    free(buf);
    return ok;
}

typedef struct {
    wchar_t path[SD_VAULT_PATH];
    unsigned long long size, mtime;
    long long at;
    char sha256[65];
    char by[SD_SID_SZ];     /* who asked: the person at the PC (their SID), "" = the contact, from the console */
} VaultMeta;

static int meta_write(const char* id, const VaultMeta* m) {
    wchar_t p[MAX_PATH];
    char path8[SD_VAULT_PATH * 3];
    FILE* f;
    if (!WideCharToMultiByte(CP_UTF8, 0, m->path, -1, path8, sizeof path8, NULL, NULL)) return 0;
    vault_file(id, L".txt", p);
    f = _wfopen(p, L"wb");
    if (!f) return 0;
    fprintf(f, "path=%s\nsize=%llu\nsha256=%s\nat=%lld\nmtime=%llu\nby=%s\n", path8, m->size, m->sha256, m->at, m->mtime, m->by);
    return fclose(f) == 0;
}

static int meta_read(const char* id, VaultMeta* m) {
    wchar_t p[MAX_PATH];
    char line[SD_VAULT_PATH * 3 + 16];
    FILE* f;
    memset(m, 0, sizeof *m);
    vault_file(id, L".txt", p);
    f = _wfopen(p, L"rb");
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (strncmp(line, "path=", 5) == 0) MultiByteToWideChar(CP_UTF8, 0, line + 5, -1, m->path, SD_VAULT_PATH);
        else if (strncmp(line, "size=", 5) == 0) m->size = _strtoui64(line + 5, NULL, 10);
        else if (strncmp(line, "sha256=", 7) == 0) sd_copy(m->sha256, sizeof m->sha256, line + 7);
        else if (strncmp(line, "at=", 3) == 0) m->at = _strtoi64(line + 3, NULL, 10);
        else if (strncmp(line, "mtime=", 6) == 0) m->mtime = _strtoui64(line + 6, NULL, 10);
        else if (strncmp(line, "by=", 3) == 0) sd_copy(m->by, sizeof m->by, line + 3);
    }
    fclose(f);
    return m->path[0] && strlen(m->sha256) == 64;
}

/* Take the file away through the handle it was read through. 1 = it is gone (or will be the
 * moment the last program lets go of it). */
static int delete_by_handle(HANDLE h) {
    struct { ULONG Flags; } ex;
    FILE_DISPOSITION_INFO di;
    FILE_BASIC_INFO bi;
    ex.Flags = 0x1 | 0x2 | 0x10;      /* FILE_DISPOSITION_DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE */
    if (SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21 /* FileDispositionInfoEx */, &ex, sizeof ex)) return 1;
    if (GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof bi) && (bi.FileAttributes & FILE_ATTRIBUTE_READONLY)) {
        bi.FileAttributes &= ~(DWORD)FILE_ATTRIBUTE_READONLY;
        if (!bi.FileAttributes) bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi);
    }
    di.DeleteFile = TRUE;
    return SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di) != 0;
}

/* Put the file at `path` (UTF-8, "C:\..." or as the kernel names it) away. 0 = it is in the
 * vault and gone from its place; `id` (17 bytes) names it from now on. */
/* May the person whose token this is take this file away themselves? Asked for what the page
 * of the PC asks: the monitoring process moves a file for a person only when that person could
 * have deleted it - by the file's own access list, or by its folder's. `h` = the file, open. */
static HANDLE open_parent(const wchar_t* path, const wchar_t** leaf);

/* does this person's token have this right on what the handle is open on? */
static int may(HANDLE h, HANDLE token, DWORD right) {
    static GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    SECURITY_INFORMATION what = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    PSECURITY_DESCRIPTOR sd = NULL;
    PRIVILEGE_SET ps;
    DWORD pslen = sizeof ps, granted = 0;
    BOOL ok = FALSE;
    if (GetSecurityInfo(h, SE_FILE_OBJECT, what, NULL, NULL, NULL, NULL, &sd) != ERROR_SUCCESS || !sd) return 0;
    if (!AccessCheck(sd, token, right, &map, &ps, &pslen, &granted, &ok)) ok = FALSE;
    LocalFree(sd);
    return ok != FALSE;
}

static int could_delete(HANDLE h, const wchar_t* path, HANDLE token) {
    const wchar_t* leaf = NULL;
    wchar_t again[SD_VAULT_PATH];
    HANDLE dir;
    int ok;
    if (may(h, token, DELETE)) return 1;
    /* the folder itself, held open (so it is this folder and stays it), not whatever stands at its name */
    dir = open_parent(path, &leaf);
    if (dir == INVALID_HANDLE_VALUE) return 0;
    ok = may(dir, token, FILE_DELETE_CHILD) && final_path(h, again, SD_VAULT_PATH) && _wcsicmp(again, path) == 0;
    CloseHandle(dir);
    return ok;
}

int vault_put(const char* path, char* id, char* why, int whysz) { return vault_put_for(path, NULL, "", id, why, whysz); }

/* The same for the person at the PC: `token` = who asks (an impersonation token; NULL = the
 * contact, whose word needs no such check), `by` = their SID, kept with the file. */
int vault_put_for(const char* path, void* token, const char* by, char* id, char* why, int whysz) {
    wchar_t named[SD_VAULT_PATH], opened[SD_VAULT_PATH], lng[SD_VAULT_PATH + 8], bin[MAX_PATH], tmp[MAX_PATH], txt[MAX_PATH];
    BY_HANDLE_FILE_INFORMATION bh;
    ULARGE_INTEGER freeb;
    VaultMeta m;
    HANDLE h, out;
    const char* no;
    unsigned long long copied = 0;
    DWORD err;
    int stopped;
    id[0] = 0;
    if (!vault_ready()) { say(why, whysz, "vault: no place to keep files on this PC"); return -1; }
    if (!named_path(path, named, SD_VAULT_PATH)) { say(why, whysz, "vault: not a place on this PC's disks"); return -1; }
    if ((no = protected_place(named)) != NULL) { say(why, whysz, "%s", no); return -1; }       /* said before Windows itself refuses the open */
    long_form(named, lng, SD_VAULT_PATH + 8);
    /* the name itself, not what a link at that name points to */
    h = CreateFileW(lng, GENERIC_READ | DELETE | FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        if (token) say(why, whysz, SD_VAULT_NOT_YOURS);
        else if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND || err == ERROR_INVALID_NAME) say(why, whysz, "vault: no such file");
        else say(why, whysz, "vault: could not be opened (err=%lu)", err);
        return -1;
    }
    if (!GetFileInformationByHandle(h, &bh)) { say(why, whysz, "vault: could not be read (err=%lu)", GetLastError()); goto fail; }
    /* Asked from the page of the PC: before anything is said about the file, it must be one this
     * person could have taken away themselves. Until then there is one answer, whatever is or is
     * not at that place - the monitoring process sees every folder, the person asking may not. */
    if (token && ((bh.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) || !final_path(h, opened, SD_VAULT_PATH)
                  || _wcsicmp(opened, named) != 0 || !could_delete(h, opened, (HANDLE)token))) {
        say(why, whysz, SD_VAULT_NOT_YOURS);
        goto fail;
    }
    if (bh.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { say(why, whysz, "vault: a folder, not a file"); goto fail; }
    if (bh.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { say(why, whysz, "vault: a link, not a file"); goto fail; }
    /* ...and no folder on the way to it is a link either: what was opened is the place that was named */
    if (!final_path(h, opened, SD_VAULT_PATH)) { say(why, whysz, "vault: not a place on this PC's disks"); goto fail; }
    if (_wcsicmp(opened, named) != 0) { say(why, whysz, "vault: a link, not a file"); goto fail; }
    if ((no = protected_file(opened)) != NULL) { say(why, whysz, "%s", no); goto fail; }
    if (!runs(h, opened)) { say(why, whysz, "vault: not a file that runs"); goto fail; }
    memset(&m, 0, sizeof m);
    wcscpy(m.path, opened);
    sd_copy(m.by, sizeof m.by, by ? by : "");
    m.size = ((unsigned long long)bh.nFileSizeHigh << 32) | bh.nFileSizeLow;
    m.mtime = ((unsigned long long)bh.ftLastWriteTime.dwHighDateTime << 32) | bh.ftLastWriteTime.dwLowDateTime;
    m.at = sd_unix_now();
    if (m.size > SD_VAULT_MAX_FILE) { say(why, whysz, "vault: too large (%llu MB)", m.size >> 20); goto fail; }
    if (vault_bytes() + m.size > SD_VAULT_MAX_ALL
        || (GetDiskFreeSpaceExW(g_vdir, &freeb, NULL, NULL) && freeb.QuadPart < m.size + SD_VAULT_SPARE)) {
        say(why, whysz, "vault: no room");
        goto fail;
    }
    /* for a person: the programs they run from it themselves, no others (one that somebody else
     * runs keeps the file in use, and it stays where it is) */
    stopped = token ? stops_end_own(by, opened) : stop_running(opened);
    if (stopped < 0) { say(why, whysz, "vault: in use (a program running from it could not be stopped)"); goto fail; }

    new_id(id);
    vault_file(id, L".tmp", tmp);
    vault_file(id, L".bin", bin);
    vault_file(id, L".txt", txt);
    out = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE) { say(why, whysz, "vault: could not be kept (err=%lu)", GetLastError()); id[0] = 0; goto fail; }
    if (!crypt_copy(h, out, 0, m.sha256, &copied) || copied != m.size) {
        err = GetLastError();
        CloseHandle(out);
        DeleteFileW(tmp);
        say(why, whysz, "vault: could not be read (err=%lu)", err);
        id[0] = 0;
        goto fail;
    }
    CloseHandle(out);
    if (!MoveFileExW(tmp, bin, 0) || !meta_write(id, &m)) {
        err = GetLastError();
        DeleteFileW(tmp); DeleteFileW(bin); DeleteFileW(txt);
        say(why, whysz, "vault: could not be kept (err=%lu)", err);
        id[0] = 0;
        goto fail;
    }
    if (!delete_by_handle(h)) {
        err = GetLastError();
        DeleteFileW(bin); DeleteFileW(txt);
        say(why, whysz, "vault: in use (err=%lu)", err);
        id[0] = 0;
        goto fail;
    }
    CloseHandle(h);
    say(why, whysz, "vault: put %s %s %llu stopped=%d", id, m.sha256, m.size, stopped);
    sd_log("vault: a file was put away as %s (%llu bytes, %d program(s) stopped)", id, m.size, stopped);
    return 0;
fail:
    CloseHandle(h);
    return -1;
}

/* Open the folder a file is to be put back into, and make sure it is the folder that was named
 * (no link on the way). A folder that is gone is not made again: made by its name, as SYSTEM,
 * it could come to stand wherever a link on the way points. INVALID_HANDLE_VALUE = it is not. */
static HANDLE open_parent(const wchar_t* path, const wchar_t** leaf) {
    wchar_t dir[SD_VAULT_PATH], lng[SD_VAULT_PATH + 8], opened[SD_VAULT_PATH];
    const wchar_t* slash = wcsrchr(path, L'\\');
    BY_HANDLE_FILE_INFORMATION bh;
    HANDLE d;
    size_t n;
    if (!slash || !slash[1]) return INVALID_HANDLE_VALUE;
    n = (size_t)(slash - path);
    if (n < 2 || n >= SD_VAULT_PATH - 1) return INVALID_HANDLE_VALUE;
    memcpy(dir, path, n * sizeof(wchar_t));
    dir[n] = 0;
    if (n == 2) { dir[2] = L'\\'; dir[3] = 0; }                /* "C:" -> "C:\" */
    *leaf = slash + 1;
    long_form(dir, lng, SD_VAULT_PATH + 8);
    /* held without sharing for delete: nobody renames or replaces it while the file is written */
    d = CreateFileW(lng, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_ADD_FILE | READ_CONTROL | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (d == INVALID_HANDLE_VALUE) return d;
    if (!GetFileInformationByHandle(d, &bh) || !(bh.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (bh.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        || !final_path(d, opened, SD_VAULT_PATH) || _wcsicmp(opened, dir) != 0) {
        CloseHandle(d);
        SetLastError(ERROR_CANT_ACCESS_FILE);
        return INVALID_HANDLE_VALUE;
    }
    return d;
}

/* Put the file `id` back where it was. 0 = it is there again and out of the vault. */
int vault_back(const char* id, char* why, int whysz) { return vault_back_for(id, NULL, NULL, why, whysz); }

/* ...for the person at the PC (`token`, and `by` = their SID): only what they put away
 * themselves, and only into a folder they could put a file into themselves. */
int vault_back_for(const char* id, void* token, const char* by, char* why, int whysz) {
    wchar_t bin[MAX_PATH], txt[MAX_PATH];
    const wchar_t* leaf = NULL;
    const char* no;
    VaultMeta m;
    HANDLE in, dir, out = NULL;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    NTSTATUS st;
    FILETIME ft;
    char hex[65];
    unsigned long long copied = 0;
    if (!vault_ready() || !id_ok(id) || !meta_read(id, &m)) { say(why, whysz, "vault: not in the vault"); return -1; }
    if (by && (!by[0] || strcmp(m.by, by) != 0)) { say(why, whysz, "vault: not yours to put back"); return -1; }
    if ((no = protected_file(m.path)) != NULL) { say(why, whysz, "%s", no); return -1; }
    vault_file(id, L".bin", bin);
    vault_file(id, L".txt", txt);
    in = CreateFileW(bin, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (in == INVALID_HANDLE_VALUE) { say(why, whysz, "vault: not in the vault"); return -1; }
    dir = open_parent(m.path, &leaf);
    if (dir == INVALID_HANDLE_VALUE) {
        say(why, whysz, GetLastError() == ERROR_CANT_ACCESS_FILE ? "vault: its folder is a link now" : "vault: its folder is gone (err=%lu)", GetLastError());
        CloseHandle(in);
        return -1;
    }
    if (token && !may(dir, (HANDLE)token, FILE_ADD_FILE)) {
        say(why, whysz, "vault: not yours to put back");
        CloseHandle(dir); CloseHandle(in);
        return -1;
    }
    /* by a name inside the folder that is held: no part of the way can be swapped any more */
    name.Buffer = (PWSTR)leaf;
    name.Length = (USHORT)(wcslen(leaf) * sizeof(wchar_t));
    name.MaximumLength = name.Length;
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, dir, NULL);
    st = NtCreateFile(&out, GENERIC_WRITE | DELETE | SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, 0, FILE_CREATE,
                      FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_SEQUENTIAL_ONLY, NULL, 0);
    if (st < 0) {
        if ((ULONG)st == 0xC0000035UL) say(why, whysz, "vault: something is at its place");          /* STATUS_OBJECT_NAME_COLLISION */
        else say(why, whysz, "vault: could not be put back (status=0x%08lx)", (unsigned long)st);
        CloseHandle(dir); CloseHandle(in);
        return -1;
    }
    if (!crypt_copy(in, out, 1, hex, &copied) || copied != m.size || strcmp(hex, m.sha256) != 0) {
        delete_by_handle(out);
        CloseHandle(out); CloseHandle(dir); CloseHandle(in);
        say(why, whysz, "vault: what was kept is damaged");
        return -1;
    }
    ft.dwLowDateTime = (DWORD)(m.mtime & 0xffffffffu);
    ft.dwHighDateTime = (DWORD)(m.mtime >> 32);
    if (m.mtime) SetFileTime(out, NULL, NULL, &ft);
    CloseHandle(out); CloseHandle(dir); CloseHandle(in);
    DeleteFileW(bin);
    DeleteFileW(txt);
    say(why, whysz, "vault: back %s", id);
    sd_log("vault: %s was put back where it was", id);
    return 0;
}

/* Delete the file `id` for good. 0 = it is gone. */
int vault_drop(const char* id, char* why, int whysz) {
    wchar_t bin[MAX_PATH], txt[MAX_PATH];
    if (!vault_ready() || !id_ok(id)) { say(why, whysz, "vault: not in the vault"); return -1; }
    vault_file(id, L".bin", bin);
    vault_file(id, L".txt", txt);
    if (GetFileAttributesW(bin) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(txt) == INVALID_FILE_ATTRIBUTES) { say(why, whysz, "vault: not in the vault"); return -1; }
    if ((!DeleteFileW(bin) && GetLastError() != ERROR_FILE_NOT_FOUND) || (!DeleteFileW(txt) && GetLastError() != ERROR_FILE_NOT_FOUND)) {
        say(why, whysz, "vault: could not be deleted (err=%lu)", GetLastError());
        return -1;
    }
    say(why, whysz, "vault: dropped %s", id);
    sd_log("vault: %s was deleted for good", id);
    return 0;
}

/* Why the file at this place is never to be touched ("vault: part of Windows", "vault: part of
 * sheepdog", "vault: not a place on this PC's disks"), or NULL. For the list of programs that are
 * not to start (stops.c), which leaves the same files alone. */
const char* vault_untouchable(const char* path) {
    wchar_t named[SD_VAULT_PATH];
    if (!named_path(path, named, SD_VAULT_PATH)) return "vault: not a place on this PC's disks";
    vault_ready();
    return protected_file(named);
}

/* What is in the vault, for the page of the PC, as a JSON list: what this person (`sid`) put
 * away themselves. Returns its length; "[]" when there is nothing. */
int vault_json_for(const char* sid, char* out, int cap) {
    wchar_t find[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int len = 0, n = 0;
    if (cap < 3) return 0;
    out[len++] = '[';
    if (vault_ready()) {
        _snwprintf(find, MAX_PATH, L"%ls\\*.txt", g_vdir);
        find[MAX_PATH - 1] = 0;
        h = FindFirstFileW(find, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                char id[40], path8[SD_VAULT_PATH * 3], esc[SD_VAULT_PATH * 6];
                VaultMeta m;
                size_t l = wcslen(fd.cFileName);
                int mine;
                if (l < 12 || l > 36 || !WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, (int)l - 4, id, sizeof id - 1, NULL, NULL)) continue;
                id[l - 4] = 0;
                if (!id_ok(id) || !meta_read(id, &m)) continue;
                mine = sid && sid[0] && strcmp(m.by, sid) == 0;
                if (!mine) continue;         /* what the contact put away, or another person of this PC, is not this person's to see here */
                if (!WideCharToMultiByte(CP_UTF8, 0, m.path, -1, path8, sizeof path8, NULL, NULL)) continue;
                sd_json_escape(esc, sizeof esc, path8);
                if (cap - len < (int)strlen(esc) + 120) break;
                len += snprintf(out + len, (size_t)(cap - len), "%s{\"i\":\"%s\",\"p\":\"%s\",\"a\":%lld,\"z\":%llu,\"m\":%d}", n ? "," : "", id, esc, m.at, m.size, mine);
                n++;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    out[len++] = ']';
    out[len] = 0;
    return len;
}

/* The management server's word: "put <place>", "back <id>" or "drop <id>". 0 = done. */
int vault_command(const char* args, char* why, int whysz) {
    char id[17];
    if (strncmp(args, "put ", 4) == 0) return vault_put(args + 4, id, why, whysz);
    if (strncmp(args, "back ", 5) == 0) return vault_back(args + 5, why, whysz);
    if (strncmp(args, "drop ", 5) == 0) return vault_drop(args + 5, why, whysz);
    say(why, whysz, "vault: bad request");
    return -1;
}

/* ---- as a part (modules.c) ---- */
/* the contact, from the console: a program file is put away, put back or deleted */
static int vault_cmd(const char* id, const char* args, char* detail, int dsz) { (void)id; return vault_command(args, detail, dsz); }
/* the person at the PC, from its page (ask.c) */
static int vault_ask_keep(const SdAsk* a, char* why, int cap) {
    char id[17];
    return vault_put_for(a->what, a->token, a->sid, id, why, cap);
}
static int vault_ask_back(const SdAsk* a, char* why, int cap) { return vault_back_for(a->what, a->token, a->sid, why, cap); }
static int vault_ask_list(const char* sid, char* out, int cap) {
    int len = snprintf(out, (size_t)cap, "\"kept\":");
    return len + vault_json_for(sid, out + len, cap - len);
}
static const SdCommandKind VAULT_COMMANDS[] = { { "vault", vault_cmd, 0 }, { NULL, NULL, 0 } };
static const SdAskVerb VAULT_ASKS[] = {
    { "keep", SD_ASK_DO, vault_ask_keep },
    { "back", SD_ASK_DO, vault_ask_back },
    { NULL, 0, NULL }
};
const SdModule sd_mod_vault = { "vault", NULL, NULL, NULL, NULL, VAULT_COMMANDS, VAULT_ASKS, vault_ask_list };
