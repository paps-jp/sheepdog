/* sheepdog-setup.exe: the whole package in one signed file.
 *
 *   double-click  ->  UAC  ->  the files are unpacked into a folder only administrators
 *   can write  ->  sheepdogw.exe setup runs from there  ->  the folder is removed.
 *
 * The package (sheepdog.exe, sheepdogw.exe, rules, driver, server.txt) sits in this exe
 * as one resource, so it is covered by this exe's signature. Nothing is unzipped by hand
 * and no script is run.
 *
 * A personal setup link (the console's "案内") hands out this same file under a name that
 * carries the person's registration code: sheepdog-setup-1.0.0-<26 symbols>.exe. The bytes
 * are the same for everybody, which is why the signature holds; the code is read from the
 * file name and passed on as enroll.txt (install.c: sd_package_code). When the name was
 * changed, setup simply asks for a code as it always did.
 *
 *   sheepdog-setup.exe                    the window (asks for elevation)
 *   sheepdog-setup.exe --quiet            no window; must already be elevated (roll-out tools).
 *        [--server URL] [--token CODE]    With --quiet these are handed on to the installer as they
 *        [--allow-http]                   are; a --token given here wins over one in the file name.
 *   sheepdog-setup.exe --extract-to DIR   only unpack into a new folder DIR (to look at what
 *                                         a release holds; installs nothing, needs no rights)
 *
 * Self-contained: plain Win32, static CRT, no code shared with the agent.
 * Built by scripts\build-setup.bat (the payload is given at build time). */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

#define STUB_PAYLOAD_ID   100
#define STUB_MAX_FILES    64
#define STUB_CODE_LEN     26
/* the console's alphabet for codes: no 0/O/1/I/L (server/app/security.py) */
#define STUB_CODE_ALPHABET "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

/* exit codes of this program itself (the installer's own codes pass through unchanged) */
#define STUB_E_USAGE     64
#define STUB_E_PAYLOAD   65    /* the package inside is missing or damaged */
#define STUB_E_STAGE     66    /* could not make the working folder or write into it */
#define STUB_E_ELEVATE   67    /* the person said no at the UAC prompt, or --quiet without rights */
#define STUB_E_START     68    /* the installer inside did not start */

/* ------------------------------------------------------------------ the code in the name */

/* The registration code carried by this file's name, or 0 when there is none.
 * A code is a run of exactly 26 letters/digits of the console's alphabet, standing alone
 * (the browser's " (1)" and the version in front of it are other runs). Case is ignored:
 * the code itself is all upper case and the name may have been retyped. */
static int stub_code_from_name(const wchar_t* path, char* out, int outsz) {
    const wchar_t* base = path;
    const wchar_t* p;
    const wchar_t* end;
    out[0] = 0;
    for (p = path; *p; p++) if (*p == L'\\' || *p == L'/') base = p + 1;
    end = base + wcslen(base);
    for (p = end; p > base; p--) if (p[-1] == L'.') { end = p - 1; break; }   /* drop the extension */
    p = base;
    while (p < end) {
        const wchar_t* s;
        int n = 0, ok = 1;
        while (p < end && !((*p >= L'0' && *p <= L'9') || (*p >= L'A' && *p <= L'Z') || (*p >= L'a' && *p <= L'z'))) p++;
        s = p;
        while (p < end && ((*p >= L'0' && *p <= L'9') || (*p >= L'A' && *p <= L'Z') || (*p >= L'a' && *p <= L'z'))) { p++; n++; }
        if (n != STUB_CODE_LEN || n >= outsz) continue;
        for (n = 0; n < STUB_CODE_LEN; n++) {
            char c = (char)s[n];
            if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
            if (!strchr(STUB_CODE_ALPHABET, c)) { ok = 0; break; }
            out[n] = c;
        }
        if (ok) { out[STUB_CODE_LEN] = 0; return 1; }
        out[0] = 0;
    }
    return 0;
}

/* ------------------------------------------------------------------ the package inside
 *
 *   "SDPK1\0\0\0"  u32 count  { u16 pathlen, path, u32 size, bytes } * count
 *
 * Little endian, paths in ASCII with / between folders, relative to the package folder.
 * Written by scripts\make-setup-exe.ps1. */

static const char STUB_MAGIC[8] = { 'S', 'D', 'P', 'K', '1', 0, 0, 0 };

/* A value we are willing to put on the installer's command line: letters, digits and
 * the few signs an address or a code is made of. No space, no quote, nothing to escape. */
static int stub_arg_ok(const wchar_t* v, int maxlen) {
    int n = 0;
    if (!v || !*v) return 0;
    for (; *v; v++, n++) {
        wchar_t c = *v;
        if (n >= maxlen) return 0;
        if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z')
              || c == L'.' || c == L'-' || c == L'_' || c == L':' || c == L'/' || c == L'~')) return 0;
    }
    return 1;
}

/* a path we are willing to create under the working folder */
static int stub_path_ok(const char* rel, int len) {
    int i, seg = 0;
    if (len <= 0 || len > 120) return 0;
    for (i = 0; i < len; i++) {
        char c = rel[i];
        if (c == '/') {
            if (seg == 0) return 0;                 /* leading / or // */
            seg = 0;
            continue;
        }
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '.' || c == '-' || c == '_')) return 0;
        if (c == '.' && seg == 0) return 0;         /* no ".", "..", or hidden names */
        seg++;
    }
    return seg > 0 && rel[len - 1] != '.';          /* not a folder, no trailing dot (Windows drops it) */
}

typedef struct { const char* path; int pathlen; const BYTE* data; DWORD size; } StubEntry;

/* Reads the table of the package. Everything is checked before anything is written:
 * returns the number of files, or -1 when the package is not exactly what it should be. */
static int stub_parse(const BYTE* p, DWORD size, StubEntry* out, int max) {
    DWORD off = 12, count, i;
    int j;
    if (!p || size < 12 || memcmp(p, STUB_MAGIC, 8) != 0) return -1;
    memcpy(&count, p + 8, 4);
    if (count == 0 || count > (DWORD)max) return -1;
    for (i = 0; i < count; i++) {
        WORD plen;
        DWORD fsize;
        if (size - off < 2) return -1;
        memcpy(&plen, p + off, 2); off += 2;
        if (size - off < plen) return -1;
        out[i].path = (const char*)(p + off); out[i].pathlen = plen; off += plen;
        if (!stub_path_ok(out[i].path, plen)) return -1;
        if (size - off < 4) return -1;
        memcpy(&fsize, p + off, 4); off += 4;
        if (size - off < fsize) return -1;
        out[i].data = p + off; out[i].size = fsize; off += fsize;
        for (j = 0; j < (int)i; j++)                 /* the same name twice (any case) */
            if (out[j].pathlen == plen && _strnicmp(out[j].path, out[i].path, plen) == 0) return -1;
    }
    return off == size ? (int)count : -1;            /* nothing may follow the last file */
}

static int stub_has(const StubEntry* e, int n, const char* rel) {
    int i, len = (int)strlen(rel);
    for (i = 0; i < n; i++) if (e[i].pathlen == len && _strnicmp(e[i].path, rel, len) == 0) return 1;
    return 0;
}

static int stub_write(const wchar_t* path, const BYTE* data, DWORD size) {
    DWORD done = 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = (size == 0 || WriteFile(h, data, size, &done, NULL)) && done == size;
    CloseHandle(h);
    return ok ? 1 : 0;
}

/* Writes the files under dir (which exists and is empty). 1 = all written. */
static int stub_unpack(const StubEntry* e, int n, const wchar_t* dir) {
    wchar_t path[MAX_PATH];
    int i, k;
    for (i = 0; i < n; i++) {
        int len = _snwprintf(path, MAX_PATH, L"%s\\", dir);
        if (len < 0 || len + e[i].pathlen >= MAX_PATH - 1) return 0;
        for (k = 0; k < e[i].pathlen; k++) {
            char c = e[i].path[k];
            if (c == '/') {                          /* a folder of the package: make it */
                path[len + k] = 0;
                if (!CreateDirectoryW(path, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return 0;
                c = '\\';
            }
            path[len + k] = (wchar_t)c;
        }
        path[len + e[i].pathlen] = 0;
        if (!stub_write(path, e[i].data, e[i].size)) return 0;
    }
    return 1;
}

/* Removes the working folder with everything in it. Only ever given a folder this
 * program made; a folder inside it that is a link is removed, not followed. */
static void stub_remove_tree(const wchar_t* dir) {
    wchar_t pat[MAX_PATH], path[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (_snwprintf(pat, MAX_PATH, L"%s\\*", dir) < 0) return;
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (_snwprintf(path, MAX_PATH, L"%s\\%s", dir, fd.cFileName) < 0) continue;
            path[MAX_PATH - 1] = 0;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                stub_remove_tree(path);
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(path);
            else {
                SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
                if (!DeleteFileW(path)) MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!RemoveDirectoryW(dir)) MoveFileExW(dir, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
}

#ifndef SD_STUB_TEST
/* ------------------------------------------------------------------ the program */

static int g_quiet;
static wchar_t g_pass[700];     /* what --quiet hands on to the installer, already checked */

/* This file stands by itself (nothing of the agent is linked into it), so its few sentences are
 * here in their three languages: the one Windows shows this person its own windows in, English
 * when that is neither Japanese nor Korean. (The installer it starts has src\lang.c.) */
static const wchar_t* stub_w(const wchar_t* en, const wchar_t* ja, const wchar_t* ko) {
    switch (GetUserDefaultUILanguage() & 0x3ff) {
        case 0x11: return ja;
        case 0x12: return ko;
        default:   return en;
    }
}

static void stub_say(const wchar_t* text) {
    if (g_quiet) return;
    MessageBoxW(NULL, text, stub_w(L"sheepdog Setup", L"sheepdog のセットアップ", L"sheepdog 설치"), MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
}

static int stub_elevated(void) {
    HANDLE tok;
    TOKEN_ELEVATION te;
    DWORD n = 0;
    int yes = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 0;
    if (GetTokenInformation(tok, TokenElevation, &te, sizeof te, &n)) yes = te.TokenIsElevated != 0;
    CloseHandle(tok);
    return yes;
}

static int stub_payload(StubEntry* e, int max) {
    HRSRC r = FindResourceW(NULL, MAKEINTRESOURCEW(STUB_PAYLOAD_ID), (LPCWSTR)RT_RCDATA);
    HGLOBAL g = r ? LoadResource(NULL, r) : NULL;
    const BYTE* p = g ? (const BYTE*)LockResource(g) : NULL;
    int n = p ? stub_parse(p, SizeofResource(NULL, r), e, max) : -1;
    /* a release always holds these; without them the installer inside cannot run */
    if (n > 0 && !(stub_has(e, n, "sheepdogw.exe") && stub_has(e, n, "sheepdog.exe") && stub_has(e, n, "rules/sheepdog.rules"))) n = -1;
    return n;
}

/* Runs a program and waits. Returns its exit code, or -1 when it did not start. */
static int stub_run(const wchar_t* exe, const wchar_t* args, const wchar_t* dir) {
    wchar_t cmd[MAX_PATH + 800];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD code = (DWORD)-1;
    int n = _snwprintf(cmd, MAX_PATH + 800, L"\"%s\" %s", exe, args);
    if (n < 0 || n >= MAX_PATH + 800) return -1;
    ZeroMemory(&si, sizeof si); si.cb = sizeof si;
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi)) return -1;
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (int)code;
}

/* The elevated half: unpack into a folder under Program Files (it inherits that folder's
 * permissions: administrators write, everybody else only reads, so nothing can be swapped
 * between unpacking and running), run the installer from there, clean up. */
static int stub_install(const wchar_t* self, const StubEntry* e, int n) {
    wchar_t stage[MAX_PATH], exe[MAX_PATH], path[MAX_PATH];
    PWSTR pf = NULL;
    char code[STUB_CODE_LEN + 4];
    int rc, tries;

    if (FAILED(SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, NULL, &pf)) || !pf) return STUB_E_STAGE;
    for (tries = 0; ; tries++) {
        _snwprintf(stage, MAX_PATH, L"%s\\sheepdog-setup-%08lx%04x", pf, GetTickCount(), (unsigned)((GetCurrentProcessId() + tries) & 0xffff));
        stage[MAX_PATH - 1] = 0;
        if (CreateDirectoryW(stage, NULL)) break;           /* must be new: never unpack into a folder that was there */
        if (GetLastError() != ERROR_ALREADY_EXISTS || tries >= 8) { CoTaskMemFree(pf); return STUB_E_STAGE; }
    }
    CoTaskMemFree(pf);

    rc = STUB_E_STAGE;
    if (stub_unpack(e, n, stage)) {
        /* the person's code, when this file still has the name the console gave it.
         * A release never holds an enroll.txt of its own (make-setup-exe.ps1 refuses one). */
        if (stub_code_from_name(self, code, sizeof code) && !stub_has(e, n, "enroll.txt")) {
            strcat(code, "\r\n");
            _snwprintf(path, MAX_PATH, L"%s\\enroll.txt", stage); path[MAX_PATH - 1] = 0;
            stub_write(path, (const BYTE*)code, (DWORD)strlen(code));   /* without it setup asks for a code */
        }
        _snwprintf(exe, MAX_PATH, L"%s\\sheepdogw.exe", stage); exe[MAX_PATH - 1] = 0;
        rc = stub_run(exe, g_quiet ? g_pass : L"setup", stage);
        if (rc == -1) rc = STUB_E_START;
    }
    stub_remove_tree(stage);
    return rc;
}

/* The first half, for a person: ask for elevation and wait for the elevated copy. */
static int stub_relaunch(const wchar_t* self) {
    SHELLEXECUTEINFOW sei;
    DWORD code = (DWORD)STUB_E_ELEVATE;
    ZeroMemory(&sei, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas";
    sei.lpFile = self;
    sei.lpParameters = L"--elevated";
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        if (GetLastError() == ERROR_CANCELLED)
            stub_say(stub_w(
                L"To install sheepdog, you need to choose \"Yes\" when Windows asks \"Do you want to allow this app to make changes to your device?\"\n\n"
                L"Open this file again. If you are asked for an administrator password, ask your administrator.",
                L"sheepdog を入れるには、「このアプリがデバイスに変更を加えることを許可しますか?」で「はい」を押す必要があります。\n\n"
                L"もう一度このファイルを開いてください。管理者のパスワードを聞かれたときは、担当者に頼んでください。",
                L"sheepdog를 설치하려면 \"이 앱이 디바이스를 변경할 수 있도록 허용하시겠어요?\"에서 \"예\"를 눌러야 합니다.\n\n"
                L"이 파일을 다시 열어 주세요. 관리자 암호를 물으면 담당자에게 부탁해 주세요."));
        else stub_say(stub_w(L"Setup could not be started. Try again, and if it still fails, tell your administrator.",
                             L"セットアップを始められませんでした。もう一度試して、だめなら担当者に知らせてください。",
                             L"설치를 시작하지 못했습니다. 다시 시도해도 안 되면 담당자에게 알려 주세요."));
        return STUB_E_ELEVATE;
    }
    WaitForSingleObject(sei.hProcess, INFINITE);
    GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);
    return (int)code;
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, PWSTR cmdline, int show) {
    static StubEntry entries[STUB_MAX_FILES];
    wchar_t self[MAX_PATH];
    const wchar_t* extract_to = NULL;
    int argc = 0, i, n, elevated_arg = 0, passed = 0, has_http = 0, has_server = 0, has_token = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    (void)inst; (void)prev; (void)cmdline; (void)show;

    /* this file is opened from a Downloads folder, with rights: load DLLs from System32 only
     * (the import table is covered by /DEPENDENTLOADFLAG, later loads by this call) */
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);

    wcscpy(g_pass, L"setup --quiet");
    for (i = 1; argv && i < argc; i++) {
        if (_wcsicmp(argv[i], L"--quiet") == 0) g_quiet = 1;
        else if (_wcsicmp(argv[i], L"--elevated") == 0) elevated_arg = 1;
        else if (_wcsicmp(argv[i], L"--extract-to") == 0 && i + 1 < argc) { extract_to = argv[++i]; g_quiet = 1; }
        /* each of the three at most once, checked before it is added: g_pass is sized for exactly that */
        else if (_wcsicmp(argv[i], L"--allow-http") == 0) {
            if (has_http++) return STUB_E_USAGE;
            wcscat(g_pass, L" --allow-http");
            passed++;
        }
        else if ((_wcsicmp(argv[i], L"--server") == 0 || _wcsicmp(argv[i], L"--token") == 0) && i + 1 < argc
                 && stub_arg_ok(argv[i + 1], 256)) {
            int server = _wcsicmp(argv[i], L"--server") == 0;
            if (server ? has_server++ : has_token++) return STUB_E_USAGE;
            wcscat(g_pass, server ? L" --server " : L" --token ");
            wcscat(g_pass, argv[++i]);
            passed++;
        }
        else return STUB_E_USAGE;
    }
    /* the installer's own options are for tools, not for the window */
    if (passed && (!g_quiet || extract_to)) return STUB_E_USAGE;
    if (!GetModuleFileNameW(NULL, self, MAX_PATH) || GetLastError() == ERROR_INSUFFICIENT_BUFFER) return STUB_E_START;

    n = stub_payload(entries, STUB_MAX_FILES);
    if (n < 0) {
        stub_say(stub_w(L"This file is damaged. Please get it again.", L"このファイルは壊れています。受け取り直してください。", L"이 파일은 손상되었습니다. 다시 받아 주세요."));
        return STUB_E_PAYLOAD;
    }
    if (extract_to) {
        if (!CreateDirectoryW(extract_to, NULL)) return STUB_E_STAGE;       /* a new folder only */
        return stub_unpack(entries, n, extract_to) ? 0 : STUB_E_STAGE;
    }
    if (stub_elevated()) return stub_install(self, entries, n);
    if (g_quiet || elevated_arg) {
        /* --quiet is for tools that already run with rights; and the elevated copy
         * must never ask again in a loop */
        stub_say(stub_w(L"It could not be run as an administrator. Please tell your administrator.",
                        L"管理者として実行できませんでした。担当者に知らせてください。",
                        L"관리자 권한으로 실행하지 못했습니다. 담당자에게 알려 주세요."));
        return STUB_E_ELEVATE;
    }
    return stub_relaunch(self);
}
#endif
