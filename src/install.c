/* Put sheepdog on a PC and take it off again.
 *
 *   %ProgramFiles%\sheepdog\
 *       sheepdog.exe            service + command line
 *       sheepdogw.exe           tray + setup window (no console window)
 *       rules\sheepdog.rules
 *       driver\                 kernel sensor package (inf / cat / sys), optional
 *       status.json             state for the tray (readable by users)
 *       recent.jsonl            the newest detections, for the PC's own page (readable by users;
 *                               no command lines: see recent.c)
 *       settled.txt             which of them are settled at the console, as the console said it
 *                               (numbers only; recent.c, sd_settled_*)
 *       data\                   alerts + upload queue (SYSTEM and Administrators only:
 *                               alerts carry other users' command lines)
 *
 * Everything here needs Administrator. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include "gate.h"
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <aclapi.h>
#include <string.h>
#include <stdlib.h>

#define SD_SENSOR_SERVICE "sheepdogsensor"
#define SD_UNINSTALL_KEY  "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\sheepdog"

int sd_is_elevated(void) {
    HANDLE tok;
    TOKEN_ELEVATION te;
    DWORD n = 0;
    int r = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 0;
    if (GetTokenInformation(tok, TokenElevation, &te, sizeof te, &n)) r = te.TokenIsElevated != 0;
    CloseHandle(tok);
    return r;
}

int sd_install_dir(char* out, int outsz) {
    char pf[MAX_PATH];
    /* asked from the system, not read from an environment variable the caller controls */
    if (SHGetFolderPathA(NULL, CSIDL_PROGRAM_FILES, NULL, SHGFP_TYPE_CURRENT, pf) != S_OK || !pf[0]) return 0;
    snprintf(out, outsz, "%s\\sheepdog", pf);
    return 1;
}

static void self_dir(char* out, int outsz) {
    char* slash;
    GetModuleFileNameA(NULL, out, outsz);
    slash = strrchr(out, '\\');
    if (slash) *slash = 0;
}

static void say(SdProgressFn cb, void* ctx, const wchar_t* msg) { if (cb) cb(ctx, msg); }

int g_allow_http;

/* The package can carry its console's address in server.txt (first line), so
 * the same signed exe serves every deployment and nobody has to type a URL. */
/* First line of a text file of the package, without BOM and surrounding blanks.
 * Returns a pointer into `line`, or NULL when the file is not there. */
static char* package_line(const char* dir, const char* name, char* line, int linesz) {
    char path[MAX_PATH];
    char* p;
    char* e;
    FILE* f;
    snprintf(path, sizeof path, "%s\\%s", dir, name);
    f = fopen(path, "rb");
    if (!f) return NULL;
    if (!fgets(line, linesz, f)) line[0] = 0;
    fclose(f);
    p = line;
    if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF) p += 3;   /* BOM */
    while (*p == ' ' || *p == '\t') p++;
    for (e = p + strlen(p); e > p && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'); ) *--e = 0;
    return p;
}

static int package_server_in(const char* dir, char* out, int outsz) {
    char line[600];
    char* p = package_line(dir, "server.txt", line, sizeof line);
    out[0] = 0;
    if (!p) return 0;
    if (_strnicmp(p, "https://", 8) != 0 && _strnicmp(p, "http://", 7) != 0) return 0;
    sd_copy(out, outsz, p);
    return 1;
}

int sd_package_server(char* out, int outsz) {
    char dir[MAX_PATH];
    self_dir(dir, sizeof dir);
    return package_server_in(dir, out, outsz);
}

/* An installer handed out through a personal setup link (the console's "案内") carries
 * that person's registration code in enroll.txt (first line), so nobody types one.
 * The executables are the same signed files as in every other package.
 * Only letters, digits, - and _ are taken: the value goes into a request as it is. */
static int package_code_in(const char* dir, char* out, int outsz) {
    char line[200];
    char* p = package_line(dir, "enroll.txt", line, sizeof line);
    size_t i, n;
    out[0] = 0;
    if (!p) return 0;
    n = strlen(p);
    if (n < 8 || n > 128 || (int)n >= outsz) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-' || c == '_')) return 0;
    }
    sd_copy(out, outsz, p);
    return 1;
}

int sd_package_code(char* out, int outsz) {
    char dir[MAX_PATH];
    self_dir(dir, sizeof dir);
    return package_code_in(dir, out, outsz);
}

/* The registration sends a code and receives this PC's key: only over https,
 * except to this PC itself (development) or with --allow-http (lab). */
static int server_is_safe(const char* s) {
    const char* h;
    if (!s) return 0;
    if (_strnicmp(s, "https://", 8) == 0) return s[8] != 0;
    if (_strnicmp(s, "http://", 7) != 0) return 0;
    if (g_allow_http) return 1;
    h = s + 7;
    if (_strnicmp(h, "127.0.0.1", 9) != 0 && _strnicmp(h, "localhost", 9) != 0) return 0;
    if (h[9] != 0 && h[9] != ':' && h[9] != '/') return 0;
    /* "http://127.0.0.1:80@other.example/" names other.example: what stands before an @ is a
     * user name, not the host. Nothing here needs that form, so it is refused. */
    for (h += 9; *h && *h != '/' && *h != '?' && *h != '#'; h++) if (*h == '@') return 0;
    return 1;
}

int sd_server_is_safe(const char* s) { return server_is_safe(s); }

/* run a command with no window and wait for it. 0 = it ran to its end; *code = its exit code */
static int run_hidden(char* cmdline, DWORD timeout_ms, DWORD* code) {
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    int timed_out = 0;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    *code = (DWORD)-1;
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        sd_log("install: cannot run %s (err %lu)", cmdline, GetLastError());
        return -1;
    }
    if (WaitForSingleObject(pi.hProcess, timeout_ms) != WAIT_OBJECT_0) {
        sd_log("install: timed out: %s", cmdline);
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        timed_out = 1;
    }
    GetExitCodeProcess(pi.hProcess, code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return timed_out ? -1 : 0;
}

static void system_tool(char* out, int outsz, const char* exe) {
    char sys[MAX_PATH];
    GetSystemDirectoryA(sys, sizeof sys);
    snprintf(out, outsz, "%s\\%s", sys, exe);
}

/* ------------------------------ files ------------------------------ */

/* A file that is in use (this exe, a tray in another session) cannot be
 * overwritten or deleted, but it can be renamed. Such a file is moved out of
 * the way under a name nothing else will ever use, and only THAT name is left
 * to be deleted - so a delete-at-restart never hits a file installed later
 * under the real name. */
#define SD_ASIDE_MARK ".old-"
#define SD_NEW_MARK   ".new-"

static void unique_name(char* out, int outsz, const char* path, const char* mark) {
    static LONG seq;
    snprintf(out, outsz, "%s%s%lu-%ld", path, mark,
             (unsigned long)GetTickCount(), (long)InterlockedIncrement(&seq));
}

/* 1 = path is free now (the old file sits under *.old-* and goes when it can) */
static int set_aside(const char* path) {
    char old[MAX_PATH + 40];
    unique_name(old, sizeof old, path, SD_ASIDE_MARK);
    if (!MoveFileExA(path, old, 0)) return 0;
    if (!DeleteFileA(old)) MoveFileExA(old, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    return 1;
}

/* delete what earlier runs set aside (or left half-copied) and nobody uses any more */
static void sweep_marked(const char* dir) {
    static const char* const MARKS[] = { SD_ASIDE_MARK, SD_NEW_MARK };
    char pat[MAX_PATH], p[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int m;
    for (m = 0; m < 2; m++) {
        snprintf(pat, sizeof pat, "%s\\*%s*", dir, MARKS[m]);
        h = FindFirstFileA(pat, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            snprintf(p, sizeof p, "%s\\%s", dir, fd.cFileName);
            DeleteFileA(p);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
}

static void sweep_aside(const char* dir) {
    static const char* const SUBS[] = { "data", "rules", "driver" };
    char sub[MAX_PATH];
    int i;
    sweep_marked(dir);
    for (i = 0; i < 3; i++) { snprintf(sub, sizeof sub, "%s\\%s", dir, SUBS[i]); sweep_marked(sub); }
}

/* The new file is first copied next to its destination under a temporary name;
 * only when that worked is the old one touched. So a copy that fails (the
 * source went away, the disk is full) leaves the installed file as it was.
 * 0 = replaced, 1 = an optional file that is not in the package, -1 = failed. */
static int copy_one(const char* src_dir, const char* dst_dir, const char* rel, int required) {
    char src[MAX_PATH], dst[MAX_PATH], tmp[MAX_PATH + 40], old[MAX_PATH + 40];
    int i;
    snprintf(src, sizeof src, "%s\\%s", src_dir, rel);
    snprintf(dst, sizeof dst, "%s\\%s", dst_dir, rel);
    if (GetFileAttributesA(src) == INVALID_FILE_ATTRIBUTES) {
        if (required) sd_log("install: missing %s", src);
        return required ? -1 : 1;
    }
    {   /* the subfolder may have gone since it was made (a cleanup left over from a removal) */
        char parent[MAX_PATH];
        char* slash;
        sd_copy(parent, sizeof parent, dst);
        slash = strrchr(parent, '\\');
        if (slash) { *slash = 0; CreateDirectoryA(parent, NULL); }
    }
    unique_name(tmp, sizeof tmp, dst, SD_NEW_MARK);
    if (!CopyFileA(src, tmp, FALSE)) {
        sd_log("install: copy %s -> %s failed (err %lu); the installed file was left as it is", src, tmp, GetLastError());
        DeleteFileA(tmp);
        return -1;
    }
    for (i = 0; i < 8; i++) {              /* a just-stopped exe can stay locked for a moment */
        DWORD e;
        if (MoveFileExA(tmp, dst, MOVEFILE_REPLACE_EXISTING)) return 0;
        e = GetLastError();
        if (e != ERROR_SHARING_VIOLATION && e != ERROR_ACCESS_DENIED) {
            /* not "in use": moving the old one away would not help, so leave it alone */
            sd_log("install: cannot put %s in place (err %lu); the installed file was left as it is", dst, e);
            DeleteFileA(tmp);
            return -1;
        }
        Sleep(250);
    }
    /* still in use (a tray in another session, an open command line): rename the
     * old one away, put the new one in, and put the old one back if that fails */
    unique_name(old, sizeof old, dst, SD_ASIDE_MARK);
    if (MoveFileExA(dst, old, 0)) {
        if (MoveFileExA(tmp, dst, 0)) {
            sd_log("install: %s was in use; set the old copy aside", dst);
            if (!DeleteFileA(old)) MoveFileExA(old, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
            return 0;
        }
        sd_log("install: cannot put the new %s in place (err %lu); restoring the old one", dst, GetLastError());
        if (!MoveFileExA(old, dst, 0)) {
            /* neither is in place now. Keep both copies on disk and say exactly where. */
            sd_log("install: COULD NOT RESTORE %s (err %lu). The old file is %s, the new one is %s", dst, GetLastError(), old, tmp);
            return -1;
        }
    } else {
        sd_log("install: cannot replace %s (err %lu)", dst, GetLastError());
    }
    DeleteFileA(tmp);
    return -1;
}

/* the same folder, however it was spelled (short names, another drive letter mapping) */
int sd_same_dir(const char* a, const char* b) {
    HANDLE ha, hb;
    BY_HANDLE_FILE_INFORMATION ia, ib;
    int same = 0;
    if (_stricmp(a, b) == 0) return 1;
    ha = CreateFileA(a, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    hb = CreateFileA(b, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandle(ha, &ia) && GetFileInformationByHandle(hb, &ib))
        same = ia.dwVolumeSerialNumber == ib.dwVolumeSerialNumber &&
               ia.nFileIndexHigh == ib.nFileIndexHigh && ia.nFileIndexLow == ib.nFileIndexLow;
    if (ha != INVALID_HANDLE_VALUE) CloseHandle(ha);
    if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);
    return same;
}

/* alerts and the upload queue: SYSTEM and Administrators only */
void sd_make_data_dir(const char* dst_dir) {
    char path[MAX_PATH];
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    snprintf(path, sizeof path, "%s\\data", dst_dir);
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorA(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sd, NULL))
        sa.lpSecurityDescriptor = sd;
    if (!CreateDirectoryA(path, sd ? &sa : NULL)) {
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            sd_log("install: cannot create %s (err %lu)", path, GetLastError());
        } else if (sd) {
            /* left by an older copy, possibly with the folder's inherited (readable) ACL:
             * close it, and what is inside with it */
            PACL dacl = NULL;
            BOOL present = FALSE, defaulted = FALSE;
            DWORD e = ERROR_INVALID_ACL;
            if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present)
                e = SetNamedSecurityInfoA(path, SE_FILE_OBJECT,
                                          DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                          NULL, NULL, dacl, NULL);
            if (e != ERROR_SUCCESS) sd_log("install: cannot close the ACL of %s (err %lu)", path, e);
        }
    }
    if (sd) LocalFree(sd);
}

static BOOL CALLBACK close_tray_cb(HWND w, LPARAM lp) {
    wchar_t cls[64];
    (void)lp;
    if (GetClassNameW(w, cls, 64) && wcscmp(cls, L"sheepdogTrayWnd") == 0)
        PostMessageW(w, WM_CLOSE, 0, 0);
    return TRUE;
}

/* a running tray keeps sheepdogw.exe locked: ask it to exit */
static void close_trays(void) {
    EnumWindows(close_tray_cb, 0);
    Sleep(700);
}

/* 1 = the rules already installed are a later issue than the ones in this
 * package: they arrived by themselves after this package was made (update.c).
 * Putting the package's older ones back would only make the PC fetch them again. */
int sd_rules_keep_installed(const char* packaged, const char* installed) {
    char pv[32], iv[32];
    unsigned p[4], i[4];
    if (!rules_peek_version(installed, iv, sizeof iv) || !sd_version_parse(iv, i)) return 0;
    if (!rules_peek_version(packaged, pv, sizeof pv) || !sd_version_parse(pv, p)) return 0;
    return sd_version_cmp(i, p) > 0;
}

static int install_files(const char* src_dir, const char* dst_dir) {
    char sub[MAX_PATH], rp[MAX_PATH + 32], ri[MAX_PATH + 32];
    if (sd_same_dir(src_dir, dst_dir)) { sd_make_data_dir(dst_dir); return 0; }   /* already in place */

    CreateDirectoryA(dst_dir, NULL);
    sweep_aside(dst_dir);
    snprintf(sub, sizeof sub, "%s\\rules", dst_dir);  CreateDirectoryA(sub, NULL);
    snprintf(sub, sizeof sub, "%s\\driver", dst_dir); CreateDirectoryA(sub, NULL);
    sd_make_data_dir(dst_dir);

    if (copy_one(src_dir, dst_dir, "sheepdog.exe", 1) < 0) return -1;
    if (copy_one(src_dir, dst_dir, "sheepdogw.exe", 1) < 0) return -1;
    snprintf(rp, sizeof rp, "%s\\rules\\sheepdog.rules", src_dir);
    snprintf(ri, sizeof ri, "%s\\rules\\sheepdog.rules", dst_dir);
    if (sd_rules_keep_installed(rp, ri))
        sd_log("install: keeping the rules that are here, they are newer than the ones in this package");
    else if (copy_one(src_dir, dst_dir, "rules\\sheepdog.rules", 1) < 0) return -1;
    /* what PowerShell loads (gate.c). A program that runs keeps the old one; without it scripts are still seen. The service tells Windows about it */
    copy_one(src_dir, dst_dir, SD_GATE_DLL, 0);
    copy_one(src_dir, dst_dir, SD_GATE_DLL32, 0);
    /* the kernel sensor is optional: without it the agent reads Sysmon */
    copy_one(src_dir, dst_dir, "driver\\sheepdog-sensor.inf", 0);
    copy_one(src_dir, dst_dir, "driver\\sheepdog-sensor.cat", 0);
    copy_one(src_dir, dst_dir, "driver\\sheepdog-sensor.sys", 0);
    return 0;
}

/* ------------------------------ driver ------------------------------ */

static int sensor_service_exists(void) {
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    if (!scm) return 0;
    svc = OpenServiceA(scm, SD_SENSOR_SERVICE, SERVICE_QUERY_STATUS);
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return svc != NULL;
}

/* A service deleted while it was still running stays "marked for deletion"
 * until the PC restarts. Until then nothing can be registered under its name,
 * and for the driver the old copy is still the one in memory. */
static int service_pending_delete(const char* name) {
    char key[200];
    HKEY k;
    DWORD v = 0, sz = sizeof v, type = 0;
    int r = 0;
    snprintf(key, sizeof key, "SYSTEM\\CurrentControlSet\\Services\\%s", name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return 0;
    if (RegQueryValueExA(k, "DeleteFlag", NULL, &type, (BYTE*)&v, &sz) == ERROR_SUCCESS &&
        type == REG_DWORD && v != 0) r = 1;
    RegCloseKey(k);
    return r;
}

static void drop_older_packages(const char* new_inf);

/* 1 = the kernel sensor is installed and its device answers */
static int install_driver(const char* dst_dir) {
    char inf[MAX_PATH], tool[MAX_PATH], cmd[MAX_PATH * 3];
    DWORD code = 0;
    int ran;
    snprintf(inf, sizeof inf, "%s\\driver\\sheepdog-sensor.inf", dst_dir);
    if (GetFileAttributesA(inf) == INVALID_FILE_ATTRIBUTES) {
        sd_log("install: no kernel sensor in this package; the agent will read Sysmon");
        return 0;
    }
    /* A sensor that is already loaded is left running: unloading it here would
     * lift a network isolation without anyone knowing (the driver ends the
     * isolation when it unloads, and status.json would still say "isolated").
     * A newer package goes into the driver store now and is the one that loads
     * at the next restart - once the older packages are out of the store
     * (drop_older_packages). */
    if (sensor_service_exists())
        sd_log("install: a kernel sensor is already on this PC; a newer one in this package takes over at the next restart");
    system_tool(tool, sizeof tool, "pnputil.exe");
    snprintf(cmd, sizeof cmd, "\"%s\" /add-driver \"%s\" /install", tool, inf);
    ran = run_hidden(cmd, 120000, &code);
    /* 0 = installed, 3010 = installed (restart pending), 259 = already up to date */
    if (ran != 0 || (code != 0 && code != 3010 && code != 259)) {
        sd_log("install: pnputil %s (exit %lu); checking whether the kernel sensor is there anyway",
               ran != 0 ? "did not finish" : "failed", code);
        if (!sensor_service_exists()) return 0;
    } else {
        drop_older_packages(inf);
    }
    if (!kernel_sensor_ensure()) {
        sd_log("install: the kernel sensor is installed but did not start");
        return 0;
    }
    sd_log("install: kernel sensor loaded");
    return 1;
}

/* Is this INF the kernel sensor's? drvver gets its DriverVer with the blanks
 * taken out ("12/25/2026,1.1.0.0"), or "" when the INF has none. */
static int inf_is_sensor(const char* path, char* drvver, int versz) {
    FILE* f = fopen(path, "rb");
    char* buf;
    long n, i, o = 0;
    int ours;
    if (drvver && versz > 0) drvver[0] = 0;
    if (!f) return 0;
    buf = (char*)malloc(65536 + 2);
    n = buf ? (long)fread(buf, 1, 65536, f) : 0;
    fclose(f);
    if (!buf) return 0;
    /* the INF may be ANSI/UTF-8 or UTF-16: squeeze out NULs, then search */
    for (i = 0; i < n; i++) if (buf[i]) buf[o++] = buf[i];
    buf[o] = 0;
    ours = strstr(buf, SD_SENSOR_SERVICE) && strstr(buf, "sheepdog-sensor.sys");
    if (ours && drvver && versz > 0) {
        const char* line = buf;
        while (line && *line) {
            const char* q = line;
            while (*q == ' ' || *q == '\t') q++;
            if (_strnicmp(q, "DriverVer", 9) == 0) {
                q += 9;
                while (*q == ' ' || *q == '\t') q++;
                if (*q == '=') {
                    int k = 0;
                    for (q++; *q && *q != '\r' && *q != '\n' && *q != ';'; q++)
                        if (*q != ' ' && *q != '\t' && k < versz - 1) drvver[k++] = *q;
                    drvver[k] = 0;
                    break;
                }
            }
            line = strchr(line, '\n');
            if (line) line++;
        }
    }
    free(buf);
    return ours;
}

/* The sensor's packages among inf_dir\oem*.inf. Those whose DriverVer is not
 * `keep` go into names (at most max); *same counts the ones that match.
 * keep = NULL: every package goes into names. */
static int sensor_packages(const char* inf_dir, const char* keep, char names[][64], int max, int* same) {
    char pat[MAX_PATH], path[MAX_PATH], ver[64];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int n = 0;
    if (same) *same = 0;
    snprintf(pat, sizeof pat, "%s\\oem*.inf", inf_dir);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        snprintf(path, sizeof path, "%s\\%s", inf_dir, fd.cFileName);
        if (!inf_is_sensor(path, ver, sizeof ver)) continue;
        if (keep && _stricmp(ver, keep) == 0) { if (same) (*same)++; continue; }
        if (n < max) sd_copy(names[n++], 64, fd.cFileName);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

static void windows_inf_dir(char* out, int outsz) {
    char win[MAX_PATH];
    GetWindowsDirectoryA(win, sizeof win);
    snprintf(out, outsz, "%s\\INF", win);
}

/* find the oemNN.inf the driver store gave our package: the INF that names our service */
static int find_oem_inf(char* out, int outsz) {
    char dir[MAX_PATH], names[1][64];
    windows_inf_dir(dir, sizeof dir);
    if (sensor_packages(dir, NULL, names, 1, NULL) < 1) return 0;
    sd_copy(out, outsz, names[0]);
    return 1;
}

/* After a newer package went in: take the older ones out of the driver store.
 * Left there, Windows can go back to one of them at the next restart, although
 * the service pointed at the new one. With the older package deleted before the
 * restart, the new one is loaded.
 * No /uninstall: that would also take the service the new package just set up.
 * The older driver stays in memory until the restart either way. */
static void drop_older_packages(const char* new_inf) {
    char keep[64], dir[MAX_PATH], names[8][64], tool[MAX_PATH], cmd[MAX_PATH * 2];
    DWORD code = 0;
    int n, same = 0, i;
    if (!inf_is_sensor(new_inf, keep, sizeof keep) || !keep[0]) return;
    windows_inf_dir(dir, sizeof dir);
    n = sensor_packages(dir, keep, names, 8, &same);
    if (n == 0) return;
    if (same == 0) {            /* never delete on a guess: the new package must be visible first */
        sd_log("install: the driver store does not show this package (%s); leaving %d other kernel sensor package(s) alone", keep, n);
        return;
    }
    system_tool(tool, sizeof tool, "pnputil.exe");
    for (i = 0; i < n; i++) {
        snprintf(cmd, sizeof cmd, "\"%s\" /delete-driver %s", tool, names[i]);
        code = 0;
        run_hidden(cmd, 120000, &code);
        sd_log("install: took an older kernel sensor package out of the driver store (%s, exit %lu)", names[i], code);
    }
}

/* 1 = the PC must restart before the driver is really gone */
static int uninstall_driver(void) {
    char tool[MAX_PATH], cmd[MAX_PATH * 2], oem[64], last[64];
    DWORD code = 0;
    SC_HANDLE scm, svc;
    int reboot = 0, i;

    if (sensor_service_exists()) {
        /* The agent's own isolation went with its service. A driver from before
         * the agent did the isolation may still hold one of its own: never leave
         * the PC cut off from the network with nothing left to undo it. */
        response_legacy_isolate_off();
        system_tool(tool, sizeof tool, "fltmc.exe");
        snprintf(cmd, sizeof cmd, "\"%s\" unload %s", tool, SD_SENSOR_SERVICE);
        run_hidden(cmd, 30000, &code);                       /* minifilter: unload through fltmgr */
        sd_log("uninstall: fltmc unload exit %lu", code);
        /* fltmc refuses while some process still has the device open (an agent
         * started by hand); the service manager does not. A driver that cannot
         * be stopped at all (1.0.0.0) just says no here. */
        scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
        if (scm) {
            svc = OpenServiceA(scm, SD_SENSOR_SERVICE, SERVICE_STOP | SERVICE_QUERY_STATUS);
            if (svc) {
                SERVICE_STATUS st;
                if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) {
                    if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
                        /* accepted is not stopped: look for up to 5 seconds */
                        for (i = 0; i < 50 && st.dwCurrentState != SERVICE_STOPPED; i++) {
                            Sleep(100);
                            if (!QueryServiceStatus(svc, &st)) break;
                        }
                        if (st.dwCurrentState == SERVICE_STOPPED)
                            sd_log("uninstall: stopped the kernel sensor through the service manager");
                        else
                            sd_log("uninstall: the kernel sensor took the stop but is still loaded (state %lu)", st.dwCurrentState);
                    } else {
                        sd_log("uninstall: the kernel sensor is still loaded (stop refused, err %lu)", GetLastError());
                    }
                }
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }
    }

    /* every copy in the driver store (an upgrade leaves the older package behind),
     * also when the service entry is already gone */
    last[0] = 0;
    for (i = 0; i < 8 && find_oem_inf(oem, sizeof oem); i++) {
        if (_stricmp(oem, last) == 0) break;                 /* could not be removed: do not spin */
        sd_copy(last, sizeof last, oem);
        system_tool(tool, sizeof tool, "pnputil.exe");
        snprintf(cmd, sizeof cmd, "\"%s\" /delete-driver %s /uninstall /force", tool, oem);
        run_hidden(cmd, 120000, &code);
        sd_log("uninstall: pnputil delete %s exit %lu", oem, code);
        if (code == 3010) reboot = 1;
    }
    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);   /* in case the service entry lingers */
    if (scm) {
        svc = OpenServiceA(scm, SD_SENSOR_SERVICE, DELETE);
        if (svc) { DeleteService(svc); CloseServiceHandle(svc); }
        CloseServiceHandle(scm);
    }
    if (sensor_service_exists()) {      /* still loaded: the entry stays until the restart */
        sd_log("uninstall: the kernel sensor stays in memory until the PC restarts");
        reboot = 1;
    }
    return reboot;
}

/* ------------------------------ Apps & features entry ------------------------------ */

static void reg_sz(HKEY k, const char* name, const char* val) {
    RegSetValueExA(k, name, 0, REG_SZ, (const BYTE*)val, (DWORD)strlen(val) + 1);
}

static void write_uninstall_entry(const char* dst_dir) {
    HKEY k;
    char buf[MAX_PATH + 32];
    DWORD one = 1;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, SD_UNINSTALL_KEY, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS)
        return;
    reg_sz(k, "DisplayName", "sheepdog");
    reg_sz(k, "DisplayVersion", SD_VERSION);
    reg_sz(k, "Publisher", "PAPS, N.P.O.");
    reg_sz(k, "InstallLocation", dst_dir);
    snprintf(buf, sizeof buf, "\"%s\\sheepdogw.exe\" uninstall", dst_dir);     /* asks first, no console window */
    reg_sz(k, "UninstallString", buf);
    snprintf(buf, sizeof buf, "\"%s\\sheepdog.exe\" uninstall --quiet", dst_dir);
    reg_sz(k, "QuietUninstallString", buf);
    snprintf(buf, sizeof buf, "%s\\sheepdogw.exe", dst_dir);
    reg_sz(k, "DisplayIcon", buf);
    RegSetValueExA(k, "NoModify", 0, REG_DWORD, (const BYTE*)&one, sizeof one);
    RegSetValueExA(k, "NoRepair", 0, REG_DWORD, (const BYTE*)&one, sizeof one);
    RegCloseKey(k);
}

/* 1 = the copy in `dir` says that the server refuses this PC's registration: the PC was
 * taken off the list in the console, or its key was cancelled (upload.c writes this when the
 * server answers 401, and "ok" again with the first answer it accepts). What is saved on the
 * PC is then no longer a registration, and keeping it keeps the PC cut off from the server. */
int sd_registration_refused_in(const char* dir) {
    char p[MAX_PATH], v[16];
    char* data;
    int refused;
    if (snprintf(p, sizeof p, "%s\\status.json", dir) >= (int)sizeof p) return 0;
    data = sd_file_tail(p, 8192);
    if (!data) return 0;
    refused = sd_json_str(data, "auth", v, sizeof v) && strcmp(v, "rejected") == 0;
    free(data);
    return refused;
}

/* The same for the installed copy, which setup itself usually is not (it runs from the package). */
int sd_registration_refused(void) {
    char dir[MAX_PATH];
    return sd_install_dir(dir, sizeof dir) && sd_registration_refused_in(dir);
}

/* ------------------------------ entry points ------------------------------ */

int install_all(const char* server, const char* code, SdProgressFn cb, void* ctx, int* out_flags) {
    char src[MAX_PATH], dst[MAX_PATH];
    int flags = 0, rc;

    if (out_flags) *out_flags = 0;
    if (!sd_is_elevated()) return SD_INSTALL_NOTADMIN;
    self_dir(src, sizeof src);
    if (!sd_install_dir(dst, sizeof dst)) return SD_INSTALL_COPY;

    /* 0. an incomplete package must fail before the one-time code is used up */
    {
        static const char* const NEED[] = { "sheepdog.exe", "sheepdogw.exe", "rules\\sheepdog.rules" };
        char p[MAX_PATH];
        int i;
        for (i = 0; i < 3; i++) {
            snprintf(p, sizeof p, "%s\\%s", src, NEED[i]);
            if (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES) {
                sd_log("install: this package is incomplete: missing %s", p);
                return SD_INSTALL_PACKAGE;
            }
        }
    }

    /* a removal that still waits for a restart: registering now would use up the
     * code and then fail (and the driver in memory would be the old one) */
    if (service_pending_delete(SD_SERVICE_NAME) || service_pending_delete(SD_SENSOR_SERVICE)) {
        sd_log("install: an earlier removal is not finished; restart the PC first");
        return SD_INSTALL_REBOOT;
    }

    /* 1. register first: a wrong code must not leave anything installed */
    if (code && *code) {
        if (!server || !*server) return SD_ENROLL_ARGS;
        if (!server_is_safe(server)) {
            sd_log("install: refusing to register with '%s' (needs https://)", server ? server : "");
            return SD_INSTALL_INSECURE;
        }
        if (strcmp(code, SD_LOCAL_TOKEN) != 0) say(cb, ctx, sd_tw(L"Registering…"));
        rc = agent_enroll(server, code);
        if (rc != 0) return rc;
        flags |= SD_INST_ENROLLED;
        if (out_flags) *out_flags = flags;      /* the caller must know even if a later step fails */
    } else {
        char have[512];
        if (state_load_server(have, sizeof have) != 0) return SD_ENROLL_ARGS;   /* nothing to keep */
        sd_log("install: keeping the existing registration (%s)", have);
    }

    /* 2. files (stop what holds the old ones open) */
    say(cb, ctx, sd_tw(L"Installing the app…"));
    if (service_stop_wait(15000) != 0)
        sd_log("install: the running agent could not be stopped; replacing its files around it");
    close_trays();
    if (install_files(src, dst) != 0) {
        service_start_wait(15000);      /* an older copy was watching this PC: do not leave it stopped */
        return SD_INSTALL_COPY;
    }
    write_uninstall_entry(dst);         /* from here on there is something to remove */

    /* 3. kernel sensor, 4. service */
    say(cb, ctx, sd_tw(L"Starting the monitoring…"));
    if (install_driver(dst)) flags |= SD_INST_DRIVER;
    rc = service_install_at(dst);
    if (rc != 0) {
        service_start_wait(15000);      /* an older registration may still be there: do not leave it stopped */
        return rc == 2 ? SD_INSTALL_REBOOT : SD_INSTALL_SERVICE;
    }
    /* the service must never find data\ missing (it would then write the alerts
     * beside the exe, where every user can read them) */
    sd_make_data_dir(dst);
    if (service_start_wait(20000) == 0) flags |= SD_INST_RUNNING;

    if (out_flags) *out_flags = flags;
    sd_log("install: done (dir=%s driver=%d running=%d)", dst,
           !!(flags & SD_INST_DRIVER), !!(flags & SD_INST_RUNNING));
    return 0;
}

/* Delete everything under dir (our own install folder: the alerts in it carry
 * other users' command lines and must not be left behind). What is in use is
 * set aside under *.old-* for cleanup_later. A link to another folder is
 * removed as a link, never followed. */
static void remove_tree(const char* dir, int depth) {
    char pat[MAX_PATH], p[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    snprintf(pat, sizeof pat, "%s\\*", dir);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (snprintf(p, sizeof p, "%s\\%s", dir, fd.cFileName) >= (int)sizeof p) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && depth < 8) remove_tree(p, depth + 1);
            RemoveDirectoryA(p);
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileA(p)) continue;
        if (strstr(fd.cFileName, SD_ASIDE_MARK)) continue;          /* already set aside, still in use */
        /* Cannot even be renamed (another program holds it without sharing): it
         * stays. Its real name is NOT left to be deleted at the next restart - that
         * would delete the file of a copy installed again before then. */
        if (!set_aside(p)) sd_log("uninstall: %s is in use and cannot be moved (err %lu); it stays on disk", p, GetLastError());
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

static void remove_tree_files(const char* dir) {
    size_t n = strlen(dir);
    /* only ever our own folder */
    if (n < 12 || _stricmp(dir + n - 9, "\\sheepdog") != 0) { sd_log("uninstall: refusing to empty %s", dir); return; }
    remove_tree(dir, 0);
    RemoveDirectoryA(dir);
}

/* The last files are the ones still in use right now (this exe, and for the
 * windowed removal the one that asked the question): they were set aside under
 * *.old-* names. Hand them and the then-empty folders to a command that keeps
 * trying until they are free (about ten minutes; what is left after that goes
 * at the next restart). It deletes nothing but *.old-* files and empty folders,
 * stops as soon as the last *.old-* file is gone, and does nothing at all once
 * a copy has been installed again (sheepdog.exe is back). */
static void cleanup_later(const char* dst) {
    char tool[MAX_PATH], sys[MAX_PATH], cmd[MAX_PATH * 16];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    system_tool(tool, sizeof tool, "cmd.exe");
    GetSystemDirectoryA(sys, sizeof sys);     /* not inside the folder being removed */
    snprintf(cmd, sizeof cmd,
             "\"%s\" /d /s /c \"for /l %%i in (1,1,300) do ("
             "if exist \"%s\\sheepdog.exe\" (exit) else ("
             "del /f /q /s \"%s\\*" SD_ASIDE_MARK "*\" >nul 2>nul"
             " & if exist \"%s\\*" SD_ASIDE_MARK "*\" (ping -n 3 127.0.0.1 >nul)"
             " else (if exist \"%s\\data\\*" SD_ASIDE_MARK "*\" (ping -n 3 127.0.0.1 >nul)"
             " else (if exist \"%s\\rules\\*" SD_ASIDE_MARK "*\" (ping -n 3 127.0.0.1 >nul)"
             " else (if exist \"%s\\driver\\*" SD_ASIDE_MARK "*\" (ping -n 3 127.0.0.1 >nul)"
             " else (rmdir \"%s\\data\" \"%s\\rules\" \"%s\\driver\" \"%s\" 2>nul & exit))))))\"",
             tool, dst, dst, dst, dst, dst, dst, dst, dst, dst, dst);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, sys, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        sd_log("uninstall: cannot start the cleanup (err %lu)", GetLastError());
    }
}

/* What cleanup_later does not get to (it gives up after ten minutes, or could
 * not start): the folders go at the next restart if they are empty by then.
 * A folder that is in use again - a copy installed in the meantime - is not
 * empty, so this does nothing to it. */
static void remove_folders_at_restart(const char* dst) {
    static const char* const SUBS[] = { "data", "rules", "driver" };
    char sub[MAX_PATH];
    int i;
    for (i = 0; i < 3; i++) {
        snprintf(sub, sizeof sub, "%s\\%s", dst, SUBS[i]);
        if (GetFileAttributesA(sub) != INVALID_FILE_ATTRIBUTES) MoveFileExA(sub, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    MoveFileExA(dst, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
}

/* 0 = removed. *reboot = 1 when the kernel sensor stays in memory until the PC
 * restarts (sheepdog cannot be put back before that). */
int uninstall_all(int* reboot) {
    char dst[MAX_PATH];
    int have_dst;
    if (reboot) *reboot = 0;
    if (!sd_is_elevated()) { sd_log("uninstall: run as Administrator"); return SD_INSTALL_NOTADMIN; }
    have_dst = sd_install_dir(dst, sizeof dst) && GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES;

    close_trays();
    /* stops the agent and removes the service. If the service cannot be
     * removed, stop here with everything else still in place (and the agent and
     * its icon running again), so the removal can be tried again from Apps & features. */
    if (service_uninstall() != 0) {
        sd_log("uninstall: the service could not be removed; nothing else was removed");
        service_start_wait(15000);
        start_tray_installed();
        return SD_INSTALL_SERVICE;
    }
    /* still registered = it was already waiting to be deleted: gone only after a restart */
    if (service_pending_delete(SD_SERVICE_NAME) && reboot) *reboot = 1;

    /* The service no longer sends on its way down, and its queue is deleted with
     * the folder below: what it still held goes to the server now or never. */
    if (have_dst) {
        snprintf(g_spool_path, sizeof g_spool_path, "%s\\data\\spool.jsonl", dst);
        uploader_flush_bounded(5000);
    }

    sd_gate_end();                      /* before its files go */
    if (uninstall_driver() && reboot) *reboot = 1;
    sd_scripts_end();
    sd_screens_end();
    cred_undo();                        /* reads HKLM\SOFTWARE\sheepdog: before it goes */
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SOFTWARE\\sheepdog");
    RegDeleteKeyA(HKEY_LOCAL_MACHINE, "SOFTWARE\\sheepdog");
    if (have_dst) {
        remove_tree_files(dst);
        if (GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES) {
            cleanup_later(dst);
            remove_folders_at_restart(dst);
        }
    }
    RegDeleteKeyA(HKEY_LOCAL_MACHINE, SD_UNINSTALL_KEY);
    sd_log("uninstall: done.");
    return 0;
}

/* The buttons of a message box are in the language of Windows, the sentence is in the one picked
 * on the page: say the buttons in the sentence's. */
static LRESULT CALLBACK ask_buttons(int code, WPARAM wp, LPARAM lp) {
    if (code == HCBT_ACTIVATE && GetDlgItem((HWND)wp, IDYES)) {
        SetDlgItemTextW((HWND)wp, IDYES, sd_tw(L"&Yes"));
        SetDlgItemTextW((HWND)wp, IDNO, sd_tw(L"&No"));
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static int ask_yes(const wchar_t* text) {
    HHOOK h = SetWindowsHookExW(WH_CBT, ask_buttons, NULL, GetCurrentThreadId());
    int r = MessageBoxW(NULL, text, L"sheepdog", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND);
    if (h) UnhookWindowsHookEx(h);
    return r == IDYES;
}

/* `uninstall` from Apps & features or by hand: ask, elevate, say how it went.
 * quiet = no questions and no windows (must already be elevated).
 * confirmed = the question was already answered by the process that elevated us. */
int run_uninstall(int quiet, int confirmed) {
    int rc, reboot = 0;
    if (quiet) {
        rc = uninstall_all(&reboot);
        if (rc == 0 && reboot) printf("sheepdog was removed. Restart this PC to finish the removal.\n");
        return rc;
    }

    if (!confirmed &&
        !ask_yes(sd_tw(L"Remove sheepdog?\nIf you remove it, the monitoring of this PC stops.")))
        return 1;

    if (!sd_is_elevated()) {
        char exe[MAX_PATH], args[64];
        SHELLEXECUTEINFOA sei;
        DWORD code = 1;
        if (confirmed) return SD_INSTALL_NOTADMIN;   /* we ARE the elevated attempt: do not ask again forever */
        GetModuleFileNameA(NULL, exe, MAX_PATH);
        memset(&sei, 0, sizeof sei);
        sei.cbSize = sizeof sei;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = "runas";
        sei.lpFile = exe;
        /* the elevated half may run as another account (an administrator's), with a language of its own */
        snprintf(args, sizeof args, "uninstall --launched --lang %s", sd_lang_code(sd_lang()));
        sei.lpParameters = args;
        sei.nShow = SW_SHOWNORMAL;
        if (!ShellExecuteExA(&sei) || !sei.hProcess) return SD_INSTALL_NOTADMIN;   /* declined */
        WaitForSingleObject(sei.hProcess, INFINITE);
        GetExitCodeProcess(sei.hProcess, &code);
        CloseHandle(sei.hProcess);
        return (int)code;
    }

    rc = uninstall_all(&reboot);
    MessageBoxW(NULL, rc != 0 ? sd_tw(L"sheepdog could not be removed. Please tell your administrator.")
                    : reboot  ? sd_tw(L"sheepdog was removed.\nThe removal is complete after you restart the PC.")
                              : sd_tw(L"sheepdog was removed."),
                L"sheepdog", MB_OK | (rc == 0 ? MB_ICONINFORMATION : MB_ICONWARNING) | MB_SETFOREGROUND);
    return rc;
}
