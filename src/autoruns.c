/* autoruns.c - what starts by itself on this PC, and taking one of those out of the start.
 *
 * What for: a program that wants to stay comes back after every restart through one of a few
 * places: the "Run" values of the registry, the Startup folders, the scheduled tasks, the
 * services. When the organisation's contact asks at the console, the list of what is in those
 * places is sent (nothing of it is sent otherwise), and one entry can be switched off - and on
 * again: nothing is deleted.
 *
 * Switching off is done the way Windows itself does it:
 *   Run value, Startup folder: the mark Task Manager's "Startup" page sets (StartupApproved);
 *                              the entry shows there as "Disabled" and can be enabled there too
 *   scheduled task:            disabled, as in Task Scheduler
 *   service:                   start type "disabled" (and stopped); the start type it had is
 *                              kept in <data>\autoruns-off.tsv to put it back
 *
 * Not in the list: Windows' own tasks (\Microsoft\Windows\...) and services whose program is in
 * the Windows folder - hundreds of entries nobody brought. (A service that starts one of
 * Windows' launchers - cmd, powershell, rundll32 ... - is in the list: what it starts is in its
 * command, and that is how an intruder's service often looks.) In the list but not to be
 * switched: sheepdog's own entries, Microsoft Defender's (the PC's other guard is not turned
 * off from the console), and "RunOnce" values (they run once and are gone).
 * Per-user Run values are read for the people who are signed in (their part of the registry is
 * only there then).
 *
 * Everything is asked from Windows (registry, Task Scheduler, service manager, the shell for a
 * shortcut's target): no file is parsed here. */
#define _CRT_SECURE_NO_WARNINGS
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <taskschd.h>
#include <sddl.h>
#include "sheepdog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "shell32.lib")

#define AR_MAX      400
#define AR_WHERE    300
#define AR_NAME     200
#define AR_CMD      700
#define AR_PROG     520
#define AR_ITEM_JSON 6400           /* more than one entry can take as JSON (where + name + label + command + program, escaped) */
#define AR_JSON_MAX  (700 * 1024)   /* the server's proxy takes 1 MB for the address the list goes to */
#define AR_RUNKEY   L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
#define AR_APPROVED L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\"
#define AR_AGENT    L"sheepdog"            /* SD_SERVICE_NAME */
#define AR_SENSOR   L"sheepdogsensor"
#define AR_TRAY     L"sheepdog-tray"

enum { AR_RUN, AR_ONCE, AR_STARTUP, AR_TASK, AR_SERVICE };
static const char* const AR_KIND[] = { "run", "once", "startup", "task", "service" };

typedef struct {
    int kind;
    char id[17];
    wchar_t where[AR_WHERE];        /* registry key, folder, task folder, or "" for a service */
    wchar_t name[AR_NAME];          /* value name, file name, task name, service name */
    wchar_t label[AR_NAME];         /* a service's display name */
    wchar_t command[AR_CMD];        /* what is started, as it is written there */
    wchar_t program[AR_PROG];       /* the program of that, as a file (best effort) */
    char user[80];                  /* whose entry it is, "" = the whole PC's */
    char org[SD_APP_ORGSZ];         /* who signed the program */
    int sig, org_kind;
    int enabled, can_switch;
    int no_program;                 /* what it starts is not a program (a task that calls a part of Windows) */
    /* how to get at it again */
    HKEY root;                      /* HKEY_LOCAL_MACHINE or HKEY_USERS */
    wchar_t sid[96];                /* under HKEY_USERS */
    int wow;                        /* the 32-bit side of the registry */
} ArItem;

static wchar_t g_ar_off[MAX_PATH];  /* <data>\autoruns-off.tsv */

static void ar_begin(const wchar_t* dir) {
    _snwprintf(g_ar_off, MAX_PATH, L"%ls\\autoruns-off.tsv", dir);
    g_ar_off[MAX_PATH - 1] = 0;
}
static int ar_ready(void) {
    char dir[MAX_PATH], *slash;
    wchar_t w[MAX_PATH];
    if (g_ar_off[0]) return 1;
    if (!g_spool_path[0]) return 0;
    sd_copy(dir, sizeof dir, g_spool_path);
    slash = strrchr(dir, '\\');
    if (!slash) return 0;
    *slash = 0;
    if (!MultiByteToWideChar(CP_UTF8, 0, dir, -1, w, MAX_PATH)) return 0;
    ar_begin(w);
    return 1;
}

static void wcopy(wchar_t* dst, int cap, const wchar_t* src) {
    if (cap <= 0) return;
    wcsncpy(dst, src ? src : L"", (size_t)cap - 1);
    dst[cap - 1] = 0;
}

/* the same entry has the same id every time it is listed */
static void ar_make_id(ArItem* it) {
    static const char H[] = "0123456789abcdef";
    unsigned long long h = 1469598103934665603ULL;
    const wchar_t* part[3];
    wchar_t kind[4];
    int i;
    kind[0] = (wchar_t)(L'0' + it->kind); kind[1] = 0;
    part[0] = kind; part[1] = it->where; part[2] = it->name;
    for (i = 0; i < 3; i++) {
        const wchar_t* p;
        for (p = part[i]; *p; p++) { wchar_t c = *p >= L'A' && *p <= L'Z' ? (wchar_t)(*p + 32) : *p; h = (h ^ (c & 0xff)) * 1099511628211ULL; h = (h ^ (c >> 8)) * 1099511628211ULL; }
        h = (h ^ 0x1f) * 1099511628211ULL;
    }
    for (i = 0; i < 16; i++) it->id[i] = H[(h >> (60 - i * 4)) & 15];
    it->id[16] = 0;
}

/* ------------------------------ the program of a command ------------------------------ */

static int is_file(const wchar_t* p) {
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

/* "C:\Program Files\App\app.exe /start" -> C:\Program Files\App\app.exe. Best effort: a
 * command is only text, and Windows itself guesses where the program's name ends. */
static void first_program(const wchar_t* command, wchar_t* out, int cap) {
    wchar_t cmd[AR_CMD + 64], cand[AR_PROG], found[AR_PROG];
    const wchar_t* p;
    size_t n;
    out[0] = 0;
    if (!ExpandEnvironmentStringsW(command, cmd, AR_CMD + 64)) wcopy(cmd, AR_CMD + 64, command);
    p = cmd;
    while (*p == L' ') p++;
    if (*p == L'"') {
        const wchar_t* end = wcschr(p + 1, L'"');
        n = end ? (size_t)(end - p - 1) : wcslen(p + 1);
        if (n == 0 || n >= AR_PROG) return;
        memcpy(cand, p + 1, n * sizeof(wchar_t));
        cand[n] = 0;
    } else {
        /* the shortest beginning, cut at a space, that is a file; else the first word */
        const wchar_t* sp = p;
        cand[0] = 0;
        for (;;) {
            sp = wcschr(sp, L' ');
            n = sp ? (size_t)(sp - p) : wcslen(p);
            if (n == 0 || n >= AR_PROG - 5) break;
            memcpy(found, p, n * sizeof(wchar_t));
            found[n] = 0;
            if (!cand[0]) wcscpy(cand, found);
            if (is_file(found)) { wcscpy(cand, found); break; }
            wcscat(found, L".exe");
            if (is_file(found)) { wcscpy(cand, found); break; }
            if (!sp) break;
            sp++;
        }
        if (!cand[0]) return;
    }
    if (cand[0] && cand[1] != L':' && cand[0] != L'\\') {
        /* a bare name: where Windows would find it */
        if (SearchPathW(NULL, cand, L".exe", AR_PROG, found, NULL)) wcscpy(cand, found);
    }
    wcopy(out, cap, cand);
}

/* Windows' own programs that start whatever their command names: the entry is about that */
static int is_launcher(const wchar_t* program) {
    static const wchar_t* const L[] = { L"cmd.exe", L"powershell.exe", L"pwsh.exe", L"rundll32.exe", L"regsvr32.exe", L"mshta.exe",
                                         L"wscript.exe", L"cscript.exe", L"msiexec.exe", L"forfiles.exe", L"bash.exe", L"wsl.exe",
                                         L"schtasks.exe", L"bitsadmin.exe", L"certutil.exe", L"msbuild.exe", L"installutil.exe" };
    const wchar_t* name = wcsrchr(program, L'\\');
    size_t i;
    name = name ? name + 1 : program;
    for (i = 0; i < sizeof L / sizeof L[0]; i++) if (_wcsicmp(name, L[i]) == 0) return 1;
    return 0;
}

static int has_ci(const wchar_t* hay, const wchar_t* needle) {
    size_t n = wcslen(needle);
    for (; *hay; hay++) if (_wcsnicmp(hay, needle, n) == 0) return 1;
    return 0;
}

static SdTrust g_ar_trust;
static void ar_finish(ArItem* it) {
    if (!it->program[0] && it->command[0] && !it->no_program) first_program(it->command, it->program, AR_PROG);
    it->sig = SD_SIG_UNKNOWN; it->org_kind = SD_APPK_OTHER; it->org[0] = 0;
    if (it->program[0] && is_file(it->program)) it->sig = sd_file_trust(&g_ar_trust, it->program, it->org, sizeof it->org, &it->org_kind);
    /* Microsoft Defender's own: the PC's other guard is not switched off from the console */
    if (it->sig == SD_SIG_OK && (it->org_kind == SD_APPK_MS || it->org_kind == SD_APPK_WINDOWS) && has_ci(it->program, L"\\Windows Defender")) it->can_switch = 0;
    ar_make_id(it);
}

static int in_windows(const wchar_t* path) {
    wchar_t win[MAX_PATH];
    UINT n = GetWindowsDirectoryW(win, MAX_PATH);
    return n && n < MAX_PATH && _wcsnicmp(path, win, n) == 0 && path[n] == L'\\';
}

static ArItem* ar_add(ArItem* list, int* count, int kind) {
    ArItem* it;
    if (*count >= AR_MAX) return NULL;
    it = &list[(*count)++];
    memset(it, 0, sizeof *it);
    it->kind = kind;
    it->enabled = 1;
    return it;
}

/* ------------------------------ Run values ------------------------------ */

static void sid_user(const wchar_t* sid, char* out, int outsz) {
    PSID psid = NULL;
    wchar_t name[128], dom[128];
    DWORD nn = 128, dn = 128;
    SID_NAME_USE use;
    out[0] = 0;
    if (!ConvertStringSidToSidW(sid, &psid)) return;
    if (LookupAccountSidW(NULL, psid, name, &nn, dom, &dn, &use)) WideCharToMultiByte(CP_UTF8, 0, name, -1, out, outsz, NULL, NULL);
    LocalFree(psid);
}

/* the mark Task Manager sets: an odd first byte = switched off. 1 = on (also when there is no mark) */
static int approved_read(HKEY root, const wchar_t* sid, const wchar_t* list, const wchar_t* name) {
    wchar_t key[400];
    BYTE data[16];
    DWORD n = sizeof data, type = 0;
    HKEY k;
    int on = 1;
    _snwprintf(key, 400, L"%ls%ls" AR_APPROVED L"%ls", sid, sid[0] ? L"\\" : L"", list);
    key[399] = 0;
    if (RegOpenKeyExW(root, key, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 1;
    if (RegQueryValueExW(k, name, NULL, &type, data, &n) == ERROR_SUCCESS && type == REG_BINARY && n >= 1) on = !(data[0] & 1);
    RegCloseKey(k);
    return on;
}

static LONG approved_write(HKEY root, const wchar_t* sid, const wchar_t* list, const wchar_t* name, int on) {
    wchar_t key[400];
    BYTE data[12];
    FILETIME ft;
    HKEY k;
    LONG rc;
    _snwprintf(key, 400, L"%ls%ls" AR_APPROVED L"%ls", sid, sid[0] ? L"\\" : L"", list);
    key[399] = 0;
    rc = RegCreateKeyExW(root, key, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL);
    if (rc != ERROR_SUCCESS) return rc;
    memset(data, 0, sizeof data);
    data[0] = on ? 0x02 : 0x03;
    if (!on) { GetSystemTimeAsFileTime(&ft); memcpy(data + 4, &ft, 8); }
    rc = RegSetValueExW(k, name, 0, REG_BINARY, data, sizeof data);
    RegCloseKey(k);
    return rc;
}

static void run_key(ArItem* list, int* count, HKEY root, const wchar_t* sid, int wow, int once) {
    wchar_t key[400], name[AR_NAME], data[AR_CMD];
    HKEY k;
    DWORD i;
    _snwprintf(key, 400, L"%ls%ls" AR_RUNKEY L"%ls", sid, sid[0] ? L"\\" : L"", once ? L"Once" : L"");
    key[399] = 0;
    if (RegOpenKeyExW(root, key, 0, KEY_QUERY_VALUE | (wow ? KEY_WOW64_32KEY : KEY_WOW64_64KEY), &k) != ERROR_SUCCESS) return;
    for (i = 0;; i++) {
        DWORD nn = AR_NAME, dn = sizeof data - sizeof(wchar_t), type = 0;
        LONG rc = RegEnumValueW(k, i, name, &nn, NULL, &type, (BYTE*)data, &dn);
        ArItem* it;
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || !name[0]) continue;
        data[dn / sizeof(wchar_t)] = 0;
        it = ar_add(list, count, once ? AR_ONCE : AR_RUN);
        if (!it) break;
        _snwprintf(it->where, AR_WHERE, L"%ls%ls%ls\\SOFTWARE\\%lsMicrosoft\\Windows\\CurrentVersion\\Run%ls", root == HKEY_USERS ? L"HKU\\" : L"HKLM", sid,
                   L"", wow ? L"WOW6432Node\\" : L"", once ? L"Once" : L"");
        it->where[AR_WHERE - 1] = 0;
        wcopy(it->name, AR_NAME, name);
        wcopy(it->command, AR_CMD, data);
        it->root = root; it->wow = wow;
        wcopy(it->sid, 96, sid);
        if (sid[0]) sid_user(sid, it->user, sizeof it->user);
        it->enabled = once ? 1 : approved_read(root, sid, wow ? L"Run32" : L"Run", name);
        it->can_switch = !once && _wcsicmp(name, AR_TRAY) != 0;
        ar_finish(it);
    }
    RegCloseKey(k);
}

static void run_values(ArItem* list, int* count) {
    wchar_t sid[96];
    DWORD i;
    int once;
    for (once = 0; once < 2; once++) {
        run_key(list, count, HKEY_LOCAL_MACHINE, L"", 0, once);
        run_key(list, count, HKEY_LOCAL_MACHINE, L"", 1, once);
    }
    /* the people who are signed in: their part of the registry is loaded under HKEY_USERS */
    for (i = 0;; i++) {
        DWORD n = 96;
        LONG rc = RegEnumKeyExW(HKEY_USERS, i, sid, &n, NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS || wcsncmp(sid, L"S-1-5-21-", 9) != 0 || wcsstr(sid, L"_Classes")) continue;
        run_key(list, count, HKEY_USERS, sid, 0, 0);
        run_key(list, count, HKEY_USERS, sid, 0, 1);
    }
}

/* ------------------------------ Startup folders ------------------------------ */

/* what a shortcut starts, asked from the shell (the shortcut is not opened by us) */
static void shortcut_target(const wchar_t* lnk, wchar_t* command, int cap, wchar_t* program, int pcap) {
    IShellLinkW* sl = NULL;
    IPersistFile* pf = NULL;
    wchar_t path[AR_PROG], args[AR_CMD];
    if (FAILED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void**)&sl))) return;
    if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void**)&pf))) {
        if (SUCCEEDED(IPersistFile_Load(pf, lnk, STGM_READ)) && SUCCEEDED(IShellLinkW_GetPath(sl, path, AR_PROG, NULL, SLGP_RAWPATH)) && path[0]) {
            args[0] = 0;
            IShellLinkW_GetArguments(sl, args, AR_CMD);
            _snwprintf(command, (size_t)cap, L"%ls%ls%ls", path, args[0] ? L" " : L"", args);
            command[cap - 1] = 0;
            if (!ExpandEnvironmentStringsW(path, program, (DWORD)pcap)) wcopy(program, pcap, path);
        }
        IPersistFile_Release(pf);
    }
    IShellLinkW_Release(sl);
}

static void startup_folder(ArItem* list, int* count, const wchar_t* dir, const wchar_t* sid, int hive_loaded) {
    wchar_t find[MAX_PATH + 8], full[MAX_PATH + AR_NAME];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    _snwprintf(find, MAX_PATH + 8, L"%ls\\*", dir);
    find[MAX_PATH + 7] = 0;
    h = FindFirstFileW(find, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        ArItem* it;
        const wchar_t* dot;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || _wcsicmp(fd.cFileName, L"desktop.ini") == 0) continue;
        it = ar_add(list, count, AR_STARTUP);
        if (!it) break;
        wcopy(it->where, AR_WHERE, dir);
        wcopy(it->name, AR_NAME, fd.cFileName);
        _snwprintf(full, MAX_PATH + AR_NAME, L"%ls\\%ls", dir, fd.cFileName);
        full[MAX_PATH + AR_NAME - 1] = 0;
        dot = wcsrchr(fd.cFileName, L'.');
        if (dot && _wcsicmp(dot, L".lnk") == 0) shortcut_target(full, it->command, AR_CMD, it->program, AR_PROG);
        if (!it->command[0]) { wcopy(it->command, AR_CMD, full); wcopy(it->program, AR_PROG, full); }
        it->root = sid[0] ? HKEY_USERS : HKEY_LOCAL_MACHINE;
        wcopy(it->sid, 96, sid);
        if (sid[0]) sid_user(sid, it->user, sizeof it->user);
        it->can_switch = hive_loaded;
        it->enabled = hive_loaded ? approved_read(it->root, sid, L"StartupFolder", fd.cFileName) : 1;
        ar_finish(it);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void startup_folders(ArItem* list, int* count) {
    wchar_t dir[MAX_PATH], sid[96], prof[MAX_PATH], key[300];
    HKEY pl, k;
    DWORD i;
    if (SHGetFolderPathW(NULL, CSIDL_COMMON_STARTUP, NULL, SHGFP_TYPE_CURRENT, dir) == S_OK) startup_folder(list, count, dir, L"", 1);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &pl) != ERROR_SUCCESS) return;
    for (i = 0;; i++) {
        DWORD n = 96, pn = sizeof prof - sizeof(wchar_t), type = 0;
        LONG rc = RegEnumKeyExW(pl, i, sid, &n, NULL, NULL, NULL, NULL);
        int loaded;
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS || wcsncmp(sid, L"S-1-5-21-", 9) != 0) continue;
        if (RegOpenKeyExW(pl, sid, 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) continue;
        rc = RegQueryValueExW(k, L"ProfileImagePath", NULL, &type, (BYTE*)prof, &pn);
        RegCloseKey(k);
        if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;
        prof[pn / sizeof(wchar_t)] = 0;
        if (!ExpandEnvironmentStringsW(prof, dir, MAX_PATH)) continue;
        if (wcslen(dir) + 80 >= MAX_PATH) continue;
        wcscat(dir, L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
        _snwprintf(key, 300, L"%ls\\SOFTWARE", sid);
        loaded = RegOpenKeyExW(HKEY_USERS, key, 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS;
        if (loaded) RegCloseKey(k);
        startup_folder(list, count, dir, sid, loaded);
    }
    RegCloseKey(pl);
}

/* ------------------------------ scheduled tasks ------------------------------ */

static void task_one(ArItem* list, int* count, IRegisteredTask* t, const wchar_t* folder) {
    BSTR name = NULL, path = NULL, arg = NULL;
    VARIANT_BOOL on = VARIANT_TRUE;
    ITaskDefinition* def = NULL;
    IActionCollection* acts = NULL;
    IAction* act = NULL;
    IExecAction* ex = NULL;
    TASK_ACTION_TYPE type;
    ArItem* it;
    if (FAILED(IRegisteredTask_get_Name(t, &name)) || !name) return;
    it = ar_add(list, count, AR_TASK);
    if (!it) { SysFreeString(name); return; }
    wcopy(it->where, AR_WHERE, folder);
    wcopy(it->name, AR_NAME, name);
    SysFreeString(name);
    if (SUCCEEDED(IRegisteredTask_get_Enabled(t, &on))) it->enabled = on != VARIANT_FALSE;
    it->can_switch = 1;
    if (SUCCEEDED(IRegisteredTask_get_Definition(t, &def)) && def) {
        if (SUCCEEDED(ITaskDefinition_get_Actions(def, &acts)) && acts) {
            if (SUCCEEDED(IActionCollection_get_Item(acts, 1, &act)) && act) {
                if (SUCCEEDED(IAction_get_Type(act, &type)) && type == TASK_ACTION_EXEC
                    && SUCCEEDED(IAction_QueryInterface(act, &IID_IExecAction, (void**)&ex)) && ex) {
                    if (SUCCEEDED(IExecAction_get_Path(ex, &path)) && path) {
                        IExecAction_get_Arguments(ex, &arg);
                        _snwprintf(it->command, AR_CMD, L"%ls%ls%ls", path, arg && arg[0] ? L" " : L"", arg ? arg : L"");
                        it->command[AR_CMD - 1] = 0;
                        /* the program is its own field here: no guessing where it ends */
                        {
                            wchar_t raw[AR_PROG], full[AR_PROG];
                            size_t n = wcslen(path);
                            if (n >= 2 && path[0] == L'"' && path[n - 1] == L'"') { wcopy(raw, AR_PROG, path + 1); if (wcslen(raw)) raw[wcslen(raw) - 1] = 0; }
                            else wcopy(raw, AR_PROG, path);
                            if (!ExpandEnvironmentStringsW(raw, it->program, AR_PROG)) wcopy(it->program, AR_PROG, raw);
                            if (it->program[0] && it->program[1] != L':' && it->program[0] != L'\\' && SearchPathW(NULL, it->program, L".exe", AR_PROG, full, NULL))
                                wcopy(it->program, AR_PROG, full);
                            /* %LOCALAPPDATA% and the like mean the place of whoever the task runs as, not ours:
                             * when our reading of it is not a file, the place stays as it is written */
                            if (wcschr(raw, L'%') && !is_file(it->program)) wcopy(it->program, AR_PROG, raw);
                        }
                    }
                    if (path) SysFreeString(path);
                    if (arg) SysFreeString(arg);
                    IExecAction_Release(ex);
                } else { it->no_program = 1; wcopy(it->command, AR_CMD, L"(not a program)"); }
                IAction_Release(act);
            }
            IActionCollection_Release(acts);
        }
        ITaskDefinition_Release(def);
    }
    ar_finish(it);
}

static void task_folder(ArItem* list, int* count, ITaskFolder* f, const wchar_t* path, int depth) {
    IRegisteredTaskCollection* tasks = NULL;
    ITaskFolderCollection* subs = NULL;
    LONG n = 0, i;
    VARIANT idx;
    if (depth > 6 || _wcsnicmp(path, L"\\Microsoft\\Windows", 18) == 0) return;      /* Windows' own: hundreds, none of them brought by anybody */
    if (SUCCEEDED(ITaskFolder_GetTasks(f, TASK_ENUM_HIDDEN, &tasks)) && tasks) {
        IRegisteredTaskCollection_get_Count(tasks, &n);
        for (i = 1; i <= n; i++) {
            IRegisteredTask* t = NULL;
            VariantInit(&idx); idx.vt = VT_I4; idx.lVal = i;
            if (SUCCEEDED(IRegisteredTaskCollection_get_Item(tasks, idx, &t)) && t) { task_one(list, count, t, path); IRegisteredTask_Release(t); }
        }
        IRegisteredTaskCollection_Release(tasks);
    }
    if (SUCCEEDED(ITaskFolder_GetFolders(f, 0, &subs)) && subs) {
        n = 0;
        ITaskFolderCollection_get_Count(subs, &n);
        for (i = 1; i <= n; i++) {
            ITaskFolder* sub = NULL;
            BSTR sp = NULL;
            VariantInit(&idx); idx.vt = VT_I4; idx.lVal = i;
            if (SUCCEEDED(ITaskFolderCollection_get_Item(subs, idx, &sub)) && sub) {
                if (SUCCEEDED(ITaskFolder_get_Path(sub, &sp)) && sp) { task_folder(list, count, sub, sp, depth + 1); SysFreeString(sp); }
                ITaskFolder_Release(sub);
            }
        }
        ITaskFolderCollection_Release(subs);
    }
}

static ITaskService* task_service(void) {
    ITaskService* svc = NULL;
    VARIANT none;
    VariantInit(&none);
    if (FAILED(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void**)&svc)) || !svc) return NULL;
    if (FAILED(ITaskService_Connect(svc, none, none, none, none))) { ITaskService_Release(svc); return NULL; }
    return svc;
}

static void tasks(ArItem* list, int* count) {
    ITaskService* svc = task_service();
    ITaskFolder* root = NULL;
    BSTR path = SysAllocString(L"\\");
    if (svc && path && SUCCEEDED(ITaskService_GetFolder(svc, path, &root)) && root) {
        task_folder(list, count, root, L"\\", 0);
        ITaskFolder_Release(root);
    }
    if (path) SysFreeString(path);
    if (svc) ITaskService_Release(svc);
}

static HRESULT task_switch(const ArItem* it, int on) {
    ITaskService* svc = task_service();
    ITaskFolder* f = NULL;
    IRegisteredTask* t = NULL;
    BSTR folder = SysAllocString(it->where), name = SysAllocString(it->name);
    HRESULT hr = E_FAIL;
    if (svc && folder && name && SUCCEEDED(hr = ITaskService_GetFolder(svc, folder, &f)) && f) {
        if (SUCCEEDED(hr = ITaskFolder_GetTask(f, name, &t)) && t) {
            hr = IRegisteredTask_put_Enabled(t, on ? VARIANT_TRUE : VARIANT_FALSE);
            IRegisteredTask_Release(t);
        }
        ITaskFolder_Release(f);
    }
    if (folder) SysFreeString(folder);
    if (name) SysFreeString(name);
    if (svc) ITaskService_Release(svc);
    return hr;
}

/* ------------------------------ services ------------------------------ */

/* the start type a service had before it was switched off here: -1 = it was not */
static int off_read(const wchar_t* name, int* delayed) {
    wchar_t line[400], *tab, *tab2;
    FILE* f = g_ar_off[0] ? _wfopen(g_ar_off, L"rt, ccs=UTF-8") : NULL;
    int prior = -1;
    if (!f) return -1;
    while (fgetws(line, 400, f)) {
        tab = wcschr(line, L'\t');
        if (!tab) continue;
        *tab = 0;
        if (_wcsicmp(line, name) != 0) continue;
        prior = _wtoi(tab + 1);
        tab2 = wcschr(tab + 1, L'\t');
        if (delayed) *delayed = tab2 ? _wtoi(tab2 + 1) : 0;
    }
    fclose(f);
    return prior;
}

/* rewrite the file without `name`, and with a new line for it when prior >= 0 */
static void off_write(const wchar_t* name, int prior, int delayed) {
    wchar_t tmp[MAX_PATH + 8], line[400], copy[400], *tab;
    FILE* in;
    FILE* out;
    if (!g_ar_off[0]) return;
    _snwprintf(tmp, MAX_PATH + 8, L"%ls.new", g_ar_off);
    tmp[MAX_PATH + 7] = 0;
    out = _wfopen(tmp, L"wt, ccs=UTF-8");
    if (!out) return;
    in = _wfopen(g_ar_off, L"rt, ccs=UTF-8");
    if (in) {
        while (fgetws(line, 400, in)) {
            wcscpy(copy, line);
            tab = wcschr(copy, L'\t');
            if (!tab) continue;
            *tab = 0;
            if (_wcsicmp(copy, name) != 0) fputws(line, out);
        }
        fclose(in);
    }
    if (prior >= 0) fwprintf(out, L"%ls\t%d\t%d\n", name, prior, delayed);
    fclose(out);
    MoveFileExW(tmp, g_ar_off, MOVEFILE_REPLACE_EXISTING);
}

static void services(ArItem* list, int* count) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    BYTE* buf;
    DWORD need = 0, n = 0, resume = 0, i;
    ENUM_SERVICE_STATUS_PROCESSW* e;
    if (!scm) return;
    buf = (BYTE*)malloc(256 * 1024);
    if (buf && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf, 256 * 1024, &need, &n, &resume, NULL)) {
        e = (ENUM_SERVICE_STATUS_PROCESSW*)buf;
        for (i = 0; i < n; i++) {
            BYTE cfgbuf[8192];
            QUERY_SERVICE_CONFIGW* cfg = (QUERY_SERVICE_CONFIGW*)cfgbuf;
            wchar_t program[AR_PROG], dll[AR_PROG], key[400], raw[AR_PROG];
            DWORD got = 0, dn = sizeof raw - sizeof(wchar_t), type = 0;
            SC_HANDLE s = OpenServiceW(scm, e[i].lpServiceName, SERVICE_QUERY_CONFIG);
            int prior, ok;
            HKEY k;
            ArItem* it;
            if (!s) continue;
            ok = QueryServiceConfigW(s, cfg, sizeof cfgbuf, &got);
            CloseServiceHandle(s);
            if (!ok || !cfg->lpBinaryPathName) continue;
            prior = off_read(e[i].lpServiceName, NULL);
            /* what starts by itself, and what was switched off here (to switch it on again) */
            if (cfg->dwStartType != SERVICE_AUTO_START && prior < 0) continue;
            first_program(cfg->lpBinaryPathName, program, AR_PROG);
            /* a service inside Windows' shared host: its own part is the DLL named in the registry */
            _snwprintf(key, 400, L"SYSTEM\\CurrentControlSet\\Services\\%ls\\Parameters", e[i].lpServiceName);
            key[399] = 0;
            dll[0] = 0;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
                if (RegQueryValueExW(k, L"ServiceDll", NULL, &type, (BYTE*)raw, &dn) == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
                    raw[dn / sizeof(wchar_t)] = 0;
                    if (!ExpandEnvironmentStringsW(raw, dll, AR_PROG)) dll[0] = 0;
                }
                RegCloseKey(k);
            }
            if (dll[0]) wcscpy(program, dll);
            if (program[0] && in_windows(program) && !is_launcher(program) && prior < 0) continue;          /* Windows' own */
            it = ar_add(list, count, AR_SERVICE);
            if (!it) break;
            wcopy(it->name, AR_NAME, e[i].lpServiceName);
            wcopy(it->label, AR_NAME, e[i].lpDisplayName);
            wcopy(it->command, AR_CMD, cfg->lpBinaryPathName);
            wcopy(it->program, AR_PROG, program);
            it->enabled = cfg->dwStartType != SERVICE_DISABLED;
            it->can_switch = _wcsicmp(it->name, AR_AGENT) != 0 && _wcsicmp(it->name, AR_SENSOR) != 0;
            ar_finish(it);
        }
    }
    free(buf);
    CloseServiceHandle(scm);
}

static DWORD service_switch(const ArItem* it, int on) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s;
    BYTE cfgbuf[8192];
    QUERY_SERVICE_CONFIGW* cfg = (QUERY_SERVICE_CONFIGW*)cfgbuf;
    SERVICE_DELAYED_AUTO_START_INFO delay;
    SERVICE_STATUS st;
    DWORD got = 0, err = 0;
    int prior, delayed = 0;
    if (!scm) return GetLastError();
    s = OpenServiceW(scm, it->name, SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_STOP);
    if (!s) { err = GetLastError(); CloseServiceHandle(scm); return err; }
    if (!on) {
        if (!QueryServiceConfigW(s, cfg, sizeof cfgbuf, &got)) err = GetLastError();
        else {
            if (QueryServiceConfig2W(s, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (BYTE*)&delay, sizeof delay, &got)) delayed = delay.fDelayedAutostart != 0;
            if (cfg->dwStartType != SERVICE_DISABLED) off_write(it->name, (int)cfg->dwStartType, delayed);      /* kept before the change: never a service disabled with no way back */
            if (!ChangeServiceConfigW(s, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL)) {
                err = GetLastError();
                if (cfg->dwStartType != SERVICE_DISABLED) off_write(it->name, -1, 0);
            } else ControlService(s, SERVICE_CONTROL_STOP, &st);          /* best effort: it no longer starts either way */
        }
    } else {
        prior = off_read(it->name, &delayed);
        if (prior < 0) prior = SERVICE_AUTO_START;
        if (!ChangeServiceConfigW(s, SERVICE_NO_CHANGE, (DWORD)prior, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL)) err = GetLastError();
        else {
            if (delayed) { delay.fDelayedAutostart = TRUE; ChangeServiceConfig2W(s, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delay); }
            off_write(it->name, -1, 0);
        }
    }
    CloseServiceHandle(s);
    CloseServiceHandle(scm);
    return err;
}

/* ------------------------------ the list ------------------------------ */

/* (the console may ask while progseen.c looks: one at a time) */
static SRWLOCK g_ar_lock = SRWLOCK_INIT;
static int ar_collect(ArItem* list) {
    int count = 0;
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    AcquireSRWLockExclusive(&g_ar_lock);
    memset(&g_ar_trust, 0, sizeof g_ar_trust);
    ar_ready();
    run_values(list, &count);
    startup_folders(list, &count);
    tasks(list, &count);
    services(list, &count);
    sd_trust_close(&g_ar_trust);
    ReleaseSRWLockExclusive(&g_ar_lock);
    if (SUCCEEDED(co)) CoUninitialize();
    return count;
}

/* Every entry whose program is known, for another part of this process. How many there were. */
int autoruns_each(void (*fn)(const SdStartItem* it, void* arg), void* arg) {
    ArItem* list = (ArItem*)calloc(AR_MAX, sizeof(ArItem));
    int count, i, n = 0;
    if (!list) return 0;
    count = ar_collect(list);
    for (i = 0; i < count; i++) {
        SdStartItem s;
        const ArItem* it = &list[i];
        char u[AR_NAME * 3 + 8];
        memset(&s, 0, sizeof s);
        if (!it->program[0] || !WideCharToMultiByte(CP_UTF8, 0, it->program, -1, s.program, sizeof s.program, NULL, NULL)) continue;
        s.kind = AR_KIND[it->kind]; s.sig = it->sig; s.org_kind = it->org_kind;
        s.enabled = it->enabled;
        if (!WideCharToMultiByte(CP_UTF8, 0, it->command, -1, s.command, sizeof s.command, NULL, NULL)) s.command[0] = 0;
        sd_copy(s.org, sizeof s.org, it->org);
        if (WideCharToMultiByte(CP_UTF8, 0, it->name, -1, u, sizeof u, NULL, NULL)) sd_copy(s.name, sizeof s.name, u);
        if (it->label[0] && WideCharToMultiByte(CP_UTF8, 0, it->label, -1, u, sizeof u, NULL, NULL)) {
            size_t len = strlen(s.name);
            snprintf(s.name + len, sizeof s.name - len, "%s%s", len ? " | " : "", u);
        }
        fn(&s, arg);
        n++;
    }
    free(list);
    return n;
}

typedef struct { char* b; size_t cap, len; } ArBuf;
static void ab_raw(ArBuf* j, const char* s) {
    size_t n = strlen(s);
    if (j->len + n + 1 > j->cap) return;
    memcpy(j->b + j->len, s, n + 1);
    j->len += n;
}
static void ab_text(ArBuf* j, const char* s) {
    char one[3];
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { one[0] = '\\'; one[1] = (char)c; one[2] = 0; }
        else { one[0] = c < 0x20 || c == 0x7f ? ' ' : (char)c; one[1] = 0; }
        ab_raw(j, one);
    }
}
static void ab_wide(ArBuf* j, const wchar_t* w) {
    char u[AR_CMD * 3 + 8];
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, u, sizeof u, NULL, NULL)) u[0] = 0;
    ab_text(j, u);
}

/* What starts by itself, as a JSON array (to free()); *n gets how many. NULL = out of memory. */
char* autoruns_json(int* n) {
    ArItem* list = (ArItem*)calloc(AR_MAX, sizeof(ArItem));
    ArBuf j;
    char num[64];
    int count, i, sent = 0;
    if (n) *n = 0;
    if (!list) return NULL;
    count = ar_collect(list);
    j.cap = (size_t)count * AR_ITEM_JSON + 64; j.len = 0;
    if (j.cap > AR_JSON_MAX) j.cap = AR_JSON_MAX;
    j.b = (char*)malloc(j.cap);
    if (!j.b) { free(list); return NULL; }
    j.b[0] = 0;
    ab_raw(&j, "[");
    for (i = 0; i < count; i++) {
        ArItem* it = &list[i];
        if (j.len + AR_ITEM_JSON > j.cap) break;        /* never half an entry */
        sent++;
        ab_raw(&j, i ? ",{\"i\":\"" : "{\"i\":\"");
        ab_raw(&j, it->id);
        ab_raw(&j, "\",\"k\":\""); ab_raw(&j, AR_KIND[it->kind]);
        ab_raw(&j, "\",\"w\":\""); ab_wide(&j, it->where);
        ab_raw(&j, "\",\"n\":\""); ab_wide(&j, it->name);
        ab_raw(&j, "\",\"l\":\""); ab_wide(&j, it->label);
        ab_raw(&j, "\",\"c\":\""); ab_wide(&j, it->command);
        ab_raw(&j, "\",\"p\":\""); ab_wide(&j, it->program);
        ab_raw(&j, "\",\"u\":\""); ab_text(&j, it->user);
        ab_raw(&j, "\",\"o\":\""); ab_text(&j, it->org);
        snprintf(num, sizeof num, "\",\"g\":%d,\"m\":%d,\"e\":%d,\"x\":%d}", it->sig, it->org_kind, it->enabled, it->can_switch);
        ab_raw(&j, num);
    }
    ab_raw(&j, "]");
    if (n) *n = sent;
    free(list);
    return j.b;
}

/* Switch the entry `id` off (on = 0) or on again. 0 = done; `why` gets one line for the
 * console (server/app/autoruns.py reads it: keep in step). */
int autoruns_switch(const char* id, int on, char* why, int whysz) {
    ArItem* list = (ArItem*)calloc(AR_MAX, sizeof(ArItem));
    ArItem* it = NULL;
    HRESULT co;
    unsigned long err = 0;
    int count, i;
    if (!list) { snprintf(why, (size_t)whysz, "autoruns: out of memory"); return -1; }
    count = ar_collect(list);
    for (i = 0; i < count; i++) if (strcmp(list[i].id, id) == 0) { it = &list[i]; break; }
    if (!it) { snprintf(why, (size_t)whysz, "autoruns: no such entry"); free(list); return -1; }
    if (!it->can_switch) { snprintf(why, (size_t)whysz, "autoruns: not to be switched"); free(list); return -1; }
    co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    switch (it->kind) {
    case AR_RUN:     err = (unsigned long)approved_write(it->root, it->sid, it->wow ? L"Run32" : L"Run", it->name, on); break;
    case AR_STARTUP: err = (unsigned long)approved_write(it->root, it->sid, L"StartupFolder", it->name, on); break;
    case AR_TASK:    { HRESULT hr = task_switch(it, on); err = FAILED(hr) ? (unsigned long)hr : 0; } break;
    case AR_SERVICE: err = service_switch(it, on); break;
    default:         err = ERROR_NOT_SUPPORTED;
    }
    if (SUCCEEDED(co)) CoUninitialize();
    if (err) snprintf(why, (size_t)whysz, "autoruns: could not be switched (err=0x%lx)", err);
    else {
        snprintf(why, (size_t)whysz, "autoruns: %s %s", on ? "on" : "off", id);
        sd_log("autoruns: an entry (%s) was switched %s", AR_KIND[it->kind], on ? "on" : "off");
    }
    free(list);
    return err ? -1 : 0;
}

/* ---- as a part (modules.c) ---- */
/* "autoruns": what starts by itself on this PC (autoruns.c). args = "list" (the list goes to
 * the server as the data of this command; it is sent only when asked for), "off <id>" or
 * "on <id>" (one entry is switched). The console reads `detail`
 * (server/app/autoruns.py): keep the two in step. 0 = done. */
static int autoruns_answer(const char* id, const char* args, char* detail, int dsz) {
    char* list;
    char* body;
    long status = 0;
    size_t cap;
    int n = 0, rc;
    if (strncmp(args, "off ", 4) == 0) return autoruns_switch(args + 4, 0, detail, dsz);
    if (strncmp(args, "on ", 3) == 0) return autoruns_switch(args + 3, 1, detail, dsz);
    if (strcmp(args, "list") != 0) { snprintf(detail, dsz, "autoruns: bad request"); return -1; }
    list = autoruns_json(&n);
    if (!list) { snprintf(detail, dsz, "autoruns: out of memory"); return -1; }
    cap = strlen(list) + 100;
    body = (char*)malloc(cap);
    if (!body) { free(list); snprintf(detail, dsz, "autoruns: out of memory"); return -1; }
    snprintf(body, cap, "{\"oldest\":0,\"scanned\":%d,\"matched\":%d,\"events\":%s}", n, n, list);
    free(list);
    rc = uploader_command_data(id, body, &status);
    free(body);
    if (rc != 0 || status != 200) { snprintf(detail, dsz, "autoruns: found %d, could not be sent (http %ld)", n, status); return -1; }
    snprintf(detail, dsz, "autoruns: sent %d", n);
    return 0;
}

static const SdCommandKind AUTORUNS_COMMANDS[] = { { "autoruns", autoruns_answer, 0 }, { NULL, NULL, 0 } };
const SdModule sd_mod_autoruns = { "autoruns", NULL, NULL, NULL, NULL, AUTORUNS_COMMANDS };
