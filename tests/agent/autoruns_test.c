/* What starts by itself (src/autoruns.c): that the entries of the four places are found with
 * the program they start, that Windows' own are left out, that an entry is switched off the
 * way Windows does it and comes back as it was, and that sheepdog's own are not switched.
 * Usage: autoruns_test <scratch folder>. It makes entries of its own (names beginning with
 * "sdtest": two Run values, a RunOnce value, two files in the Startup folder, a scheduled task,
 * two services that are never started) and removes them at the end.
 * It changes the PC's start: run it in the test VM, not on a PC in use. */
#include "../../src/autoruns.c"
#include "t.h"

static char g_root[MAX_PATH];
static wchar_t g_rootw[MAX_PATH], g_exe[MAX_PATH], g_spaced[MAX_PATH];
static ArItem* g_list;
static int g_count;

static void relist(void) { g_count = ar_collect(g_list); ar_begin(g_rootw); }
static ArItem* find(int kind, const wchar_t* name) {
    int i;
    for (i = 0; i < g_count; i++) if (g_list[i].kind == kind && _wcsicmp(g_list[i].name, name) == 0) return &g_list[i];
    return NULL;
}
static int same(const wchar_t* a, const wchar_t* b) { return _wcsicmp(a, b) == 0; }

static LONG run_set(HKEY root, const wchar_t* key, REGSAM view, const wchar_t* name, const wchar_t* data) {
    HKEY k;
    LONG rc = RegCreateKeyExW(root, key, 0, NULL, 0, KEY_SET_VALUE | view, NULL, &k, NULL);
    if (rc != ERROR_SUCCESS) return rc;
    rc = data ? RegSetValueExW(k, name, 0, REG_SZ, (const BYTE*)data, (DWORD)((wcslen(data) + 1) * sizeof(wchar_t))) : RegDeleteValueW(k, name);
    RegCloseKey(k);
    return rc;
}
static int approved_byte(HKEY root, const wchar_t* list, const wchar_t* name) {
    wchar_t key[300];
    BYTE data[16];
    DWORD n = sizeof data;
    HKEY k;
    int b = -1;
    _snwprintf(key, 300, AR_APPROVED L"%ls", list);
    if (RegOpenKeyExW(root, key, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return -1;
    if (RegQueryValueExW(k, name, NULL, NULL, data, &n) == ERROR_SUCCESS && n == 12) b = data[0];
    RegCloseKey(k);
    return b;
}
static void approved_forget(HKEY root, const wchar_t* list, const wchar_t* name) {
    wchar_t key[300];
    _snwprintf(key, 300, AR_APPROVED L"%ls", list);
    run_set(root, key, KEY_WOW64_64KEY, name, NULL);
}

static int make_shortcut(const wchar_t* lnk, const wchar_t* target, const wchar_t* args) {
    IShellLinkW* sl = NULL;
    IPersistFile* pf = NULL;
    int ok = 0;
    if (FAILED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void**)&sl))) return 0;
    IShellLinkW_SetPath(sl, target);
    IShellLinkW_SetArguments(sl, args);
    if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void**)&pf))) { ok = SUCCEEDED(IPersistFile_Save(pf, lnk, TRUE)); IPersistFile_Release(pf); }
    IShellLinkW_Release(sl);
    return ok;
}

static int run_cmd(const wchar_t* line) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t buf[1200];
    DWORD code = 99;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    wcsncpy(buf, line, 1199); buf[1199] = 0;
    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return -1;
    WaitForSingleObject(pi.hProcess, 60000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (int)code;
}

static DWORD svc_start_type(const wchar_t* name, int* delayed) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s;
    BYTE buf[8192];
    QUERY_SERVICE_CONFIGW* cfg = (QUERY_SERVICE_CONFIGW*)buf;
    SERVICE_DELAYED_AUTO_START_INFO d;
    DWORD got = 0, type = 99;
    if (!scm) return 99;
    s = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG);
    if (s) {
        if (QueryServiceConfigW(s, cfg, sizeof buf, &got)) type = cfg->dwStartType;
        if (delayed) *delayed = QueryServiceConfig2W(s, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (BYTE*)&d, sizeof d, &got) && d.fDelayedAutostart;
        CloseServiceHandle(s);
    }
    CloseServiceHandle(scm);
    return type;
}
static int svc_make(const wchar_t* name, const wchar_t* bin, int delayed) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE), s;
    SERVICE_DELAYED_AUTO_START_INFO d;
    int ok = 0;
    if (!scm) return 0;
    s = CreateServiceW(scm, name, L"sdtest service (made by a test, never started)", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                       SERVICE_AUTO_START, SERVICE_ERROR_IGNORE, bin, NULL, NULL, NULL, NULL, NULL);
    if (s) {
        ok = 1;
        if (delayed) { d.fDelayedAutostart = TRUE; ok = ChangeServiceConfig2W(s, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &d) != 0; }
        CloseServiceHandle(s);
    }
    CloseServiceHandle(scm);
    return ok;
}
static void svc_remove(const wchar_t* name) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s;
    if (!scm) return;
    s = OpenServiceW(scm, name, DELETE);
    if (s) { DeleteService(s); CloseServiceHandle(s); }
    CloseServiceHandle(scm);
}
static int off_has(const wchar_t* name) { return off_read(name, NULL) >= 0; }

static void cleanup(const wchar_t* startup) {
    wchar_t p[MAX_PATH + 40];
    run_set(HKEY_LOCAL_MACHINE, AR_RUNKEY, KEY_WOW64_64KEY, L"sdtest-run", NULL);
    run_set(HKEY_LOCAL_MACHINE, AR_RUNKEY, KEY_WOW64_32KEY, L"sdtest-run32", NULL);
    run_set(HKEY_LOCAL_MACHINE, AR_RUNKEY L"Once", KEY_WOW64_64KEY, L"sdtest-once", NULL);
    run_set(HKEY_CURRENT_USER, AR_RUNKEY, 0, L"sdtest-mine", NULL);
    approved_forget(HKEY_LOCAL_MACHINE, L"Run", L"sdtest-run");
    approved_forget(HKEY_LOCAL_MACHINE, L"Run32", L"sdtest-run32");
    approved_forget(HKEY_CURRENT_USER, L"Run", L"sdtest-mine");
    approved_forget(HKEY_LOCAL_MACHINE, L"StartupFolder", L"sdtest.lnk");
    approved_forget(HKEY_LOCAL_MACHINE, L"StartupFolder", L"sdtest.cmd");
    if (startup[0]) {
        _snwprintf(p, MAX_PATH + 40, L"%ls\\sdtest.lnk", startup); DeleteFileW(p);
        _snwprintf(p, MAX_PATH + 40, L"%ls\\sdtest.cmd", startup); DeleteFileW(p);
    }
    run_cmd(L"schtasks.exe /delete /tn sdtest-task /f");
    svc_remove(L"sdtestsvc");
    svc_remove(L"sdtestsvc2");
    svc_remove(L"sdtestsvc3");
}

int main(int argc, char** argv) {
    wchar_t self[MAX_PATH], startup[MAX_PATH] = L"", p[MAX_PATH + 40], line[1200], prog[AR_PROG], sys[MAX_PATH];
    char why[200], *json;
    ArItem* it;
    HRESULT co;
    int i, n = 0, delayed = 0, tray_was_there;

    if (argc < 2) { printf("usage: autoruns_test <scratch dir>\n"); return 2; }
    printf("autoruns_test\n");
    if (!test_is_elevated()) { printf("  this test needs an elevated prompt (it makes services and a task)\n"); return 2; }
    snprintf(g_root, sizeof g_root, "%s\\autoruns-test", argv[1]);
    CreateDirectoryA(argv[1], NULL);
    CreateDirectoryA(g_root, NULL);
    MultiByteToWideChar(CP_ACP, 0, g_root, -1, g_rootw, MAX_PATH);
    ar_begin(g_rootw);
    DeleteFileW(g_ar_off);
    g_list = (ArItem*)calloc(AR_MAX, sizeof(ArItem));
    co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetSystemDirectoryW(sys, MAX_PATH);
    _snwprintf(g_exe, MAX_PATH, L"%ls\\sdtest-prog.exe", g_rootw);
    CopyFileW(self, g_exe, FALSE);
    _snwprintf(p, MAX_PATH, L"%ls\\with space", g_rootw);
    CreateDirectoryW(p, NULL);
    _snwprintf(g_spaced, MAX_PATH, L"%ls\\with space\\sdtest prog.exe", g_rootw);
    CopyFileW(self, g_spaced, FALSE);
    SHGetFolderPathW(NULL, CSIDL_COMMON_STARTUP, NULL, SHGFP_TYPE_CURRENT, startup);
    cleanup(startup);

    /* ---- the program of a command ---- */
    _snwprintf(line, 1200, L"\"%ls\" /background --x", g_spaced);
    first_program(line, prog, AR_PROG);
    CHECK(same(prog, g_spaced), "a quoted command: the program is what is between the quotes");
    _snwprintf(line, 1200, L"%ls /background --x", g_spaced);
    first_program(line, prog, AR_PROG);
    CHECK(same(prog, g_spaced), "an unquoted command with spaces in its place: the program is the part that is a file");
    _snwprintf(line, 1200, L"%ls\\with space\\sdtest prog /x", g_rootw);
    first_program(line, prog, AR_PROG);
    CHECK(same(prog, g_spaced), "...also when .exe is left out");
    first_program(L"cmd.exe /c echo hello", prog, AR_PROG);
    _snwprintf(p, MAX_PATH, L"%ls\\cmd.exe", sys);
    CHECK(same(prog, p), "a bare name is found where Windows would find it (%ls)", prog);
    first_program(L"%SystemRoot%\\System32\\rundll32.exe shell32.dll,Control_RunDLL", prog, AR_PROG);
    _snwprintf(p, MAX_PATH, L"%ls\\rundll32.exe", sys);
    CHECK(same(prog, p), "%%names%% are filled in");
    first_program(L"", prog, AR_PROG);
    CHECK(prog[0] == 0, "an empty command has no program");

    /* ---- Run values ---- */
    _snwprintf(line, 1200, L"\"%ls\" --sleep", g_exe);
    CHECK(run_set(HKEY_LOCAL_MACHINE, AR_RUNKEY, KEY_WOW64_64KEY, L"sdtest-run", line) == ERROR_SUCCESS
          && run_set(HKEY_LOCAL_MACHINE, AR_RUNKEY, KEY_WOW64_32KEY, L"sdtest-run32", line) == ERROR_SUCCESS
          && run_set(HKEY_LOCAL_MACHINE, AR_RUNKEY L"Once", KEY_WOW64_64KEY, L"sdtest-once", line) == ERROR_SUCCESS,
          "(the test's Run values are made)");
    tray_was_there = 0;
    {
        HKEY k;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, AR_RUNKEY, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
            tray_was_there = RegQueryValueExW(k, AR_TRAY, NULL, NULL, NULL, NULL) == ERROR_SUCCESS;
            RegCloseKey(k);
        }
        if (!tray_was_there) run_set(HKEY_LOCAL_MACHINE, AR_RUNKEY, KEY_WOW64_64KEY, AR_TRAY, line);
    }
    relist();
    it = find(AR_RUN, L"sdtest-run");
    CHECK(it && same(it->program, g_exe) && same(it->command, line) && it->enabled && it->can_switch && it->user[0] == 0
          && wcsstr(it->where, L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run") && strlen(it->id) == 16,
          "a Run value of the whole PC is listed with its program");
    CHECK(it && it->sig == SD_SIG_NONE, "...and with whether that program is signed (the test's is not: %d)", it ? it->sig : -1);
    {
        char id1[17] = "";
        ArItem* b;
        if (it) strcpy(id1, it->id);
        b = find(AR_RUN, L"sdtest-run32");
        CHECK(b && wcsstr(b->where, L"WOW6432Node") && b->wow == 1 && strcmp(b->id, id1) != 0, "the 32-bit side is listed as its own entry");
        b = find(AR_ONCE, L"sdtest-once");
        CHECK(b && !b->can_switch, "a RunOnce value is listed, and not to be switched");
        CHECK(b && autoruns_switch(b->id, 0, why, sizeof why) != 0 && strcmp(why, "autoruns: not to be switched") == 0, "...asking for it is refused (%s)", why);
        b = find(AR_RUN, AR_TRAY);
        CHECK(b && !b->can_switch && autoruns_switch(b->id, 0, why, sizeof why) != 0 && approved_byte(HKEY_LOCAL_MACHINE, L"Run", AR_TRAY) != 3,
              "sheepdog's own entry is not to be switched");
        relist();
        it = find(AR_RUN, L"sdtest-run");
        CHECK(it && strcmp(it->id, id1) == 0, "an entry has the same id every time it is listed");
        CHECK(autoruns_switch(id1, 0, why, sizeof why) == 0 && strncmp(why, "autoruns: off ", 14) == 0 && strcmp(why + 14, id1) == 0, "it is switched off (%s)", why);
        CHECK(approved_byte(HKEY_LOCAL_MACHINE, L"Run", L"sdtest-run") == 3, "...with the mark Task Manager sets, and the value itself stays");
        relist();
        it = find(AR_RUN, L"sdtest-run");
        CHECK(it && !it->enabled && same(it->command, line), "the list shows it as off");
        CHECK(autoruns_switch(id1, 1, why, sizeof why) == 0 && approved_byte(HKEY_LOCAL_MACHINE, L"Run", L"sdtest-run") == 2, "it is switched on again (%s)", why);
        relist();
        it = find(AR_RUN, L"sdtest-run");
        CHECK(it && it->enabled, "the list shows it as on");
        b = find(AR_RUN, L"sdtest-run32");
        CHECK(b && autoruns_switch(b->id, 0, why, sizeof why) == 0 && approved_byte(HKEY_LOCAL_MACHINE, L"Run32", L"sdtest-run32") == 3
              && approved_byte(HKEY_LOCAL_MACHINE, L"Run", L"sdtest-run32") == -1, "the 32-bit side has its own mark");
    }
    CHECK(autoruns_switch("0123456789abcdef", 0, why, sizeof why) != 0 && strcmp(why, "autoruns: no such entry") == 0, "an id that is not in the list is refused");
    if (!tray_was_there) run_set(HKEY_LOCAL_MACHINE, AR_RUNKEY, KEY_WOW64_64KEY, AR_TRAY, NULL);

    /* a person's own Run value: listed while that person's part of the registry is there */
    if (run_set(HKEY_CURRENT_USER, AR_RUNKEY, 0, L"sdtest-mine", line) == ERROR_SUCCESS) {
        relist();
        it = find(AR_RUN, L"sdtest-mine");
        if (it) {
            CHECK(it->user[0] && it->root == HKEY_USERS && it->sid[0] && it->can_switch, "a person's own Run value is listed with whose it is");
            CHECK(autoruns_switch(it->id, 0, why, sizeof why) == 0 && approved_byte(HKEY_CURRENT_USER, L"Run", L"sdtest-mine") == 3,
                  "...and switched off in that person's part of the registry");
        } else SKIP("this account's part of the registry is not under HKEY_USERS as S-1-5-21-... (the test runs as a system account?)");
    }

    /* ---- the Startup folder ---- */
    CHECK(startup[0] != 0, "(the Startup folder of the whole PC is known)");
    _snwprintf(p, MAX_PATH + 40, L"%ls\\sdtest.lnk", startup);
    CHECK(make_shortcut(p, g_spaced, L"--from-startup"), "(a shortcut is put there)");
    _snwprintf(p, MAX_PATH + 40, L"%ls\\sdtest.cmd", startup);
    { FILE* f = _wfopen(p, L"wb"); if (f) { fputs("rem made by a test\r\n", f); fclose(f); } }
    relist();
    it = find(AR_STARTUP, L"sdtest.lnk");
    CHECK(it && same(it->program, g_spaced) && wcsstr(it->command, L"--from-startup") && same(it->where, startup) && it->enabled && it->can_switch,
          "a shortcut in the Startup folder is listed with the program it starts");
    CHECK(it && autoruns_switch(it->id, 0, why, sizeof why) == 0 && approved_byte(HKEY_LOCAL_MACHINE, L"StartupFolder", L"sdtest.lnk") == 3
          && GetFileAttributesW((_snwprintf(p, MAX_PATH + 40, L"%ls\\sdtest.lnk", startup), p)) != INVALID_FILE_ATTRIBUTES,
          "it is switched off with Windows' mark; the shortcut stays where it is");
    relist();
    it = find(AR_STARTUP, L"sdtest.lnk");
    CHECK(it && !it->enabled && autoruns_switch(it->id, 1, why, sizeof why) == 0 && approved_byte(HKEY_LOCAL_MACHINE, L"StartupFolder", L"sdtest.lnk") == 2,
          "...and on again");
    it = find(AR_STARTUP, L"sdtest.cmd");
    _snwprintf(p, MAX_PATH + 40, L"%ls\\sdtest.cmd", startup);
    CHECK(it && same(it->program, p), "a file that is not a shortcut is its own program");
    CHECK(find(AR_STARTUP, L"desktop.ini") == NULL, "the folder's own settings file is not an entry");

    /* ---- scheduled tasks ---- */
    _snwprintf(line, 1200, L"schtasks.exe /create /tn sdtest-task /tr \"'%ls' --from-task\" /sc onlogon /ru SYSTEM /f", g_spaced);
    CHECK(run_cmd(line) == 0, "(a task is made)");
    relist();
    it = find(AR_TASK, L"sdtest-task");
    CHECK(it && same(it->where, L"\\") && same(it->program, g_spaced) && wcsstr(it->command, L"--from-task") && it->enabled && it->can_switch,
          "a scheduled task is listed with the program it starts (%ls)", it ? it->program : L"-");
    CHECK(it && autoruns_switch(it->id, 0, why, sizeof why) == 0, "it is switched off (%s)", why);
    relist();
    it = find(AR_TASK, L"sdtest-task");
    CHECK(it && !it->enabled, "...Task Scheduler has it as disabled, and it is still there");
    CHECK(it && autoruns_switch(it->id, 1, why, sizeof why) == 0, "it is switched on again");
    relist();
    it = find(AR_TASK, L"sdtest-task");
    CHECK(it && it->enabled, "...Task Scheduler has it as enabled");
    for (i = 0, n = 0; i < g_count; i++) if (g_list[i].kind == AR_TASK && _wcsnicmp(g_list[i].where, L"\\Microsoft\\Windows", 18) == 0) n++;
    CHECK(n == 0, "Windows' own tasks are not in the list");

    /* ---- services ---- */
    _snwprintf(line, 1200, L"\"%ls\" --service", g_exe);
    CHECK(svc_make(L"sdtestsvc", line, 0), "(a service is made; it is never started)");
    _snwprintf(line, 1200, L"%ls --service", g_spaced);
    CHECK(svc_make(L"sdtestsvc2", line, 1), "(another, with a delayed start and an unquoted place with spaces)");
    relist();
    it = find(AR_SERVICE, L"sdtestsvc");
    CHECK(it && same(it->program, g_exe) && it->enabled && it->can_switch && wcsstr(it->label, L"sdtest service"), "a service that starts by itself is listed with its program");
    CHECK(it && autoruns_switch(it->id, 0, why, sizeof why) == 0 && svc_start_type(L"sdtestsvc", NULL) == SERVICE_DISABLED && off_has(L"sdtestsvc"),
          "it is switched off: disabled, and the start type it had is kept (%s)", why);
    relist();
    it = find(AR_SERVICE, L"sdtestsvc");
    CHECK(it && !it->enabled && it->can_switch, "a service switched off here stays in the list, to be switched on again");
    CHECK(it && autoruns_switch(it->id, 0, why, sizeof why) == 0 && off_read(L"sdtestsvc", NULL) == SERVICE_AUTO_START,
          "switching it off twice does not lose the start type it had");
    CHECK(it && autoruns_switch(it->id, 1, why, sizeof why) == 0 && svc_start_type(L"sdtestsvc", NULL) == SERVICE_AUTO_START && !off_has(L"sdtestsvc"),
          "it is switched on again: the start type it had");
    it = find(AR_SERVICE, L"sdtestsvc2");
    CHECK(it && same(it->program, g_spaced), "an unquoted place with spaces: the program is found");
    CHECK(it && autoruns_switch(it->id, 0, why, sizeof why) == 0 && svc_start_type(L"sdtestsvc2", NULL) == SERVICE_DISABLED, "(the delayed one is switched off)");
    relist();
    it = find(AR_SERVICE, L"sdtestsvc2");
    CHECK(it && autoruns_switch(it->id, 1, why, sizeof why) == 0 && svc_start_type(L"sdtestsvc2", &delayed) == SERVICE_AUTO_START && delayed,
          "...and comes back as delayed as it was");
    /* a service that starts one of Windows' launchers: what it really starts is in its command */
    CHECK(svc_make(L"sdtestsvc3", L"%SystemRoot%\\System32\\cmd.exe /c echo sdtest", 0), "(a service that starts cmd.exe is made; never started)");
    relist();
    it = find(AR_SERVICE, L"sdtestsvc3");
    _snwprintf(p, MAX_PATH, L"%ls\\cmd.exe", sys);
    CHECK(it && same(it->program, p) && it->can_switch && wcsstr(it->command, L"echo sdtest"),
          "a service that starts one of Windows' launchers is in the list, with its command");
    CHECK(is_launcher(L"C:\\Windows\\System32\\RunDll32.exe") && is_launcher(L"powershell.exe") && !is_launcher(L"C:\\Windows\\System32\\spoolsv.exe")
          && !is_launcher(L"C:\\x\\cmd.exe.txt"), "(which programs count as launchers)");
    it = find(AR_SERVICE, L"WinDefend");
    if (it) CHECK(!it->can_switch && autoruns_switch(it->id, 0, why, sizeof why) != 0 && strcmp(why, "autoruns: not to be switched") == 0,
                  "Microsoft Defender's service is listed, and not to be switched from here");
    else SKIP("Microsoft Defender's service is not in the list on this PC");
    for (i = 0, n = 0; i < g_count; i++) if (g_list[i].kind == AR_TASK && g_list[i].no_program && g_list[i].program[0]) n++;
    CHECK(n == 0, "a task that starts no program has no program");
    relist();
    CHECK(find(AR_SERVICE, L"Schedule") == NULL && find(AR_SERVICE, L"Spooler") == NULL && find(AR_SERVICE, L"EventLog") == NULL,
          "Windows' own services are not in the list");
    for (i = 0, n = 0; i < g_count; i++) if (g_list[i].kind == AR_SERVICE && in_windows(g_list[i].program) && !is_launcher(g_list[i].program)) n++;
    CHECK(n == 0, "no other service in the list has its program in the Windows folder");
    it = find(AR_SERVICE, AR_AGENT);
    if (it) CHECK(!it->can_switch && autoruns_switch(it->id, 0, why, sizeof why) != 0, "sheepdog's own service is not to be switched");
    else SKIP("sheepdog is not installed here: its own service is not in the list");

    /* ---- the list as it is sent ---- */
    json = autoruns_json(&n);
    CHECK(json && n == g_count && json[0] == '[' && json[strlen(json) - 1] == ']', "the list as JSON (%d entries, %d bytes)", n, json ? (int)strlen(json) : 0);
    CHECK(json && strstr(json, "\"k\":\"task\",\"w\":\"\\\\\",\"n\":\"sdtest-task\"") && strstr(json, "\"n\":\"sdtestsvc\""), "...with the entries, backslashes escaped");
    {
        /* nothing unescaped: every quote outside a string's escape pairs up, no control characters */
        const char* c;
        int in = 0, bad = 0, depth = 0, maxd = 0;
        for (c = json ? json : ""; *c; c++) {
            if ((unsigned char)*c < 0x20) bad++;
            if (in) { if (*c == '\\' && c[1]) c++; else if (*c == '"') in = 0; }
            else if (*c == '"') in = 1;
            else if (*c == '{') { depth++; if (depth > maxd) maxd = depth; }
            else if (*c == '}') depth--;
        }
        CHECK(!in && !bad && depth == 0 && maxd == 1, "...and well formed");
    }
    free(json);
    printf("  (%d entries on this PC: ", g_count);
    for (i = 0; i < 5; i++) { int k, c = 0; for (k = 0; k < g_count; k++) if (g_list[k].kind == i) c++; printf("%s %d%s", AR_KIND[i], c, i < 4 ? ", " : ")\n"); }

    cleanup(startup);
    relist();
    CHECK(!find(AR_RUN, L"sdtest-run") && !find(AR_STARTUP, L"sdtest.lnk") && !find(AR_TASK, L"sdtest-task") && !find(AR_SERVICE, L"sdtestsvc")
          && !find(AR_SERVICE, L"sdtestsvc2") && !find(AR_SERVICE, L"sdtestsvc3"), "(the test's entries are gone again)");
    DeleteFileW(g_ar_off);
    if (SUCCEEDED(co)) CoUninitialize();
    free(g_list);
    return FINISH("autoruns_test");
}
