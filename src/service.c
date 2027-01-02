/* Run modes: console (interactive), test (offline XML replay), and Windows service. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdlib.h>


/* --------------------------- console --------------------------- */

static volatile LONG g_stop = 0;

static BOOL WINAPI ctrl_handler(DWORD type) {
    (void)type;
    InterlockedExchange(&g_stop, 1);
    return TRUE;
}

int run_console(const char* rules_path, const char* out_path) {
    SdRuleSet* rs;
    SdSink     sink;
    SdEngine   eng;
    HANDLE     sub = NULL;

    rs = (SdRuleSet*)malloc(sizeof *rs);
    if (!rs) return 1;
    if (rules_load(rules_path, rs) < 0) { free(rs); return 1; }
    sd_log("loaded %d rules from %s", rs->rule_count, rules_path);
    sd_copy(g_rules_version, sizeof g_rules_version, rs->version);
    sd_modules_rules(rs);
    if (sink_open(&sink, out_path, 1) != 0) { free(rs); return 1; }

    eng.rs = rs; eng.sink = &sink; eng.seen = 0; eng.hits = 0;
    uploader_start();  /* no-op if not enrolled */
    if (sysmon_subscribe(engine_on_event, &eng, &sub) != 0) { uploader_stop(); sink_close(&sink); free(rs); return 1; }

    status_mark_running("sysmon");
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
    sd_log("sheepdog watching '%s' -> %s . Ctrl-C to stop.", g_channel, out_path);
    while (!g_stop) Sleep(200);

    status_mark_running("none");
    sysmon_unsubscribe(sub);
    uploader_stop();
    sink_close(&sink);
    sd_log("stopped. seen=%llu hits=%llu", eng.seen, eng.hits);
    free(rs);
    return 0;
}

/* --------------------------- test (offline) --------------------------- */

int run_test(const char* rules_path, const char* xml_path, const char* out_path) {
    SdRuleSet* rs;
    SdSink    sink;
    SdEngine  eng;
    FILE*     f;
    long      sz;
    char*     data;
    const char* p;
    const char* marker = "</Event>";
    size_t    mlen = strlen(marker);

    rs = (SdRuleSet*)malloc(sizeof *rs);
    if (!rs) return 1;
    if (rules_load(rules_path, rs) < 0) { free(rs); return 1; }
    sd_log("loaded %d rules from %s", rs->rule_count, rules_path);
    sd_copy(g_rules_version, sizeof g_rules_version, rs->version);

    f = fopen(xml_path, "rb");
    if (!f) { sd_log("test: cannot open %s", xml_path); free(rs); return 1; }
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); free(rs); sd_log("test: empty file"); return 1; }
    data = (char*)malloc(sz + 1);
    if (!data) { fclose(f); free(rs); return 1; }
    sz = (long)fread(data, 1, sz, f);
    data[sz] = 0;
    fclose(f);

    if (sink_open(&sink, out_path, 1) != 0) { free(data); free(rs); return 1; }
    eng.rs = rs; eng.sink = &sink; eng.seen = 0; eng.hits = 0;
    uploader_start();  /* if enrolled, replayed alerts are uploaded too */

    p = data;
    while ((p = strstr(p, "<Event")) != NULL) {
        const char* end = strstr(p, marker);
        size_t len;
        char* chunk;
        SdEvent ev;
        if (!end) break;
        len = (size_t)(end - p) + mlen;
        chunk = (char*)malloc(len + 1);
        if (!chunk) break;
        memcpy(chunk, p, len);
        chunk[len] = 0;
        if (sysmon_xml_to_event(chunk, "testhost", &ev)) engine_on_event(&ev, &eng);
        free(chunk);
        p = end + mlen;
    }

    free(data);
    uploader_stop();  /* final synchronous flush of the spool */
    sink_close(&sink);
    free(rs);
    sd_log("test done. seen=%llu hits=%llu", eng.seen, eng.hits);
    return 0;
}

/* --------------------------- windows service --------------------------- */

static SERVICE_STATUS        g_svc_status;
static SERVICE_STATUS_HANDLE g_svc_handle;
static HANDLE                g_svc_stop_evt;

static void set_state(DWORD state, DWORD wait) {
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWaitHint = wait;
    g_svc_status.dwControlsAccepted =
        (state == SERVICE_START_PENDING) ? 0 : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    SetServiceStatus(g_svc_handle, &g_svc_status);
}

static DWORD WINAPI svc_ctrl(DWORD ctrl, DWORD ev, LPVOID data, LPVOID ctx) {
    (void)ev; (void)data; (void)ctx;
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        set_state(SERVICE_STOP_PENDING, 3000);
        SetEvent(g_svc_stop_evt);
    }
    return NO_ERROR;
}

static DWORD WINAPI svc_kstop_thread(LPVOID arg) {
    (void)arg;
    WaitForSingleObject(g_svc_stop_evt, INFINITE);
    run_kernel_stop();
    return 0;
}

static int svc_stop_requested(DWORD wait_ms) {
    return WaitForSingleObject(g_svc_stop_evt, wait_ms) == WAIT_OBJECT_0;
}

/* Sysmon (event log) sensor until stop. 0 = ran, -1 = the channel is not available. */
static int svc_run_sysmon(void) {
    SdRuleSet* rs;
    SdSink    sink;
    SdEngine  eng;
    HANDLE    sub = NULL;

    rs = (SdRuleSet*)malloc(sizeof *rs);
    if (!rs) return -1;
    if (rules_load(g_rules_path, rs) < 0) { free(rs); return -1; }
    if (sink_open(&sink, g_out_path, 0) != 0) { free(rs); return -1; }
    eng.rs = rs; eng.sink = &sink; eng.seen = 0; eng.hits = 0;
    if (sysmon_subscribe(engine_on_event, &eng, &sub) != 0) {
        sink_close(&sink);
        free(rs);
        return -1;
    }
    uploader_start();  /* no-op if not enrolled */
    status_mark_running("sysmon");
    WaitForSingleObject(g_svc_stop_evt, INFINITE);
    status_mark_running("none");
    sysmon_unsubscribe(sub);
    uploader_stop();
    sink_close(&sink);
    free(rs);
    return 0;
}

/* How long to wait before the sensor is tried again, `up_ms` after the service started.
 * Right after a start (an update, or the PC being switched on) the first try can fail
 * and the next one work. With the next try a minute away, the PC would be without its sensor
 * for that long. So for the first two minutes it is
 * tried every few seconds. What does not work by then is not a matter of seconds: once a
 * minute from there on. */
unsigned long svc_retry_ms(unsigned long long up_ms) {
    return up_ms < 120000 ? 3000 : 60000;
}

/* Prefer the kernel sensor; fall back to Sysmon; with neither, stay up (so the
 * console still hears from this PC and the tray says protection is off) and
 * look again: every few seconds at first, then every minute (svc_retry_ms). */
static void WINAPI svc_main(DWORD argc, LPSTR* argv) {
    HANDLE kstop;
    int idle_logged = 0;
    ULONGLONG t0 = GetTickCount64();
    (void)argc; (void)argv;

    g_svc_handle = RegisterServiceCtrlHandlerExA(SD_SERVICE_NAME, svc_ctrl, NULL);
    if (!g_svc_handle) return;
    {
        /* a service has no stderr: keep a small log beside the upload queue */
        char log[MAX_PATH];
        char* slash;
        sd_copy(log, sizeof log, g_spool_path);
        slash = strrchr(log, '\\');
        if (slash && (size_t)(slash - log) + 16 < sizeof log) {
            strcpy(slash + 1, "sheepdog.log");
            sd_log_to(log);
        }
        sd_log("service starting (version %s)", SD_VERSION);
    }

    memset(&g_svc_status, 0, sizeof g_svc_status);
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    set_state(SERVICE_START_PENDING, 3000);

    g_svc_stop_evt = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (!g_svc_stop_evt) { set_state(SERVICE_STOPPED, 0); return; }
    kstop = CreateThread(NULL, 0, svc_kstop_thread, NULL, 0, NULL);

    g_uploader_quick_stop = 1;      /* on stop, leave the queue on disk instead of one more round with the server */
    set_state(SERVICE_RUNNING, 0);
    isolate_start();                /* before any sensor: a PC recorded as isolated is cut off again first */
    update_start();                 /* did the installer this service started last time do its work? */
    while (!svc_stop_requested(0)) {
        if (kernel_sensor_ensure()) {
            /* until stop (0), the driver goes away (2), or it could not start at all (1) */
            int rc = run_kernel(g_rules_path, g_out_path);
            if (rc == 1) {
                /* the driver is there but we could not start reading it (rules or
                 * the alert file): say so to the tray and keep telling the server
                 * this PC is alive, so the console shows it is not being watched */
                status_mark_running("none");
                uploader_start();
            }
            if (svc_stop_requested(rc == 1 ? svc_retry_ms(GetTickCount64() - t0) : 2000)) break;
            continue;
        }
        if (svc_run_sysmon() == 0) break;              /* ran until stop */

        if (!idle_logged) {
            idle_logged = 1;
            sd_log("no sensor available (kernel driver not loaded, '%s' not readable); looking again every few seconds, later every minute",
                   g_channel);
        }
        status_mark_running("none");
        uploader_start();                              /* keep the heartbeat going (no-op when already on) */
        svc_stop_requested(svc_retry_ms(GetTickCount64() - t0));
    }

    sd_modules_stop();              /* first: the parts leave Windows as it may stay without them */
    uploader_stop();
    isolate_stop();                 /* the filters go with the service; the record stays for its next start */
    status_mark_running("none");
    if (kstop) { WaitForSingleObject(kstop, 2000); CloseHandle(kstop); }
    set_state(SERVICE_STOPPED, 0);
}

int service_run(void) {
    SERVICE_TABLE_ENTRYA table[] = {
        { (LPSTR)SD_SERVICE_NAME, (LPSERVICE_MAIN_FUNCTIONA)svc_main },
        { NULL, NULL }
    };
    if (!StartServiceCtrlDispatcherA(table)) {
        DWORD e = GetLastError();
        if (e == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            /* launched from a normal shell, not the SCM -> run interactively */
            sd_log("not started by SCM; falling back to console mode.");
            return run_console(g_rules_path, g_out_path);
        }
        sd_log("StartServiceCtrlDispatcher failed: %lu", e);
        return 1;
    }
    return 0;
}

/* path of `name` in this exe's directory; 1 if that file exists */
int sd_sibling_exe(const char* name, char* out, int outsz) {
    char dir[MAX_PATH];
    char* slash;
    GetModuleFileNameA(NULL, dir, MAX_PATH);
    slash = strrchr(dir, '\\');
    if (slash) *slash = 0;
    snprintf(out, outsz, "%s\\%s", dir, name);
    return GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES;
}

int service_install(void) {
    char dir[MAX_PATH];
    char* slash;
    GetModuleFileNameA(NULL, dir, MAX_PATH);
    slash = strrchr(dir, '\\');
    if (slash) *slash = 0;
    return service_install_at(dir);
}

/* restart the agent if it dies: 3 tries a minute apart, counter reset daily */
static void set_recovery(SC_HANDLE svc) {
    SC_ACTION acts[3];
    SERVICE_FAILURE_ACTIONSA fa;
    SERVICE_DESCRIPTIONA desc;
    int i;
    for (i = 0; i < 3; i++) { acts[i].Type = SC_ACTION_RESTART; acts[i].Delay = 60000; }
    memset(&fa, 0, sizeof fa);
    fa.dwResetPeriod = 86400;
    fa.cActions = 3;
    fa.lpsaActions = acts;
    ChangeServiceConfig2A(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    desc.lpDescription = "sheepdog endpoint monitoring (PAPS, N.P.O.)";
    ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
}

int service_install_at(const char* dir) {
    char path[MAX_PATH];       /* service binary: always the console build */
    char tray[MAX_PATH];       /* tray binary: the windowless build when shipped */
    char cmd[MAX_PATH + 8];
    SC_HANDLE scm, svc;

    snprintf(path, sizeof path, "%s\\sheepdog.exe", dir);
    snprintf(tray, sizeof tray, "%s\\sheepdogw.exe", dir);
    if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) GetModuleFileNameA(NULL, path, MAX_PATH);
    if (GetFileAttributesA(tray) == INVALID_FILE_ATTRIBUTES) sd_copy(tray, sizeof tray, path);
    snprintf(cmd, sizeof cmd, "\"%s\"", path);

    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) { sd_log("OpenSCManager failed %lu (run as Administrator)", GetLastError()); return 1; }

    svc = CreateServiceA(scm, SD_SERVICE_NAME, "Sheepdog EDR Agent",
                         SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                         cmd, NULL, NULL, NULL, NULL, NULL);
    if (!svc) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_EXISTS) {
            CloseServiceHandle(scm);
            sd_log("CreateService failed %lu", e);
            return e == ERROR_SERVICE_MARKED_FOR_DELETE ? 2 : 1;   /* 2 = only a restart helps */
        }
        /* already there (older install, or a dev path): point it at this copy */
        svc = OpenServiceA(scm, SD_SERVICE_NAME, SERVICE_CHANGE_CONFIG | SERVICE_START);
        if (!svc) {
            sd_log("OpenService failed %lu", GetLastError());
            CloseServiceHandle(scm);
            return 1;
        }
        if (!ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                                  cmd, NULL, NULL, NULL, NULL, NULL, NULL)) {
            e = GetLastError();
            sd_log("ChangeServiceConfig failed %lu", e);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return e == ERROR_SERVICE_MARKED_FOR_DELETE ? 2 : 1;
        }
        sd_log("service '%s' updated -> %s", SD_SERVICE_NAME, path);
    } else {
        sd_log("service '%s' installed.", SD_SERVICE_NAME);
    }
    if (svc) { set_recovery(svc); CloseServiceHandle(svc); }
    CloseServiceHandle(scm);

    /* autostart the per-user tray helper at login (all users) */
    {
        HKEY rk;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE,
                            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                            0, NULL, 0, KEY_WRITE, NULL, &rk, NULL) == ERROR_SUCCESS) {
            char runcmd[MAX_PATH + 16];
            snprintf(runcmd, sizeof runcmd, "\"%s\" tray", tray);
            RegSetValueExA(rk, "sheepdog-tray", 0, REG_SZ, (const BYTE*)runcmd, (DWORD)strlen(runcmd) + 1);
            RegCloseKey(rk);
            sd_log("tray autostart registered (starts at next login).");
        }
    }
    return 0;
}

/* start the service and wait until it reports RUNNING. 0 = running. */
int service_start_wait(int timeout_ms) {
    SC_HANDLE scm, svc;
    SERVICE_STATUS st;
    int waited = 0, rc = 1, asked = -1;

    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 1;
    svc = OpenServiceA(scm, SD_SERVICE_NAME, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) { CloseServiceHandle(scm); return 1; }

    for (;;) {
        if (!QueryServiceStatus(svc, &st)) break;
        if (st.dwCurrentState == SERVICE_RUNNING) { rc = 0; break; }
        if (st.dwCurrentState == SERVICE_STOPPED) {
            /* a service that is still on its way down cannot be started: ask
             * only once it has stopped, then give it a second to come up */
            if (asked >= 0 && waited - asked >= 1000) break;       /* started and died */
            if (asked < 0) {
                if (!StartServiceA(svc, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
                    sd_log("StartService failed %lu", GetLastError());
                asked = waited;
            }
        }
        if (waited >= timeout_ms) break;
        Sleep(250);
        waited += 250;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return rc;
}

static void enable_debug_privilege(void) {
    HANDLE tok;
    TOKEN_PRIVILEGES tp;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok)) return;
    memset(&tp, 0, sizeof tp);
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(tok);
}

/* Stop the agent and do not come back while its process is still there: the
 * installer is about to replace or delete the files it holds open. A service
 * that will not stop within the time is ended (what it had queued for the
 * server is on disk and goes out at the next start).
 * 0 = no agent process is left (or there was no service). */
int service_stop_wait(int timeout_ms) {
    SC_HANDLE scm, svc;
    SERVICE_STATUS st;
    SERVICE_STATUS_PROCESS sp;
    DWORD need = 0, pid = 0;
    HANDLE h = NULL;
    int waited = 0, rc = 0;
    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    svc = OpenServiceA(scm, SD_SERVICE_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (svc) {
        /* Take hold of the service's process BEFORE asking it to stop: the handle
         * keeps meaning that process, whatever its number is given to later. */
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE*)&sp, sizeof sp, &need) &&
            sp.dwCurrentState != SERVICE_STOPPED && sp.dwProcessId) {
            pid = sp.dwProcessId;
            enable_debug_privilege();       /* it runs as SYSTEM */
            h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
        }
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        while (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED && waited < timeout_ms) {
            Sleep(250);
            waited += 250;
        }
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
            rc = 1;
            sd_log("the service did not stop within %d s; ending its process (pid %lu)", timeout_ms / 1000, pid);
            if (h) {
                TerminateProcess(h, 1);
                if (WaitForSingleObject(h, 10000) == WAIT_OBJECT_0) rc = 0;
                /* let the service manager notice, so the service can be started again */
                for (waited = 0; waited < 5000 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED; waited += 250)
                    Sleep(250);
            } else {
                sd_log("could not take hold of the service's process; its files may still be in use");
            }
        } else if (h) {
            WaitForSingleObject(h, 3000);   /* stopped: give the process a moment to be really gone */
        }
        if (h) CloseHandle(h);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return rc;
}

int service_uninstall(void) {
    SC_HANDLE scm, svc;

    int rc = 0;

    service_stop_wait(15000);
    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) { sd_log("OpenSCManager failed %lu", GetLastError()); rc = 1; }
    svc = scm ? OpenServiceA(scm, SD_SERVICE_NAME, DELETE) : NULL;
    if (svc) {
        if (DeleteService(svc)) sd_log("service '%s' removed.", SD_SERVICE_NAME);
        else if (GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE)
            sd_log("service '%s' was already waiting to be removed.", SD_SERVICE_NAME);
        else { sd_log("DeleteService failed %lu", GetLastError()); rc = 1; }
        CloseServiceHandle(svc);
    } else if (scm && GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
        sd_log("OpenService failed %lu", GetLastError());
        rc = 1;
    }
    if (scm) CloseServiceHandle(scm);

    /* the tray autostart goes even when the service was already gone - but not
     * when the removal stops here and everything else stays installed */
    if (rc == 0) {
        HKEY rk;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                          "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                          0, KEY_WRITE, &rk) == ERROR_SUCCESS) {
            RegDeleteValueA(rk, "sheepdog-tray");
            RegCloseKey(rk);
        }
    }
    return rc;
}
