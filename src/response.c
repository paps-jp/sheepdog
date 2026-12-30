/* User-mode response helpers. Killing a process is handed to the kernel driver.
 * The driver refuses a process that Windows protects (PP / PPL)
 * and one whose end would bring Windows down: see SD_IOCTL_KILL in
 * sheepdog_sensor.h. Isolating the PC is done by the agent service itself:
 * see src/isolate.c. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <winioctl.h>
#include "sheepdog_sensor.h"
#include <stdlib.h>
#include <string.h>

/* The driver is not loaded, so no filter is in place - but its registry record
 * may still say "isolated", and the next load would isolate the machine again.
 * Clear the record so that "isolate off" always ends with the machine released.
 * Needs an elevated caller; does nothing when there is no record. */
static void clear_isolation_record(void) {
    HKEY key;
    LONG r, r2;
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\sheepdogsensor\\" SD_REG_PARAMETERS,
                      0, KEY_SET_VALUE, &key);
    if (r == ERROR_FILE_NOT_FOUND) return;            /* never isolated persistently */
    if (r == ERROR_SUCCESS) {
        r = RegDeleteValueW(key, SD_REG_ISOLATE_STATE);
        r2 = RegDeleteValueW(key, SD_REG_ISOLATE_CFG);
        RegCloseKey(key);
        if (r == ERROR_FILE_NOT_FOUND && r2 == ERROR_FILE_NOT_FOUND) return;    /* nothing was there */
        if (r == ERROR_FILE_NOT_FOUND) r = r2 == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : r2;
    }
    if (r == ERROR_SUCCESS)
        sd_log("response: removed the isolation record an older kernel sensor left behind");
    else
        sd_log("response: could not remove an older kernel sensor's isolation record (err %ld)", r);
}

/* Host isolation is done by the agent service itself (src/isolate.c). */
int response_isolate(int on) {
    int rc = isolate_set(on);
    if (rc == 0) sd_log("response_isolate(%d): OK", on);
    return rc;
}

/* Builds before the agent did the isolation itself asked the driver for it
 * (1.0.0.0: everything blocked; the 1.0.2.0 test builds: with an allow list and
 * a record that brings it back at the next load). Such an isolation is not ours
 * to see, so every "isolate off" and the uninstaller also tell the driver to
 * let go. A driver that has no isolation (GET_INFO answers, without the
 * feature) is left alone; so is a PC without the driver, apart from clearing
 * the old record. This never turns an isolation ON. */
void response_legacy_isolate_off(void) {
    HANDLE dev = CreateFileW(SD_WIN32_PATH, GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, 0, NULL);
    SD_DRIVER_INFO di;
    DWORD ret = 0;
    BOOL ok;
    if (dev == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) clear_isolation_record();
        return;
    }
    memset(&di, 0, sizeof di);
    if (DeviceIoControl(dev, SD_IOCTL_GET_INFO, NULL, 0, &di, sizeof di, &ret, NULL) && ret >= SD_DRIVER_INFO_MIN) {
        if (!(di.features & SD_FEAT_ISOLATE_EX)) {
            /* a driver without isolation (1.1.0.0 on): it ignores the record, but a
             * 1.0.2.0 test build loaded later would isolate from it */
            CloseHandle(dev);
            clear_isolation_record();
            return;
        }
        {
            SD_ISOLATE_REQUEST req;
            memset(&req, 0, sizeof req);
            req.size = sizeof req;
            req.state = 0UL;
            ok = DeviceIoControl(dev, SD_IOCTL_ISOLATE_EX, &req, sizeof req, NULL, 0, &ret, NULL);
        }
    } else {
        ULONG off = 0;      /* 1.0.0.0 / 1.0.1.0 do not know GET_INFO */
        ok = DeviceIoControl(dev, SD_IOCTL_ISOLATE, &off, sizeof off, NULL, 0, &ret, NULL);
    }
    if (ok) sd_log("response: told the kernel sensor to lift an isolation of its own, if it held one");
    else    sd_log("response: the kernel sensor did not take 'isolation off' (err %lu)", GetLastError());
    CloseHandle(dev);
}

int response_kill(unsigned long pid) {
    /* share R+W: the running agent already holds this device open in ksource
     * (GENERIC_READ) — without sharing, this second open fails with err 32
     * ERROR_SHARING_VIOLATION and no IOCTL is ever issued. */
    HANDLE dev = CreateFileW(SD_WIN32_PATH, GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, 0, NULL);
    DWORD ret = 0;
    BOOL ok;
    if (dev == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();       /* read once: writing the log line may change it */
        sd_log("response_kill: cannot open device (err %lu). Is sheepdog-sensor.sys loaded, admin?", e);
        return -(int)e;
    }
    ok = DeviceIoControl(dev, SD_IOCTL_KILL, &pid, sizeof pid, NULL, 0, &ret, NULL);
    if (!ok) {
        DWORD e = GetLastError();
        sd_log("response_kill(%lu): IOCTL failed err %lu", pid, e);
        CloseHandle(dev);
        return -(int)e;
    }
    sd_log("response_kill(%lu): killed via kernel", pid);
    CloseHandle(dev);
    return 0;
}

/* 1 = a process with this id is running now */
int response_pid_running(unsigned long pid) {
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    int running;
    if (!h) return GetLastError() != ERROR_INVALID_PARAMETER;   /* "access denied": it is there */
    running = WaitForSingleObject(h, 0) != WAIT_OBJECT_0;
    CloseHandle(h);
    return running;
}

/* How a kill ended, as one short English phrase for the management server.
 * rc is what response_kill returned. The console turns the words before " ("
 * into a sentence for the organization (server/app/routes/console.py,
 * _result_note): keep the two in step.
 * Error 5 from the driver has three causes: Windows protects the process, its
 * end would bring Windows down, or it had already ended. The third is told
 * apart by looking whether the process is still there. */
void response_kill_text(int rc, int still_running, char* out, size_t out_sz) {
    if (rc == 0)
        snprintf(out, out_sz, "killed via kernel");
    else if (rc == -(int)ERROR_FILE_NOT_FOUND || rc == -(int)ERROR_PATH_NOT_FOUND)
        snprintf(out, out_sz, "no kernel sensor (err=%d)", -rc);
    else if (rc == -(int)ERROR_INVALID_PARAMETER || (rc == -(int)ERROR_ACCESS_DENIED && !still_running))
        snprintf(out, out_sz, "no such process (err=%d)", -rc);
    else if (rc == -(int)ERROR_ACCESS_DENIED)
        snprintf(out, out_sz, "refused: protected by Windows (err=5)");
    else
        snprintf(out, out_sz, "kill failed (err=%d)", -rc);
}

/* ---- as a part (modules.c): what the organisation's contact has done from the console ---- */
static int cmd_kill(const char* id, const char* args, char* detail, int dsz) {
    unsigned long pid = strtoul(args, NULL, 10);
    int rc;
    if (pid < 8 || pid == GetCurrentProcessId()) { snprintf(detail, dsz, "refused (pid<8 or self)"); return -1; }
    rc = response_kill(pid);
    response_kill_text(rc, rc == -(int)ERROR_ACCESS_DENIED ? response_pid_running(pid) : 0, detail, (size_t)dsz);
    sd_log("remote command id=%s: %s", id, detail);
    return rc != 0 ? -1 : 0;
}

static int cmd_isolate(const char* id, const char* args, char* detail, int dsz) {
    int on = (_stricmp(args, "on") == 0) ? 1 : 0;
    int rc = response_isolate(on);
    (void)id;
    if (rc == 0) { snprintf(detail, dsz, "%s", on ? "isolated (WFP)" : "restored (WFP)"); return 0; }
    /* no driver involved: the agent's own filters (src/isolate.c) */
    snprintf(detail, dsz, "%s failed, Windows error 0x%08lx%s",
             on ? "isolate" : "restore", isolate_error_code(rc),
             on && isolate_wanted() ? "; the agent keeps trying" : "");
    return -1;
}

static const SdCommandKind RESPONSE_COMMANDS[] = {
    { "kill", cmd_kill, 1 },
    { "isolate", cmd_isolate, 1 },
    { NULL, NULL, 0 }
};
const SdModule sd_mod_response = { "response", NULL, NULL, NULL, NULL, RESPONSE_COMMANDS };
