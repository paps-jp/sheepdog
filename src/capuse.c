/* capuse.c - which programs use the camera or the microphone, as Windows says while they do, and
 * which capture the screen (screens.c finds those, and has them remembered here).
 *
 * It is asked which program is using them, never for the picture or the sound: nothing here opens
 * a camera or a microphone. Two halves:
 *
 *   a tray                   asks Windows every few seconds which programs are recording (the
 *                            audio sessions of the microphones), and is told by Windows which
 *                            ones a camera is running for (the sensor activity monitor, Windows
 *                            10 1703 and later). It hands over a number of a process and which of
 *                            the two it uses ("using camera 1234", over ask.c's pipe).
 *   the monitoring process   looks for itself which program that number is, and takes it only
 *                            when it runs in the same sign-in as the one who says so. It remembers
 *                            it for SD_CU_KEEP_SECS, and progseen.c asks for it.
 *
 * It is the tray that asks because the sessions belong to the sign-in the programs run in. So what
 * is used while no tray runs is not seen, nor what was used before sheepdog came, nor a use
 * shorter than the time between two looks. That nothing was seen says nothing.
 *
 * <data>\capuse.tsv holds a number for each program and when it last used which: no name, no place.
 * It is kept for this registration only. On a PC that is used without registering nothing is
 * looked at: the tray is told so, and does not ask Windows either. The logs get no names. */
#define _CRT_SECURE_NO_WARNINGS
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audiopolicy.h>
#include <mfapi.h>
#include <mfidl.h>
#include "sheepdog.h"
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "ole32.lib")

#ifndef SD_CU_ASK                   /* a test puts its own in */
#define SD_CU_ASK sd_ask
#endif

#define SD_CU_KEEP_SECS (30LL * 86400)
#define CU_MAX          256         /* programs remembered; past it the one unused longest goes */
#define CU_SAVE_SECS    (6 * 3600)  /* "used again" is written down this often */
#define CU_LOOK_MS      5000        /* the tray: between two looks */
#define CU_AGAIN_SECS   3600        /* ...and "still using it" is said this often */
#define CU_ON_SECS      600         /* ...and whether it is wanted at all is asked this often */
#define CU_NOW          64          /* ...and so many uses at a time */

/* ------------------------------ the monitoring process ------------------------------ */

typedef struct { unsigned long long id; long long at[3], saved; } CuUse;    /* the camera, the microphone, the screen */

static SRWLOCK g_cu_lock = SRWLOCK_INIT;
static CuUse   g_cu[CU_MAX];
static int     g_cu_n;
static int     g_cu_on;                     /* 1 = this PC is registered: it is looked at */
static unsigned long long g_cu_tag;         /* the registration this is remembered for */
static char    g_cu_path[MAX_PATH];

static unsigned long long cu_hash(unsigned long long h, const char* s) {
    if (!h) h = 1469598103934665603ULL;
    for (; s && *s; s++) h = (h ^ (unsigned char)(*s >= 'A' && *s <= 'Z' ? *s + 32 : *s)) * 1099511628211ULL;
    return (h ^ 0x1f) * 1099511628211ULL;
}

static int cu_which(int kind) { return kind == SD_USED_CAMERA ? 0 : kind == SD_USED_MIC ? 1 : 2; }

static long long cu_last(const CuUse* u) {
    const long long a = u->at[0] > u->at[1] ? u->at[0] : u->at[1];
    return a > u->at[2] ? a : u->at[2];
}

static long long cu_time(long long t, long long now) { return t > now ? now : t < 0 ? 0 : t; }      /* (the clock was put back) */

static void cu_load(const char* path, unsigned long long tag, long long now) {
    FILE* f = fopen(path, "rb");
    char line[160];
    unsigned long long h;
    long long c, m, s;
    g_cu_n = 0; g_cu_tag = tag;
    sd_copy(g_cu_path, sizeof g_cu_path, path);
    if (!f) return;
    if (fgets(line, sizeof line, f) && sscanf(line, "for\t%llx", &h) == 1 && h == tag) {
        while (g_cu_n < CU_MAX && fgets(line, sizeof line, f)) {
            CuUse* u = &g_cu[g_cu_n];
            s = 0;                                          /* (an agent before 1.0.3.13 wrote no third) */
            if (sscanf(line, "%llx\t%lld\t%lld\t%lld", &h, &c, &m, &s) < 3) continue;
            u->id = h;
            u->at[0] = cu_time(c, now); u->at[1] = cu_time(m, now); u->at[2] = cu_time(s, now);
            u->saved = cu_last(u);
            if (now - u->saved <= SD_CU_KEEP_SECS) g_cu_n++;
        }
    }
    fclose(f);
}

static int cu_save(long long now) {
    char tmp[MAX_PATH + 8];
    FILE* f;
    int i, n = 0, ok;
    for (i = 0; i < g_cu_n; i++) if (now - cu_last(&g_cu[i]) <= SD_CU_KEEP_SECS) g_cu[n++] = g_cu[i];
    g_cu_n = n;
    if (!g_cu_path[0]) return 0;
    snprintf(tmp, sizeof tmp, "%s.tmp", g_cu_path);
    f = fopen(tmp, "wb");
    if (!f) return 0;
    fprintf(f, "for\t%016llx\n", g_cu_tag);
    for (i = 0; i < g_cu_n; i++) fprintf(f, "%016llx\t%lld\t%lld\t%lld\n", g_cu[i].id, g_cu[i].at[0], g_cu[i].at[1], g_cu[i].at[2]);
    ok = !ferror(f);
    if (fclose(f) != 0) ok = 0;
    if (!ok || !MoveFileExA(tmp, g_cu_path, MOVEFILE_REPLACE_EXISTING)) { DeleteFileA(tmp); return 0; }
    for (i = 0; i < g_cu_n; i++) g_cu[i].saved = cu_last(&g_cu[i]);
    return 1;
}

/* the program at `path` uses it now */
static void cu_note(const char* path, int kind, long long now) {
    unsigned long long id = cu_hash(g_cu_tag, path);
    int i, k, is_new;
    AcquireSRWLockExclusive(&g_cu_lock);
    for (i = 0; i < g_cu_n && g_cu[i].id != id; i++) { }
    if (i == g_cu_n) {
        if (g_cu_n < CU_MAX) g_cu_n++;
        else for (i = 0, k = 1; k < CU_MAX; k++) if (cu_last(&g_cu[k]) < cu_last(&g_cu[i])) i = k;
        memset(&g_cu[i], 0, sizeof g_cu[i]);
        g_cu[i].id = id;
    }
    is_new = !g_cu[i].at[cu_which(kind)];
    g_cu[i].at[cu_which(kind)] = now;
    if (is_new || now - g_cu[i].saved >= CU_SAVE_SECS) cu_save(now);
    ReleaseSRWLockExclusive(&g_cu_lock);
}

int  capuse_on(void) { return g_cu_on; }
void capuse_saw(const char* path, int kind, long long now) { if (g_cu_on) cu_note(path, kind, now); }

/* What the program at `path` used in the last days: SD_USED_*, 0 = nothing that was seen. */
int capuse_of(const char* path, long long now, long long* at) {
    unsigned long long id = cu_hash(g_cu_tag, path);
    int i, used = 0;
    if (at) *at = 0;
    AcquireSRWLockShared(&g_cu_lock);
    for (i = 0; i < g_cu_n; i++) {
        if (g_cu[i].id != id) continue;
        if (g_cu[i].at[0] && now - g_cu[i].at[0] <= SD_CU_KEEP_SECS) used |= SD_USED_CAMERA;
        if (g_cu[i].at[1] && now - g_cu[i].at[1] <= SD_CU_KEEP_SECS) used |= SD_USED_MIC;
        if (g_cu[i].at[2] && now - g_cu[i].at[2] <= SD_CU_KEEP_SECS) used |= SD_USED_SCREEN;
        if (used && at) *at = cu_last(&g_cu[i]);
        break;
    }
    ReleaseSRWLockShared(&g_cu_lock);
    return used;
}

/* Which program has this number, when it runs in the sign-in of the one who asks. 0 = none. */
static int cu_program(void* token, unsigned long pid, char* out, int cap) {
    DWORD theirs = 0, its = 0, got = 0, len = SD_APP_PATHSZ;
    wchar_t w[SD_APP_PATHSZ];
    HANDLE h;
    int ok;
    out[0] = 0;
    if (!GetTokenInformation((HANDLE)token, TokenSessionId, &theirs, sizeof theirs, &got)) return 0;
    if (!pid || !ProcessIdToSessionId(pid, &its) || its != theirs) return 0;
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    ok = QueryFullProcessImageNameW(h, 0, w, &len) && WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL) > 0;
    CloseHandle(h);
    return ok && out[0];
}

/* "camera 1234" / "microphone 1234" -> which, and the number. 0 = it is not one of these */
static int cu_parse(const char* what, unsigned long* pid) {
    int kind = 0, i;
    if (strncmp(what, "camera ", 7) == 0) { kind = SD_USED_CAMERA; what += 7; }
    else if (strncmp(what, "microphone ", 11) == 0) { kind = SD_USED_MIC; what += 11; }
    if (!kind || !what[0]) return 0;
    for (*pid = 0, i = 0; what[i]; i++) {
        if (what[i] < '0' || what[i] > '9' || i > 8) return 0;
        *pid = *pid * 10 + (unsigned long)(what[i] - '0');
    }
    return *pid ? kind : 0;
}

/* "using ?": is it to be looked at on this PC ("+on" / "+off"); "using camera 1234": it is in use */
static int cu_asked(const SdAsk* a, char* out, int cap) {
    char path[SD_APP_PATHSZ];
    unsigned long pid = 0;
    int kind;
    if (strcmp(a->what, "?") == 0) return snprintf(out, (size_t)cap, g_cu_on ? "+on\n" : "+off\n");
    kind = g_cu_on ? cu_parse(a->what, &pid) : 0;
    if (!kind || !cu_program(a->token, pid, path, sizeof path)) return snprintf(out, (size_t)cap, "-\n");
    cu_note(path, kind, sd_unix_now());
    return snprintf(out, (size_t)cap, "+\n");
}

static void cu_start(void) {
    char server[512], key[256], path[MAX_PATH];
    char* slash;
    if (!g_spool_path[0] || g_cu_on) return;
    if (state_load(server, sizeof server, key, sizeof key) != 0 || sd_key_is_local(key)) return;    /* no console to tell */
    sd_copy(path, sizeof path, g_spool_path);
    slash = strrchr(path, '\\');
    if (slash) {
        snprintf(slash, sizeof path - (size_t)(slash - path), "\\capuse.tsv");
        cu_load(path, cu_hash(cu_hash(0, server), key), sd_unix_now());
        g_cu_on = 1;
    }
    SecureZeroMemory(key, sizeof key);
}

static const SdAskVerb CAPUSE_ASKS[] = { { "using", SD_ASK_TAKE, cu_asked }, { NULL, 0, NULL } };
const SdModule sd_mod_capuse = { "capuse", cu_start, NULL, NULL, NULL, NULL, CAPUSE_ASKS };

/* ------------------------------ the tray: what is in use now ------------------------------ */

typedef struct { unsigned long pid; int kind; long long told; } CuNow;

static CuNow g_told[CU_NOW];
static int   g_told_n;

/* One look: what is in use now. What is new is handed over, and what goes on once an hour; what
 * nobody took is tried again at the next look. Returns how many were handed over. */
static int cu_tell(const CuNow* now_list, int n, long long now) {
    CuNow next[CU_NOW];
    char req[48], ans[64];
    int i, k, m = 0, sent = 0;
    for (i = 0; i < n && m < CU_NOW; i++) {
        long long told = 0;
        for (k = 0; k < m; k++) if (next[k].pid == now_list[i].pid && next[k].kind == now_list[i].kind) break;
        if (k < m) continue;                                    /* two microphones, one program */
        for (k = 0; k < g_told_n; k++) if (g_told[k].pid == now_list[i].pid && g_told[k].kind == now_list[i].kind) told = g_told[k].told;
        if (!told || now - told >= CU_AGAIN_SECS || now < told) {
            snprintf(req, sizeof req, "using %s %lu", now_list[i].kind == SD_USED_CAMERA ? "camera" : "microphone", now_list[i].pid);
            if (SD_CU_ASK(req, ans, sizeof ans) >= 1) { told = now; sent++; }      /* "-" too: it was heard, and is not wanted */
        }
        next[m].pid = now_list[i].pid; next[m].kind = now_list[i].kind; next[m].told = told;
        m++;
    }
    memcpy(g_told, next, sizeof next[0] * (size_t)m);
    g_told_n = m;
    return sent;
}

/* Each interface by its own number: which library has them differs between the kits. */
static const GUID CU_CLSID_ENUM   = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID CU_IID_ENUM     = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const GUID CU_IID_MANAGER  = { 0x77AA99A0, 0x1BD6, 0x484F, { 0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F } };
static const GUID CU_IID_CONTROL2 = { 0xBFB7FF88, 0x7239, 0x4FC9, { 0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D } };
static const GUID CU_IID_REPORTED = { 0xDE5072EE, 0xDBE3, 0x46DC, { 0x8A, 0x87, 0xB6, 0xF6, 0x31, 0x19, 0x47, 0x51 } };
static const GUID CU_IID_UNKNOWN  = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static int cu_add(CuNow* list, int n, unsigned long pid, int kind) {
    if (n >= CU_NOW || !pid) return n;
    list[n].pid = pid; list[n].kind = kind; list[n].told = 0;
    return n + 1;
}

/* the programs that record from one microphone now */
static int cu_sessions(IMMDevice* d, CuNow* list, int n) {
    IAudioSessionManager2* m = NULL;
    IAudioSessionEnumerator* s = NULL;
    int i, count = 0;
    if (FAILED(IMMDevice_Activate(d, &CU_IID_MANAGER, CLSCTX_ALL, NULL, (void**)&m)) || !m) return n;
    if (SUCCEEDED(IAudioSessionManager2_GetSessionEnumerator(m, &s)) && s) {
        IAudioSessionEnumerator_GetCount(s, &count);
        for (i = 0; i < count; i++) {
            IAudioSessionControl* c = NULL;
            IAudioSessionControl2* c2 = NULL;
            AudioSessionState st = AudioSessionStateInactive;
            DWORD pid = 0;
            if (FAILED(IAudioSessionEnumerator_GetSession(s, i, &c)) || !c) continue;
            if (SUCCEEDED(IAudioSessionControl_GetState(c, &st)) && st == AudioSessionStateActive
                && SUCCEEDED(IAudioSessionControl_QueryInterface(c, &CU_IID_CONTROL2, (void**)&c2)) && c2) {
                if (SUCCEEDED(IAudioSessionControl2_GetProcessId(c2, &pid))) n = cu_add(list, n, pid, SD_USED_MIC);
                IAudioSessionControl2_Release(c2);
            }
            IAudioSessionControl_Release(c);
        }
        IAudioSessionEnumerator_Release(s);
    }
    IAudioSessionManager2_Release(m);
    return n;
}

static int cu_microphones(IMMDeviceEnumerator* e, CuNow* list, int n) {
    IMMDeviceCollection* all = NULL;
    UINT i, count = 0;
    if (!e || FAILED(IMMDeviceEnumerator_EnumAudioEndpoints(e, eCapture, DEVICE_STATE_ACTIVE, &all)) || !all) return n;
    IMMDeviceCollection_GetCount(all, &count);
    for (i = 0; i < count; i++) {
        IMMDevice* d = NULL;
        if (FAILED(IMMDeviceCollection_Item(all, i, &d)) || !d) continue;
        n = cu_sessions(d, list, n);
        IMMDevice_Release(d);
    }
    IMMDeviceCollection_Release(all);
    return n;
}

/* The cameras: Windows calls when something about them changes. A report names the cameras that
 * are in use, so each takes the place of the one before it. */
static SRWLOCK g_cam_lock = SRWLOCK_INIT;
static unsigned long g_cam[CU_NOW];         /* the programs a camera is running for */
static int     g_cam_n;

static void cu_camera_set(const unsigned long* pid, int n) {
    AcquireSRWLockExclusive(&g_cam_lock);
    for (g_cam_n = 0; g_cam_n < n && g_cam_n < CU_NOW; g_cam_n++) g_cam[g_cam_n] = pid[g_cam_n];
    ReleaseSRWLockExclusive(&g_cam_lock);
}

static int cu_runs(unsigned long pid) {
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    int r;
    if (!h) return GetLastError() == ERROR_ACCESS_DENIED;
    r = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
    CloseHandle(h);
    return r;
}

static int cu_cameras(CuNow* list, int n) {
    int i, k = 0;
    AcquireSRWLockExclusive(&g_cam_lock);
    for (i = 0; i < g_cam_n; i++) if (cu_runs(g_cam[i])) g_cam[k++] = g_cam[i];     /* (a program that ended without a last report) */
    g_cam_n = k;
    for (i = 0; i < k; i++) n = cu_add(list, n, g_cam[i], SD_USED_CAMERA);
    ReleaseSRWLockExclusive(&g_cam_lock);
    return n;
}

static HRESULT STDMETHODCALLTYPE cb_query(IMFSensorActivitiesReportCallback* me, REFIID id, void** out) {
    if (!out) return E_POINTER;
    if (memcmp(id, &CU_IID_UNKNOWN, sizeof(GUID)) == 0 || memcmp(id, &CU_IID_REPORTED, sizeof(GUID)) == 0) { *out = me; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cb_ref(IMFSensorActivitiesReportCallback* me) { (void)me; return 1; }      /* it is there as long as the tray is */
static HRESULT STDMETHODCALLTYPE cb_report(IMFSensorActivitiesReportCallback* me, IMFSensorActivitiesReport* all) {
    unsigned long pid[CU_NOW];
    ULONG i, count = 0;
    int n = 0;
    (void)me;
    if (!all || FAILED(IMFSensorActivitiesReport_GetCount(all, &count))) return S_OK;
    for (i = 0; i < count; i++) {
        IMFSensorActivityReport* r = NULL;
        ULONG k, procs = 0;
        if (FAILED(IMFSensorActivitiesReport_GetActivityReport(all, i, &r)) || !r) continue;
        IMFSensorActivityReport_GetProcessCount(r, &procs);
        for (k = 0; k < procs && n < CU_NOW; k++) {
            IMFSensorProcessActivity* p = NULL;
            BOOL on = FALSE;
            ULONG id = 0;
            if (FAILED(IMFSensorActivityReport_GetProcessActivity(r, k, &p)) || !p) continue;
            if (SUCCEEDED(IMFSensorProcessActivity_GetStreamingState(p, &on)) && on && SUCCEEDED(IMFSensorProcessActivity_GetProcessId(p, &id)) && id) pid[n++] = id;
            IMFSensorProcessActivity_Release(p);
        }
        IMFSensorActivityReport_Release(r);
    }
    cu_camera_set(pid, n);
    return S_OK;
}
static IMFSensorActivitiesReportCallbackVtbl CB_VTBL = { cb_query, cb_ref, cb_ref, cb_report };
static IMFSensorActivitiesReportCallback g_cb = { &CB_VTBL };

typedef HRESULT (STDMETHODCALLTYPE *CuMakeMonitor)(IMFSensorActivitiesReportCallback*, IMFSensorActivityMonitor**);
typedef HRESULT (STDMETHODCALLTYPE *CuStartup)(ULONG version, DWORD flags);
/* NULL = this Windows does not say it (before 1703, a server, an edition without media features).
 * Both parts of Windows are asked for by name, so that the tray starts without them. */
static IMFSensorActivityMonitor* cu_monitor(void) {
    static int ready;
    HMODULE plat = LoadLibraryExW(L"mfplat.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE dll = LoadLibraryExW(L"mfsensorgroup.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CuStartup startup = plat ? (CuStartup)(void*)GetProcAddress(plat, "MFStartup") : NULL;
    CuMakeMonitor make = dll ? (CuMakeMonitor)(void*)GetProcAddress(dll, "MFCreateSensorActivityMonitor") : NULL;
    IMFSensorActivityMonitor* m = NULL;
    if (!startup || !make) return NULL;
    if (!ready && FAILED(startup(MF_VERSION, MFSTARTUP_LITE))) return NULL;     /* without it the monitor is refused */
    ready = 1;
    if (FAILED(make(&g_cb, &m)) || !m) return NULL;
    if (FAILED(IMFSensorActivityMonitor_Start(m))) { IMFSensorActivityMonitor_Release(m); return NULL; }
    return m;
}

static DWORD WINAPI cu_thread(LPVOID arg) {
    IMMDeviceEnumerator* e = NULL;
    IMFSensorActivityMonitor* m = NULL;
    int tried = 0;
    (void)arg;
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 0;
    Sleep(20000);                                               /* let the sign-in finish */
    for (;;) {
        char ans[64];
        ULONGLONG since = GetTickCount64();
        int got = SD_CU_ASK("using ?", ans, sizeof ans);
        if (got < 1 || strcmp(ans, "+on") != 0) {               /* not wanted here, or nobody answers */
            if (m && got >= 1) { IMFSensorActivityMonitor_Stop(m); IMFSensorActivityMonitor_Release(m); m = NULL; tried = 0; cu_camera_set(NULL, 0); }
            Sleep(got < 1 ? 60000 : CU_ON_SECS * 1000);
            continue;
        }
        if (!e) CoCreateInstance(&CU_CLSID_ENUM, NULL, CLSCTX_ALL, &CU_IID_ENUM, (void**)&e);
        if (!m && !tried) { tried = 1; m = cu_monitor(); if (!m) sd_log("tray: Windows does not say here which apps use the camera"); }
        while (GetTickCount64() - since < CU_ON_SECS * 1000ULL) {
            CuNow list[CU_NOW];
            int n = cu_microphones(e, list, 0);
            n = cu_cameras(list, n);
            cu_tell(list, n, sd_unix_now());
            Sleep(CU_LOOK_MS);
        }
    }
}

void capuse_feed_start(void) {
    static volatile LONG started;
    HANDLE t;
    if (InterlockedCompareExchange(&started, 1, 0) != 0) return;
    t = CreateThread(NULL, 0, cu_thread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}
