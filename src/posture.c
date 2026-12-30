/* What Windows itself does to protect this PC (antivirus, firewall, updates, disk
 * encryption) and a few settings that make a PC easier to attack. The monitoring
 * process looks every half hour and leaves the answers in posture.json beside
 * status.json; the PC's own page shows them in plain words (localui.c).
 *
 * Only whether something is on or off is read: no file names, no account names,
 * no passwords (for the automatic sign-in only the switch is read, never the
 * password that Windows keeps beside it).
 *
 * Everything here is read-only. Nothing is changed on the PC. */
#define _CRT_SECURE_NO_WARNINGS
#define COBJMACROS
#include "sheepdog.h"
#include <objbase.h>
#include <oleauto.h>
#include <wuapi.h>
#include <wbemidl.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define SD_POSTURE_FIRST_SECS 20           /* after the start: let the PC finish starting */
#define SD_POSTURE_EVERY_SECS (30 * 60)

/* ---- the registry ---- */

static int reg_dword(const char* key, const char* name, DWORD* out) {
    DWORD size = sizeof *out;
    return RegGetValueA(HKEY_LOCAL_MACHINE, key, name, RRF_RT_REG_DWORD, NULL, out, &size) == ERROR_SUCCESS;
}

static int reg_key_exists(const char* key) {
    HKEY h;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE, &h) != ERROR_SUCCESS) return 0;
    RegCloseKey(h);
    return 1;
}

static int service_running(const char* name) {
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    SERVICE_STATUS st;
    int on = 0;
    if (!scm) return 0;
    svc = OpenServiceA(scm, name, SERVICE_QUERY_STATUS);
    if (svc) {
        if (QueryServiceStatus(svc, &st)) on = st.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return on;
}

/* ---- Windows Security Center: 1 = fine, 0 = not, -1 = it does not say ---- */

#define SD_WSC_FIREWALL  0x1
#define SD_WSC_ANTIVIRUS 0x4
typedef HRESULT (WINAPI *WscHealthFn)(DWORD providers, int* health);

static int wsc_health(DWORD provider) {
    static HMODULE dll;
    static WscHealthFn fn;
    static int tried;
    int h = -1;
    if (!tried) {       /* not every edition of Windows has it: never a hard import */
        tried = 1;
        dll = LoadLibraryExW(L"wscapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (dll) fn = (WscHealthFn)GetProcAddress(dll, "WscGetSecurityProviderHealth");
    }
    if (!fn || fn(provider, &h) != S_OK) return -1;
    if (h == 0) return 1;              /* good */
    if (h == 2 || h == 3) return 0;    /* poor (off, or out of date), or snoozed */
    return -1;                         /* not monitored */
}

static int antivirus_state(void) {
    DWORD off = 0;
    int w = wsc_health(SD_WSC_ANTIVIRUS);
    if (w >= 0) return w;
    /* no answer (a server edition, or the service is not running): Microsoft Defender itself */
    if (reg_dword("SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring", &off) && off) return 0;
    if (reg_dword("SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring", &off) && off) return 0;
    return service_running("WinDefend") ? 1 : -1;
}

static int firewall_state(void) {
    static const char* const PROFILES[] = { "DomainProfile", "StandardProfile", "PublicProfile" };
    int w = wsc_health(SD_WSC_FIREWALL), i, known = 0;
    if (w >= 0) return w;
    for (i = 0; i < 3; i++) {
        char key[200];
        DWORD on = 1;
        snprintf(key, sizeof key, "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\%s", PROFILES[i]);
        if (!reg_dword(key, "EnableFirewall", &on)) continue;
        known = 1;
        if (!on) return 0;
    }
    return known ? 1 : -1;
}

/* ---- Windows Update: days since an update was last installed, -1 = not known ----
 * The history also lists the apps of the Store (several a day), drivers, the daily
 * definitions of the antivirus and the monthly removal tool. None of those says whether
 * Windows itself is being kept up to date: only updates with a KB number count, and of
 * those not the antivirus's own. */
static int not_a_real_update(const wchar_t* title) {
    const wchar_t* kb = title ? wcsstr(title, L"KB") : NULL;
    if (!kb || kb[2] < L'0' || kb[2] > L'9') return 1;
    return wcsstr(title, L"KB2267602") || wcsstr(title, L"KB4052623") || wcsstr(title, L"KB890830");
}

static int update_days(long long now) {
    IUpdateSession* ses = NULL;
    IUpdateSearcher* srch = NULL;
    IUpdateHistoryEntryCollection* col = NULL;
    LONG total = 0, n = 0, i;
    int days = -1;
    if (FAILED(CoCreateInstance(&CLSID_UpdateSession, NULL, CLSCTX_INPROC_SERVER, &IID_IUpdateSession, (void**)&ses))) return -1;
    if (SUCCEEDED(IUpdateSession_CreateUpdateSearcher(ses, &srch)) &&
        SUCCEEDED(IUpdateSearcher_GetTotalHistoryCount(srch, &total)) && total > 0 &&
        SUCCEEDED(IUpdateSearcher_QueryHistory(srch, 0, total > 1000 ? 1000 : total, &col)) &&
        SUCCEEDED(IUpdateHistoryEntryCollection_get_Count(col, &n))) {
        long long newest = 0;
        for (i = 0; i < n; i++) {
            IUpdateHistoryEntry* e = NULL;
            UpdateOperation op = 0;
            OperationResultCode rc = 0;
            DATE when = 0;
            BSTR title = NULL;
            SYSTEMTIME st;
            FILETIME ft;
            if (FAILED(IUpdateHistoryEntryCollection_get_Item(col, i, &e)) || !e) continue;
            if (SUCCEEDED(IUpdateHistoryEntry_get_Operation(e, &op)) && op == uoInstallation &&
                SUCCEEDED(IUpdateHistoryEntry_get_ResultCode(e, &rc)) && (rc == orcSucceeded || rc == orcSucceededWithErrors) &&
                SUCCEEDED(IUpdateHistoryEntry_get_Title(e, &title)) && !not_a_real_update(title) &&
                SUCCEEDED(IUpdateHistoryEntry_get_Date(e, &when)) &&
                VariantTimeToSystemTime(when, &st) && SystemTimeToFileTime(&st, &ft)) {      /* the date is UTC */
                ULARGE_INTEGER u;
                long long t;
                u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
                t = (long long)(u.QuadPart / 10000000ULL) - 11644473600LL;
                if (t > newest) newest = t;
            }
            if (title) SysFreeString(title);
            IUpdateHistoryEntry_Release(e);
        }
        if (newest > 0) days = now > newest ? (int)((now - newest) / 86400) : 0;
    }
    if (col) IUpdateHistoryEntryCollection_Release(col);
    if (srch) IUpdateSearcher_Release(srch);
    IUpdateSession_Release(ses);
    return days;
}

/* ---- the disk Windows is on: 1 = encrypted and protected, 0 = not encrypted,
 *      2 = encrypted but not protected right now (being set up, or suspended), -1 = not known ---- */
static int variant_long(const VARIANT* v, long* out) {
    if (v->vt == VT_I4 || v->vt == VT_UI4 || v->vt == VT_INT || v->vt == VT_UINT) { *out = v->lVal; return 1; }
    if (v->vt == VT_I2 || v->vt == VT_UI2) { *out = v->iVal; return 1; }
    if (v->vt == VT_UI1) { *out = v->bVal; return 1; }
    return 0;
}

static int disk_encryption_state(void) {
    IWbemLocator* loc = NULL;
    IWbemServices* svc = NULL;
    IEnumWbemClassObject* en = NULL;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption");
    BSTR wql = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT DriveLetter, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume");
    wchar_t win[MAX_PATH];
    wchar_t drive = L'C';
    int out = -1;
    if (GetSystemWindowsDirectoryW(win, MAX_PATH) && win[1] == L':') drive = (wchar_t)towupper(win[0]);
    if (ns && wql && q &&
        SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void**)&loc)) &&
        SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) &&
        SUCCEEDED(CoSetProxyBlanket((IUnknown*)svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                                    RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE)) &&
        SUCCEEDED(IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en))) {
        IWbemClassObject* o = NULL;
        ULONG got = 0;
        CoSetProxyBlanket((IUnknown*)en, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                          RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
        while (IEnumWbemClassObject_Next(en, 10000, 1, &o, &got) == S_OK && got == 1) {
            VARIANT d, p, c;
            long prot = -1, conv = -1;
            VariantInit(&d); VariantInit(&p); VariantInit(&c);
            if (SUCCEEDED(IWbemClassObject_Get(o, L"DriveLetter", 0, &d, NULL, NULL)) && d.vt == VT_BSTR && d.bstrVal &&
                (wchar_t)towupper(d.bstrVal[0]) == drive &&
                SUCCEEDED(IWbemClassObject_Get(o, L"ProtectionStatus", 0, &p, NULL, NULL)) && variant_long(&p, &prot)) {
                if (SUCCEEDED(IWbemClassObject_Get(o, L"ConversionStatus", 0, &c, NULL, NULL))) variant_long(&c, &conv);
                if (prot == 1) out = 1;
                else if (prot == 0) out = conv == 0 ? 0 : 2;     /* 0 = fully decrypted; anything else has encrypted data */
            }
            VariantClear(&d); VariantClear(&p); VariantClear(&c);
            IWbemClassObject_Release(o);
            o = NULL;
        }
    }
    if (en) IEnumWbemClassObject_Release(en);
    if (svc) IWbemServices_Release(svc);
    if (loc) IWbemLocator_Release(loc);
    SysFreeString(ns); SysFreeString(wql); SysFreeString(q);
    return out;
}

/* ---- settings that make the PC easier to attack: 1 = set that way ---- */

static int rdp_on(void) {
    DWORD deny = 1;
    return reg_dword("SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections", &deny) && deny == 0;
}

/* the old file sharing (SMB 1.0), as a server: its driver is only there when the feature is installed */
static int smb1_on(void) {
    char path[MAX_PATH];
    DWORD v = 1;
    UINT n = GetSystemDirectoryA(path, MAX_PATH);
    if (n == 0 || n > MAX_PATH - 20) return 0;
    strcat(path, "\\drivers\\srv.sys");
    if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) return 0;
    if (reg_dword("SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1", &v) && v == 0) return 0;
    return 1;
}

static int uac_off(void) {
    DWORD v = 1;
    return reg_dword("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA", &v) && v == 0;
}

/* Windows signs in by itself, with a password it keeps in the registry (only the switch is read) */
static int autologon_on(void) {
    char v[8];
    DWORD size = sizeof v;
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "AutoAdminLogon",
                     RRF_RT_REG_SZ, NULL, v, &size) != ERROR_SUCCESS) return 0;
    return strcmp(v, "1") == 0;
}

/* sign-in passwords kept in memory as they were typed: off by default, switched on by intruders */
static int wdigest_on(void) {
    DWORD v = 0;
    return reg_dword("SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", "UseLogonCredential", &v) && v == 1;
}

/* COM must be ready on the calling thread */
void posture_collect(SdPosture* p) {
    memset(p, 0, sizeof *p);
    p->at = sd_unix_now();
    p->av = antivirus_state();
    p->fw = firewall_state();
    p->wu_days = update_days(p->at);
    p->reboot = reg_key_exists("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired");
    p->enc = disk_encryption_state();
    p->rdp = rdp_on();
    p->smb1 = smb1_on();
    p->uac_off = uac_off();
    p->autologon = autologon_on();
    p->wdigest = wdigest_on();
}

/* ---- what of it deserves a look ---- */

int posture_findings(const SdPosture* p, unsigned char on[SD_PF_COUNT]) {
    unsigned char mine[SD_PF_COUNT];
    int i, n = 0;
    if (!on) on = mine;
    memset(on, 0, SD_PF_COUNT);
    if (!p) return 0;
    on[SD_PF_AV] = p->av == 0;
    on[SD_PF_FW] = p->fw == 0;
    on[SD_PF_WU] = p->wu_days > SD_POSTURE_WU_DAYS;
    on[SD_PF_REBOOT] = p->reboot != 0;
    on[SD_PF_ENC] = p->enc == 0;
    on[SD_PF_RDP] = p->rdp != 0;
    on[SD_PF_SMB1] = p->smb1 != 0;
    on[SD_PF_UAC] = p->uac_off != 0;
    on[SD_PF_AUTOLOGON] = p->autologon != 0;
    on[SD_PF_WDIGEST] = p->wdigest != 0;
    for (i = 0; i < SD_PF_COUNT; i++) n += on[i];
    return n;
}

/* ---- the file ---- */

void posture_path(char* out, int outsz) {
    char* slash;
    if (outsz <= 0) return;
    out[0] = 0;
    if (!g_status_path[0]) return;
    sd_copy(out, outsz, g_status_path);
    slash = strrchr(out, '\\');
    if (!slash || (int)(slash - out) + 14 >= outsz) { out[0] = 0; return; }
    strcpy(slash + 1, "posture.json");
}

int posture_save_to(const char* path, const SdPosture* p) {
    char tmp[MAX_PATH + 8], line[320];
    FILE* f;
    int n;
    if (!path || !path[0]) return 0;
    n = snprintf(line, sizeof line,
                 "{\"at\":%lld,\"av\":%d,\"fw\":%d,\"wu\":%d,\"reboot\":%d,\"enc\":%d,"
                 "\"rdp\":%d,\"smb1\":%d,\"uac_off\":%d,\"autologon\":%d,\"wdigest\":%d}\n",
                 p->at, p->av, p->fw, p->wu_days, p->reboot, p->enc, p->rdp, p->smb1, p->uac_off, p->autologon, p->wdigest);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = fopen(tmp, "wb");
    if (!f) return 0;
    fwrite(line, 1, (size_t)n, f);
    fclose(f);
    if (MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) return 1;
    DeleteFileA(tmp);
    return 0;
}

static int json_int(const char* text, const char* key, long long* out) {
    char want[32];
    const char* p;
    char* end;
    snprintf(want, sizeof want, "\"%s\":", key);
    p = strstr(text, want);
    if (!p) return 0;
    p += strlen(want);
    *out = _strtoi64(p, &end, 10);
    return end != p;
}

int posture_load_from(const char* path, SdPosture* p) {
    char text[512];
    long long v;
    size_t got;
    FILE* f;
    memset(p, 0, sizeof *p);
    p->av = p->fw = p->wu_days = p->enc = -1;
    if (!path || !path[0]) return 0;
    f = fopen(path, "rb");
    if (!f) return 0;
    got = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[got] = 0;
    if (!json_int(text, "at", &v) || v <= 0) return 0;
    p->at = v;
    if (json_int(text, "av", &v)) p->av = (int)v;
    if (json_int(text, "fw", &v)) p->fw = (int)v;
    if (json_int(text, "wu", &v)) p->wu_days = (int)v;
    if (json_int(text, "reboot", &v)) p->reboot = v != 0;
    if (json_int(text, "enc", &v)) p->enc = (int)v;
    if (json_int(text, "rdp", &v)) p->rdp = v != 0;
    if (json_int(text, "smb1", &v)) p->smb1 = v != 0;
    if (json_int(text, "uac_off", &v)) p->uac_off = v != 0;
    if (json_int(text, "autologon", &v)) p->autologon = v != 0;
    if (json_int(text, "wdigest", &v)) p->wdigest = v != 0;
    return 1;
}

int posture_load(SdPosture* p) {
    char path[MAX_PATH];
    posture_path(path, sizeof path);
    return posture_load_from(path, p);
}

/* ---- the monitoring process: look now and then ---- */

static volatile LONG g_posture_started;
static volatile LONG g_posture_stop;      /* never set today: the thread ends with the process */

static DWORD WINAPI posture_thread(LPVOID arg) {
    char path[MAX_PATH], was[160] = "";
    HRESULT co;
    int i;
    (void)arg;
    for (i = 0; i < SD_POSTURE_FIRST_SECS; i++) Sleep(1000);
    co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    /* the questions to Windows go out as this process itself (may already be set: then that stays) */
    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
    posture_path(path, sizeof path);
    while (!g_posture_stop) {
        if (status_monitoring()) {
            SdPosture p;
            char now[160];
            posture_collect(&p);
            snprintf(now, sizeof now, "antivirus %d, firewall %d, last update %d days ago, restart pending %d, disk encryption %d, "
                                      "rdp %d, smb1 %d, uac off %d, auto sign-in %d, wdigest %d",
                     p.av, p.fw, p.wu_days, p.reboot, p.enc, p.rdp, p.smb1, p.uac_off, p.autologon, p.wdigest);
            if (strcmp(now, was) != 0) { sd_log("this PC's own protection: %s", now); sd_copy(was, sizeof was, now); }
            if (!posture_save_to(path, &p)) sd_log("this PC's own protection: could not write %s (err %lu)", path, GetLastError());
        }
        for (i = 0; i < SD_POSTURE_EVERY_SECS && !g_posture_stop; i++) Sleep(1000);
    }
    if (SUCCEEDED(co)) CoUninitialize();
    return 0;
}

/* once per process; nothing when there is no data folder (a command line run, a test) */
void posture_start(void) {
    HANDLE t;
    if (!g_status_path[0]) return;
    if (InterlockedCompareExchange(&g_posture_started, 1, 0) != 0) return;
    t = CreateThread(NULL, 0, posture_thread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

/* ---- as a part (modules.c) ---- */
const SdModule sd_mod_posture = { "posture", posture_start };
