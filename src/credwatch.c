/* credwatch.c - which program reads the files a browser keeps passwords and logins in.
 *
 * A program that steals what a browser has saved needs no Administrator: it reads a few files
 * of the person it runs as (the saved passwords, the logins that are open, the key to both),
 * sends them off and is gone in seconds. It does not stay and it changes nothing, so no other
 * rule sees it. What it cannot avoid is reading those files.
 *
 * The kernel sensor does not report reads, and is to stay as it is. Windows itself can: a file
 * that carries an audit entry ("say when somebody reads this") makes the Security log name the
 * program that read it (event 4663), once the "File System" kind of auditing is on. That event
 * comes when data is read - not when the file is only opened, or its size is looked at. So:
 *
 *   1. the "File System" auditing is turned on (success only), if it was off
 *      (HKLM\SOFTWARE\sheepdog\FileAuditOurs remembers that it was us: the removal turns it off again)
 *   2. the files of the browsers of every person of this PC get one audit entry (Everyone,
 *      reading data, success). Looked for again every two minutes: a new profile, a new browser,
 *      a file the browser wrote anew.
 *   3. the Security log is listened to for 4663, and every reading is judged here.
 *
 * Who is left out, and why by signer AND name AND place (a name alone is something anybody can
 * give a file): the browser that owns the file and the other browsers (they take one another's
 * settings in), Windows' own caretakers (Defender, the search index, ...), and a virus scanner
 * of a maker on the list below where it is installed (\Program Files: a place an ordinary person
 * cannot write to) - it reads every file somebody opens, the browser's own openings included.
 * A tool that copies or runs scripts is never left out, whoever signed it: cmd, PowerShell,
 * robocopy, esentutl, python, ... are how such files are taken with Microsoft's own signature.
 *
 * What is told to the rules is not one reading but one SWEEP: what the same program read within
 * half a minute. That is what tells a thief from a tool: a thief reads several browsers, or the
 * passwords together with the key or the logins, in one go. The event (category
 * credential_read) says:
 *   Reach    many = two browsers or more / deep = the passwords and something else / one
 *   Reader   unsigned / tool / signed / hand (the person's own Explorer)
 *   Image, ProcessId, Signer, TargetFilename (the first file), Browsers, Kinds
 * and rules\sheepdog.rules decides what that is worth - so the weighing can change with a rules
 * pack. A sweep that is strong at once (unsigned or a tool, many or deep) is told at once; any
 * other after CW_SETTLE_MS, when it is known how far it went. One program is told once in ten
 * minutes, and once more if it turns out to be strong after all.
 *
 * The log never gets a path or a name from here: counts only.
 *
 * A browser writes some of these files anew instead of changing them (the key, Firefox's
 * passwords): the new file has no audit entry until the next look, every two minutes. The
 * passwords and logins of the browsers built on Chrome are changed in place and keep theirs.
 *
 * Somebody who is Administrator can take the audit entries off, or turn the auditing off: this
 * watches what runs as an ordinary person, which is what such thieves are. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <winevt.h>
#include <aclapi.h>
#include <ntsecapi.h>
#include <shlobj.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "wevtapi.lib")

#ifndef SD_CRED_SIGNER              /* a test puts its own in */
#define SD_CRED_SIGNER sd_who_signer
#endif
#ifndef SD_CRED_TELL
#define SD_CRED_TELL engine_inject
#endif

#define CW_SETTLE_MS  5000          /* a sweep that is not strong is told after this: by then it is known how far it went */
#define CW_WINDOW_MS  30000         /* readings further apart than this are not one sweep */
#define CW_HOLD_MS    600000        /* one program is not told of again for this long */
#define CW_MAX        48
#define CW_REMARK_SECS 120

#define CK_PASS   1
#define CK_COOKIE 2
#define CK_KEY    4
#define CK_CARD   8

#define CR_SKIP     0
#define CR_SIGNED   1
#define CR_TOOL     2
#define CR_UNSIGNED 3
#define CR_HAND     4

typedef struct {
    const char* name;
    const char* dir;        /* the part of the path that is this browser's, lower case */
    const char* maker;      /* how the name of who signs it begins */
    int gecko;
} CwBrowser;

static const CwBrowser BROWSERS[] = {
    { "chrome",  "\\appdata\\local\\google\\chrome\\user data\\",              "Google",   0 },
    { "edge",    "\\appdata\\local\\microsoft\\edge\\user data\\",             "Microsoft", 0 },
    { "brave",   "\\appdata\\local\\bravesoftware\\brave-browser\\user data\\", "Brave Software", 0 },
    { "vivaldi", "\\appdata\\local\\vivaldi\\user data\\",                     "Vivaldi",  0 },
    { "opera",   "\\appdata\\roaming\\opera software\\opera stable\\",         "Opera",    0 },
    { "firefox", "\\appdata\\roaming\\mozilla\\firefox\\profiles\\",           "Mozilla",  1 },
};
#define CW_BROWSERS ((int)(sizeof BROWSERS / sizeof BROWSERS[0]))

/* Signed by Microsoft, and still never left out: they read or copy whatever they are told to. */
static const char* const TOOLS[] = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "robocopy.exe", "xcopy.exe", "esentutl.exe", "certutil.exe", "expand.exe",
    "extrac32.exe", "makecab.exe", "tar.exe", "curl.exe", "bitsadmin.exe", "findstr.exe", "find.exe", "more.com",
    "python.exe", "pythonw.exe", "py.exe", "node.exe", "java.exe", "javaw.exe", "sqlite3.exe", "7z.exe", "7zg.exe",
    "wsl.exe", "bash.exe", "ftp.exe", "msbuild.exe", "installutil.exe", "wmic.exe",
};
/* Microsoft's own that read such a file as part of looking after the PC, or are the browser. */
static const char* const MS_OWN[] = {
    "msedge.exe", "msedgewebview2.exe", "msedge_proxy.exe", "identity_helper.exe", "elevation_service.exe",
    "microsoftedgeupdate.exe", "ie_to_edge_stub.exe", "pwahelper.exe", "setup.exe",
    "msmpeng.exe", "mpcmdrun.exe", "mpdefendercoreservice.exe", "mrt.exe",
    "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe",
    "svchost.exe", "vssvc.exe", "wbengine.exe", "tiworker.exe", "trustedinstaller.exe", "compattelrunner.exe",
};
/* Makers of virus scanners and the like, by how the name of who signs begins. Left out only
 * where such a program is installed (cw_installed). */
static const char* const GUARDS[] = {
    "ESET", "Trend Micro", "Kaspersky", "AO Kaspersky", "Symantec", "NortonLifeLock", "Gen Digital", "McAfee", "Musarubra",
    "Trellix", "Avast", "AVG ", "Bitdefender", "Sophos", "F-Secure", "WithSecure", "Malwarebytes", "Avira", "Panda Security",
    "Webroot", "K7 Computing", "SOURCENEXT", "CrowdStrike", "Sentinel Labs", "SentinelOne", "Cybereason", "FFRI", "AhnLab",
    "Check Point",
};
/* The person's own hands: a folder copied in Explorer. Told of, never as a theft. */
static const char* const BY_HAND[] = { "explorer.exe", "dllhost.exe" };

typedef struct {
    char image[SD_APP_PATHSZ];
    char signer[SD_APP_ORGSZ];
    char file[SD_APP_PATHSZ];       /* the first file of the sweep */
    unsigned long pid;
    long long first_ms;
    unsigned browsers, kinds;
    int reader, told;               /* told: 0 = not yet, 1 = as an ordinary one, 2 = as a strong one */
} CwSweep;

static CwSweep g_sweep[CW_MAX];
static CRITICAL_SECTION g_cw_cs;
static volatile LONG g_cw_state;    /* 0 = no lock yet, 1 = being made, 2 = ready */

static void cw_lock(void) {
    if (InterlockedCompareExchange(&g_cw_state, 1, 0) == 0) {
        InitializeCriticalSection(&g_cw_cs);
        InterlockedExchange(&g_cw_state, 2);
    }
    while (g_cw_state != 2) Sleep(0);
    EnterCriticalSection(&g_cw_cs);
}

static void cw_lower(char* dst, int dstsz, const char* src) {
    int i = 0;
    for (; src[i] && i < dstsz - 1; i++) dst[i] = (char)((src[i] >= 'A' && src[i] <= 'Z') ? src[i] + 32 : src[i]);
    dst[i] = 0;
}

static const char* cw_base(const char* path) {
    const char* s = strrchr(path, '\\');
    return s ? s + 1 : path;
}

static int cw_in(const char* const* list, int n, const char* name) {
    int i;
    for (i = 0; i < n; i++) if (strcmp(list[i], name) == 0) return 1;
    return 0;
}
#define CW_IN(list, name) cw_in(list, (int)(sizeof list / sizeof list[0]), name)

/* Which browser's file this is and what it holds: *kind = CK_*, the browser's index; -1 = neither. */
static int cw_classify(const char* object, int* kind) {
    char low[SD_APP_PATHSZ];
    const char* name;
    int b;
    cw_lower(low, sizeof low, object);
    name = cw_base(low);
    for (b = 0; b < CW_BROWSERS; b++) {
        if (!strstr(low, BROWSERS[b].dir)) continue;
        if (BROWSERS[b].gecko) {
            *kind = strcmp(name, "logins.json") == 0 ? CK_PASS : strcmp(name, "cookies.sqlite") == 0 ? CK_COOKIE
                  : strcmp(name, "key4.db") == 0 ? CK_KEY : 0;
        } else {
            *kind = (strcmp(name, "login data") == 0 || strcmp(name, "login data for account") == 0) ? CK_PASS
                  : strcmp(name, "cookies") == 0 ? CK_COOKIE : strcmp(name, "local state") == 0 ? CK_KEY
                  : strcmp(name, "web data") == 0 ? CK_CARD : 0;
        }
        return *kind ? b : -1;
    }
    return -1;
}

static int cw_starts(const char* text, const char* with) {
    return _strnicmp(text, with, strlen(with)) == 0;
}

/* Where Windows' own programs and installed ones are: "x:\windows\", "x:\program files\", ... */
static int cw_in_place(const char* low_image) {
    const char* p = low_image;
    if (!(p[0] && p[1] == ':' && p[2] == '\\')) return 0;
    p += 2;
    return cw_starts(p, "\\windows\\") || cw_starts(p, "\\program files\\") || cw_starts(p, "\\program files (x86)\\")
        || cw_starts(p, "\\programdata\\microsoft\\windows defender\\");
}

/* "x:\program files\..." or "x:\program files (x86)\...": only an Administrator puts a file there */
static int cw_installed(const char* low_image) {
    const char* p = low_image;
    if (!(p[0] && p[1] == ':' && p[2] == '\\')) return 0;
    p += 2;
    return cw_starts(p, "\\program files\\") || cw_starts(p, "\\program files (x86)\\");
}

/* What kind of reader this program is (CR_*). signer = "" when nobody signed it. */
static int cw_reader(const char* image, const char* signer) {
    char low[SD_APP_PATHSZ];
    const char* name;
    int b;
    if (!image || !image[0]) return CR_SKIP;            /* Windows itself (no file behind it) */
    cw_lower(low, sizeof low, image);
    name = cw_base(low);
    if (CW_IN(TOOLS, name)) return CR_TOOL;
    if (!signer || !signer[0]) return CR_UNSIGNED;
    if (cw_starts(signer, "Microsoft")) {
        if (!cw_in_place(low)) return CR_SIGNED;
        if (CW_IN(MS_OWN, name)) return CR_SKIP;
        if (CW_IN(BY_HAND, name)) return CR_HAND;
        return CR_SIGNED;
    }
    for (b = 0; b < CW_BROWSERS; b++)
        if (cw_starts(signer, BROWSERS[b].maker)) return CR_SKIP;      /* a browser: its own file, or taking another's settings in */
    if (cw_installed(low))
        for (b = 0; b < (int)(sizeof GUARDS / sizeof GUARDS[0]); b++)
            if (cw_starts(signer, GUARDS[b])) return CR_SKIP;          /* a virus scanner, where it is installed */
    return CR_SIGNED;
}

static void cw_field(SdEvent* e, const char* name, const char* value) {
    if (e->field_count >= SD_MAX_FIELDS) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, value ? value : "");
    e->field_count++;
}

static int cw_bits(unsigned v) { int n = 0; for (; v; v &= v - 1) n++; return n; }

static const char* cw_reach(const CwSweep* s) {
    if (cw_bits(s->browsers) >= 2) return "many";
    if ((s->kinds & CK_PASS) && (s->kinds & ~(unsigned)CK_PASS)) return "deep";
    return "one";
}

static int cw_strong(const CwSweep* s) {
    return (s->reader == CR_UNSIGNED || s->reader == CR_TOOL) && strcmp(cw_reach(s), "one") != 0;
}

/* 1 = the rules have it. */
static int cw_tell(const CwSweep* s) {
    static const char* const READER[] = { "", "signed", "tool", "unsigned", "hand" };
    static const char* const KIND[] = { "passwords", "logins", "key", "cards" };
    SdEvent* e = (SdEvent*)calloc(1, sizeof *e);
    char text[160];
    int i, ok;
    if (!e) return 0;
    sd_copy(e->category, sizeof e->category, "credential_read");
    sd_computer_name(e->host, sizeof e->host);
    sd_now_iso8601(e->time, sizeof e->time);
    cw_field(e, "Image", s->image);
    snprintf(text, sizeof text, "%lu", s->pid);
    cw_field(e, "ProcessId", text);
    if (s->signer[0]) cw_field(e, "Signer", s->signer);
    cw_field(e, "TargetFilename", s->file);
    text[0] = 0;
    for (i = 0; i < CW_BROWSERS; i++)
        if (s->browsers & (1u << i)) { if (text[0]) strcat(text, ","); strcat(text, BROWSERS[i].name); }
    cw_field(e, "Browsers", text);
    text[0] = 0;
    for (i = 0; i < 4; i++)
        if (s->kinds & (1u << i)) { if (text[0]) strcat(text, ","); strcat(text, KIND[i]); }
    cw_field(e, "Kinds", text);
    cw_field(e, "Reach", cw_reach(s));
    cw_field(e, "Reader", READER[s->reader]);
    ok = SD_CRED_TELL(e);
    free(e);
    return ok;
}

/* What a sweep is worth saying now. Called with the lock held. */
static void cw_weigh(CwSweep* s, long long now_ms) {
    if (cw_strong(s)) {
        if (s->told < 2 && cw_tell(s)) s->told = 2;
    } else if (s->told < 1 && now_ms - s->first_ms >= CW_SETTLE_MS) {
        if (cw_tell(s)) s->told = 1;
    }
}

/* One reading, as Windows recorded it: the program (a place on a disk), its number, the file.
 * now_ms is a clock that only goes forward. */
void cred_read(const char* image, unsigned long pid, const char* object, long long now_ms) {
    char signer[SD_APP_ORGSZ];
    int kind = 0, b, i, slot = -1, reader;
    CwSweep* s;
    if (!object || (b = cw_classify(object, &kind)) < 0) return;
    signer[0] = 0;
    if (image && image[0]) SD_CRED_SIGNER(image, signer, sizeof signer);
    reader = cw_reader(image, signer);
    if (reader == CR_SKIP) return;
    cw_lock();
    for (i = 0; i < CW_MAX; i++)
        if (g_sweep[i].image[0] && _stricmp(g_sweep[i].image, image) == 0) { slot = i; break; }
    if (slot >= 0 && now_ms - g_sweep[slot].first_ms >= CW_HOLD_MS) g_sweep[slot].image[0] = 0, slot = -1;
    if (slot < 0) {
        for (i = 0; i < CW_MAX; i++) {
            if (!g_sweep[i].image[0]) { slot = i; break; }
            if (slot < 0 || g_sweep[i].first_ms < g_sweep[slot].first_ms) slot = i;    /* the oldest, when all are taken */
        }
        s = &g_sweep[slot];
        memset(s, 0, sizeof *s);
        sd_copy(s->image, sizeof s->image, image);
        sd_copy(s->signer, sizeof s->signer, signer);
        sd_copy(s->file, sizeof s->file, object);
        s->pid = pid; s->first_ms = now_ms; s->reader = reader;
    }
    s = &g_sweep[slot];
    if (now_ms - s->first_ms <= CW_WINDOW_MS) { s->browsers |= 1u << b; s->kinds |= (unsigned)kind; }
    cw_weigh(s, now_ms);
    LeaveCriticalSection(&g_cw_cs);
}

/* Now and then: the sweeps that stayed small are told. */
void cred_tick(long long now_ms) {
    int i;
    cw_lock();
    for (i = 0; i < CW_MAX; i++) {
        if (!g_sweep[i].image[0]) continue;
        if (now_ms - g_sweep[i].first_ms >= CW_HOLD_MS) { g_sweep[i].image[0] = 0; continue; }
        cw_weigh(&g_sweep[i], now_ms);
    }
    LeaveCriticalSection(&g_cw_cs);
}

/* ------------------------------ Windows' side ------------------------------ */

/* Object Access > File System */
static const GUID CW_AUDIT_FILES = { 0x0cce921d, 0x69ae, 0x11d9, { 0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };
#define CW_OURS_KEY   "SOFTWARE\\sheepdog"
#define CW_OURS_VALUE "FileAuditOurs"

static int cw_privilege(void) {
    HANDLE tok;
    TOKEN_PRIVILEGES tp;
    int ok = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return 0;
    memset(&tp, 0, sizeof tp);
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueA(NULL, "SeSecurityPrivilege", &tp.Privileges[0].Luid)
        && AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS) ok = 1;
    CloseHandle(tok);
    return ok;
}

/* The auditing of file readings: on = turn it on if it is off (and remember it was us),
 * off = turn it off again if it was us. 1 = it is as asked. */
static int cw_policy(int on) {
    AUDIT_POLICY_INFORMATION* cur = NULL;
    AUDIT_POLICY_INFORMATION set;
    DWORD ours = 0, sz = sizeof ours, one = 1;
    ULONG have;
    HKEY k;
    if (!AuditQuerySystemPolicy(&CW_AUDIT_FILES, 1, &cur) || !cur) return 0;
    have = cur->AuditingInformation & (POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE);
    AuditFree(cur);
    RegGetValueA(HKEY_LOCAL_MACHINE, CW_OURS_KEY, CW_OURS_VALUE, RRF_RT_REG_DWORD, NULL, &ours, &sz);
    memset(&set, 0, sizeof set);
    set.AuditSubCategoryGuid = CW_AUDIT_FILES;
    if (on) {
        if (have & POLICY_AUDIT_EVENT_SUCCESS) return 1;
        set.AuditingInformation = have | POLICY_AUDIT_EVENT_SUCCESS;
        if (!AuditSetSystemPolicy(&set, 1)) return 0;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, CW_OURS_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL) == ERROR_SUCCESS) {
            RegSetValueExA(k, CW_OURS_VALUE, 0, REG_DWORD, (const BYTE*)&one, sizeof one);
            RegCloseKey(k);
        }
        return 1;
    }
    if (!ours || !(have & POLICY_AUDIT_EVENT_SUCCESS)) return 1;
    have &= ~(ULONG)POLICY_AUDIT_EVENT_SUCCESS;
    set.AuditingInformation = have ? have : POLICY_AUDIT_EVENT_NONE;
    return AuditSetSystemPolicy(&set, 1) ? 1 : 0;
}

static int cw_is_ours(const ACE_HEADER* h, PSID everyone) {
    const SYSTEM_AUDIT_ACE* a = (const SYSTEM_AUDIT_ACE*)h;
    return h->AceType == SYSTEM_AUDIT_ACE_TYPE && (h->AceFlags & SUCCESSFUL_ACCESS_ACE_FLAG)
        && !(h->AceFlags & INHERITED_ACE) && a->Mask == FILE_READ_DATA && EqualSid((PSID)&a->SidStart, everyone);
}

/* One file gets the audit entry (on), or loses it (off). 1 = it has it now / has it no more. */
static int cw_mark(const wchar_t* path, int on) {
    PACL sacl = NULL, made = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    BYTE sidbuf[SECURITY_MAX_SID_SIZE];
    DWORD sidsz = sizeof sidbuf, i;
    PSID everyone = (PSID)sidbuf;
    int ok = 0, has = 0;
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return 0;
    if (!CreateWellKnownSid(WinWorldSid, NULL, everyone, &sidsz)) return 0;
    if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, &sacl, &sd) != ERROR_SUCCESS) return 0;
    for (i = 0; sacl && i < sacl->AceCount; i++) {
        ACE_HEADER* h;
        if (GetAce(sacl, i, (LPVOID*)&h) && cw_is_ours(h, everyone)) { has = 1; break; }
    }
    if (on) {
        if (has) ok = 1;
        else {
            EXPLICIT_ACCESSW ea;
            memset(&ea, 0, sizeof ea);
            ea.grfAccessPermissions = FILE_READ_DATA;
            ea.grfAccessMode = SET_AUDIT_SUCCESS;
            ea.grfInheritance = NO_INHERITANCE;
            ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
            ea.Trustee.ptstrName = (LPWSTR)everyone;
            if (SetEntriesInAclW(1, &ea, sacl, &made) == ERROR_SUCCESS)
                ok = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, made) == ERROR_SUCCESS;
        }
    } else if (!has) {
        ok = 1;
    } else {
        ACE_HEADER* h;
        if (GetAce(sacl, i, (LPVOID*)&h) && DeleteAce(sacl, i))
            ok = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, sacl) == ERROR_SUCCESS;
    }
    if (made) LocalFree(made);
    if (sd) LocalFree(sd);
    return ok;
}

static int cw_mark_in(const wchar_t* dir, const wchar_t* name, int on) {
    wchar_t path[MAX_PATH * 2];
    if (_snwprintf(path, MAX_PATH * 2, L"%s\\%s", dir, name) < 0) return 0;
    path[MAX_PATH * 2 - 1] = 0;
    return cw_mark(path, on);
}

static int cw_mark_profile(const wchar_t* dir, int gecko, int on) {
    static const wchar_t* const CHROMIUM[] = { L"Login Data", L"Login Data For Account", L"Web Data", L"Network\\Cookies", L"Cookies" };
    static const wchar_t* const GECKO[] = { L"logins.json", L"key4.db", L"cookies.sqlite" };
    int i, n = 0;
    if (gecko) { for (i = 0; i < 3; i++) n += cw_mark_in(dir, GECKO[i], on); }
    else       { for (i = 0; i < 5; i++) n += cw_mark_in(dir, CHROMIUM[i], on); }
    return n;
}

/* Every browser of one person (home = their folder). How many files were marked. */
static int cw_mark_person(const wchar_t* home, int on, unsigned* browsers) {
    int b, n = 0;
    for (b = 0; b < CW_BROWSERS; b++) {
        wchar_t base[MAX_PATH * 2], find[MAX_PATH * 2], sub[MAX_PATH * 2], rel[200];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        int got = 0;
        size_t len;
        MultiByteToWideChar(CP_UTF8, 0, BROWSERS[b].dir, -1, rel, 200);
        if (_snwprintf(base, MAX_PATH * 2, L"%s%s", home, rel) < 0) continue;
        base[MAX_PATH * 2 - 1] = 0;
        len = wcslen(base);
        if (len && base[len - 1] == L'\\') base[len - 1] = 0;
        if (GetFileAttributesW(base) == INVALID_FILE_ATTRIBUTES) continue;
        if (!BROWSERS[b].gecko) {
            got += cw_mark_in(base, L"Local State", on);
            got += cw_mark_profile(base, 0, on);            /* a browser that keeps its files right there */
        }
        if (_snwprintf(find, MAX_PATH * 2, L"%s\\*", base) < 0) continue;
        find[MAX_PATH * 2 - 1] = 0;
        h = FindFirstFileW(find, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if (_snwprintf(sub, MAX_PATH * 2, L"%s\\%s", base, fd.cFileName) < 0) continue;
                sub[MAX_PATH * 2 - 1] = 0;
                got += cw_mark_profile(sub, BROWSERS[b].gecko, on);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        if (got && browsers) *browsers |= 1u << b;
        n += got;
    }
    return n;
}

/* Every person of this PC (root = where their folders are; NULL = ask Windows). */
static int cw_mark_all(const wchar_t* root, int on, unsigned* browsers) {
    wchar_t find[MAX_PATH * 2], home[MAX_PATH * 2];
    wchar_t* known = NULL;
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;
    if (!root) {
        if (SHGetKnownFolderPath(&FOLDERID_UserProfiles, 0, NULL, &known) != S_OK || !known) return 0;
        root = known;
    }
    if (_snwprintf(find, MAX_PATH * 2, L"%s\\*", root) >= 0) {
        find[MAX_PATH * 2 - 1] = 0;
        h = FindFirstFileW(find, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if (_snwprintf(home, MAX_PATH * 2, L"%s\\%s", root, fd.cFileName) < 0) continue;
                home[MAX_PATH * 2 - 1] = 0;
                n += cw_mark_person(home, on, browsers);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    if (known) CoTaskMemFree(known);
    return n;
}

/* <Data Name='X'>value</Data> of the event, as Windows writes it. 1 = found. */
static int cw_data(const char* xml, const char* name, char* out, int outsz) {
    char pat[80];
    const char* p;
    const char* end;
    int i = 0;
    out[0] = 0;
    snprintf(pat, sizeof pat, "Name='%s'>", name);
    p = strstr(xml, pat);
    if (!p) { snprintf(pat, sizeof pat, "Name=\"%s\">", name); p = strstr(xml, pat); }
    if (!p) return 0;
    p += strlen(pat);
    end = strstr(p, "</Data>");
    if (!end) return 0;
    while (p < end && i < outsz - 1) {
        if (*p == '&') {
            if (strncmp(p, "&amp;", 5) == 0) { out[i++] = '&'; p += 5; continue; }
            if (strncmp(p, "&lt;", 4) == 0) { out[i++] = '<'; p += 4; continue; }
            if (strncmp(p, "&gt;", 4) == 0) { out[i++] = '>'; p += 4; continue; }
            if (strncmp(p, "&apos;", 6) == 0) { out[i++] = '\''; p += 6; continue; }
            if (strncmp(p, "&quot;", 6) == 0) { out[i++] = '"'; p += 6; continue; }
        }
        out[i++] = *p++;
    }
    out[i] = 0;
    return 1;
}

/* One event 4663 as XML. 1 = it was a reading of data, and it was passed on. */
static int cw_event_xml(const char* xml, long long now_ms) {
    char object[SD_APP_PATHSZ], image[SD_APP_PATHSZ], text[40];
    unsigned long mask, pid;
    if (!cw_data(xml, "ObjectName", object, sizeof object) || !object[0]) return 0;
    if (!cw_data(xml, "AccessMask", text, sizeof text)) return 0;
    mask = strtoul(text, NULL, 0);
    if (!(mask & FILE_READ_DATA)) return 0;
    cw_data(xml, "ProcessName", image, sizeof image);
    cw_data(xml, "ProcessId", text, sizeof text);
    pid = strtoul(text, NULL, 0);
    cred_read(image, pid, object, now_ms);
    return 1;
}

static volatile LONG g_cw_events;

static DWORD WINAPI cw_on_event(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID ctx, EVT_HANDLE ev) {
    WCHAR stackbuf[4096];
    WCHAR* buf = stackbuf;
    DWORD used = 0, props = 0;
    char* u8;
    int need;
    (void)ctx;
    if (action != EvtSubscribeActionDeliver) return ERROR_SUCCESS;
    if (!EvtRender(NULL, ev, EvtRenderEventXml, sizeof stackbuf, buf, &used, &props)) {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return ERROR_SUCCESS;
        buf = (WCHAR*)malloc(used);
        if (!buf) return ERROR_SUCCESS;
        if (!EvtRender(NULL, ev, EvtRenderEventXml, used, buf, &used, &props)) { free(buf); return ERROR_SUCCESS; }
    }
    need = WideCharToMultiByte(CP_UTF8, 0, buf, -1, NULL, 0, NULL, NULL);
    if (need > 0 && (u8 = (char*)malloc((size_t)need)) != NULL) {
        WideCharToMultiByte(CP_UTF8, 0, buf, -1, u8, need, NULL, NULL);
        if (cw_event_xml(u8, (long long)GetTickCount64())) InterlockedIncrement(&g_cw_events);
        free(u8);
    }
    if (buf != stackbuf) free(buf);
    return ERROR_SUCCESS;
}

static DWORD WINAPI cw_thread(LPVOID arg) {
    EVT_HANDLE sub;
    unsigned browsers = 0;
    int secs = 0, n, com;
    (void)arg;
    if (!cw_privilege()) { sd_log("credwatch: not watching (this process may not read the security log)"); return 0; }
    if (!cw_policy(1)) sd_log("credwatch: the auditing of file readings could not be turned on (set by a policy of the organization?)");
    com = SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    n = cw_mark_all(NULL, 1, &browsers);
    sub = EvtSubscribe(NULL, NULL, L"Security", L"*[System[(EventID=4663)]]", NULL, NULL,
                       (EVT_SUBSCRIBE_CALLBACK)cw_on_event, EvtSubscribeToFutureEvents);
    if (!sub) {
        sd_log("credwatch: not watching (the security log cannot be listened to, err %lu)", GetLastError());
        if (com) CoUninitialize();
        return 0;
    }
    sd_log("credwatch: who reads the browsers' saved passwords is watched (%d files of %d browsers)", n, cw_bits(browsers));
    for (;;) {
        Sleep(1000);
        cred_tick((long long)GetTickCount64());
        if (++secs >= CW_REMARK_SECS) {         /* a new profile, a browser installed since, a file the browser wrote anew */
            int now_n;
            secs = 0; browsers = 0;
            now_n = cw_mark_all(NULL, 1, &browsers);
            if (now_n != n) { n = now_n; sd_log("credwatch: now %d files of %d browsers", n, cw_bits(browsers)); }
        }
    }
}

void cred_start(void) {
    static volatile LONG once;
    HANDLE t;
    if (!g_spool_path[0]) return;               /* the monitoring process only */
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    t = CreateThread(NULL, 0, cw_thread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

/* The removal: the audit entries come off, and the auditing is turned off if it was us who
 * turned it on. Call before HKLM\SOFTWARE\sheepdog is deleted. */
void cred_undo(void) {
    int n, com;
    if (!cw_privilege()) return;
    com = SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    n = cw_mark_all(NULL, 0, NULL);
    cw_policy(0);
    if (com) CoUninitialize();
    sd_log("credwatch: the audit entries are off again (%d files)", n);
}

const SdModule sd_mod_credwatch = { "credwatch", cred_start };
