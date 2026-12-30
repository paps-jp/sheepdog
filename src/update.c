/* Keeping the program and its rules up to date without anybody at the PC.
 *
 * The management server answers every heartbeat. When the answer names a
 * newer installer ("upd_version", "upd_sha256", "upd_size") or a newer rules
 * pack ("rules_version", ...), the service - and only the service - fetches
 * it into <data>\update (SYSTEM and administrators only) and takes it when
 * all of this holds:
 *
 *   1. the file hashes to what the server said (a broken download);
 *   2. Windows accepts its Authenticode signature, revocation included;
 *   3. it was signed by the organisation that signed this program;
 *   4. the version inside the signed file is the offered one, the file is the
 *      kind it is offered as (OriginalFilename), and
 *   5. that version is higher than what is here: never back to an older one.
 *
 * 2-5 are what the PC relies on. The server is only believed about what to
 * fetch: one that has been taken over can withhold an update, or hand out an
 * old signed file that 5 refuses, but nothing it made itself gets in.
 * A build that is not signed (a developer's) never updates itself.
 *
 * The installer is then run as `sheepdog-setup-<v>.exe --quiet`: the same file
 * and the same way a roll-out tool would run it. It stops this service, swaps
 * the files, keeps the registration and starts the service again. The tray of
 * a signed-in user notices the new sheepdogw.exe by itself (tray.c).
 *
 * A rules pack is sheepdog-rules-<v>.dll: no code, the rules file as a
 * resource, so that the same signature covers it (rules may end processes:
 * "respond = kill"). They are read once as a trial before they replace the
 * rules in use; the previous file stays beside it as sheepdog.rules.bak. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#define SD_UPD_INSTALLER_MAX   (64ul * 1024 * 1024)
#define SD_UPD_RULES_MAX       (4ul * 1024 * 1024)
#define SD_UPD_RULES_RES_ID    1                      /* RT_RCDATA: the rules file */
#define SD_UPD_RETRY_SECS      (60 * 60)              /* after a failure, not before this long */
#define SD_UPD_INSTALL_TRIES   3                      /* runs of one installer that left the old version here */

static const char* const WORDS[] = {
    "", "not-newer", "hash", "signature", "publisher", "version", "content", "download", "install", "unsigned"
};
const char* sd_upd_word(int why) {
    return (why >= 0 && why < (int)(sizeof WORDS / sizeof WORDS[0])) ? WORDS[why] : "?";
}

static int offer_ok(const SdOffer* o, unsigned v[4]) {
    size_t i;
    if (!sd_version_parse(o->version, v)) return 0;
    if (strlen(o->sha256) != 64) return 0;
    for (i = 0; i < 64; i++) {
        char c = o->sha256[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

/* checks 1-4 above, the same for both kinds of file */
static int check_signed_file(const char* path, const SdOffer* o, const SdSigner* own, const char* want_orig) {
    char hex[65], orig[64];
    unsigned offered[4], inside[4];
    unsigned long err = 0;
    SdSigner who;
    if (!offer_ok(o, offered)) return SD_UPD_VERSION;
    if (sd_file_sha256(path, hex) != 0 || strcmp(hex, o->sha256) != 0) {
        sd_log("update: %s is not the file the server described", path);
        return SD_UPD_HASH;
    }
    if (sd_file_signer(path, &who, &err) != 0) {
        sd_log("update: Windows does not accept the signature of %s (0x%08lx)", path, err);
        return SD_UPD_SIGNATURE;
    }
    if (!sd_same_signer(&who, own)) {
        sd_log("update: %s is signed by \"%s\" (%s), not by the publisher of this program", path, who.org, who.serial);
        return SD_UPD_PUBLISHER;
    }
    if (sd_file_version(path, inside, orig, sizeof orig) != 0 || sd_version_cmp(inside, offered) != 0
        || _stricmp(orig, want_orig) != 0) {
        sd_log("update: %s says it is \"%s\" %u.%u.%u.%u, offered as %s %s", path, orig,
               inside[0], inside[1], inside[2], inside[3], want_orig, o->version);
        return SD_UPD_VERSION;
    }
    return SD_UPD_OK;
}

int update_check_installer(const char* path, const SdOffer* o, const SdSigner* own, const char* my_version) {
    unsigned offered[4], mine[4];
    int why = check_signed_file(path, o, own, "sheepdog-setup.exe");
    if (why != SD_UPD_OK) return why;
    sd_version_parse(o->version, offered);
    if (!sd_version_parse(my_version, mine) || sd_version_cmp(offered, mine) <= 0) return SD_UPD_NOT_NEWER;
    return SD_UPD_OK;
}

static int write_new_file(const char* path, const void* data, DWORD len) {
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wrote = 0;
    int ok;
    if (f == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(f, data, len, &wrote, NULL) && wrote == len && FlushFileBuffers(f);
    CloseHandle(f);
    if (!ok) DeleteFileA(path);
    return ok;
}

/* SD_UPD_OK: the rules of the pack are now the file out_rules_path (the file
 * that was there is out_rules_path + ".bak"). Anything else: nothing changed. */
int update_check_rules(const char* pack, const SdOffer* o, const SdSigner* own, const char* my_rules_version,
                       const char* out_rules_path) {
    unsigned offered[4], mine[4];
    char tmp[MAX_PATH + 8], bak[MAX_PATH + 8];
    HMODULE mod;
    HRSRC res;
    HGLOBAL g;
    const void* data;
    DWORD len;
    SdRuleSet* trial;
    int why = check_signed_file(pack, o, own, "sheepdog-rules.dll"), n;
    if (why != SD_UPD_OK) return why;
    sd_version_parse(o->version, offered);
    /* rules that do not say their version are older than any pack */
    if (my_rules_version && my_rules_version[0] && sd_version_parse(my_rules_version, mine)
        && sd_version_cmp(offered, mine) <= 0) return SD_UPD_NOT_NEWER;

    if (snprintf(tmp, sizeof tmp, "%s.new", out_rules_path) >= (int)sizeof tmp) return SD_UPD_CONTENT;
    snprintf(bak, sizeof bak, "%s.bak", out_rules_path);

    /* as data only: nothing in the file is run */
    mod = LoadLibraryExA(pack, NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!mod) return SD_UPD_CONTENT;
    res = FindResourceA(mod, MAKEINTRESOURCEA(SD_UPD_RULES_RES_ID), (LPCSTR)RT_RCDATA);
    g = res ? LoadResource(mod, res) : NULL;
    data = g ? LockResource(g) : NULL;
    len = res ? SizeofResource(mod, res) : 0;
    why = SD_UPD_CONTENT;
    if (data && len > 0 && len <= SD_UPD_RULES_MAX && write_new_file(tmp, data, len)) why = SD_UPD_OK;
    FreeLibrary(mod);
    if (why != SD_UPD_OK) { sd_log("update: the rules pack %s holds no rules file", pack); return why; }

    /* a trial read: the same reader the monitoring uses */
    trial = (SdRuleSet*)malloc(sizeof *trial);
    if (!trial) { DeleteFileA(tmp); return SD_UPD_CONTENT; }
    n = rules_load(tmp, trial);
    if (n <= 0 || strcmp(trial->version, o->version) != 0) {
        sd_log("update: the rules in %s are not usable (%d rules, version \"%s\", offered %s)", pack, n,
               n >= 0 ? trial->version : "", o->version);
        free(trial);
        DeleteFileA(tmp);
        return SD_UPD_CONTENT;
    }
    free(trial);

    CopyFileA(out_rules_path, bak, FALSE);          /* the first install of rules has nothing to keep */
    if (!MoveFileExA(tmp, out_rules_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        sd_log("update: could not replace %s (err %lu)", out_rules_path, GetLastError());
        DeleteFileA(tmp);
        return SD_UPD_CONTENT;
    }
    sd_log("update: rules %s are in place (%d rules); the file before them is %s", o->version, n, bak);
    return SD_UPD_OK;
}

/* `sheepdog checkfile <file>`: what the checks above would say about a file,
 * for whoever is about to put it on the server. Reads only. 0 = this
 * installation would take it. */
int update_checkfile(const char* path) {
    char me[MAX_PATH], hex[65], orig[64], rv[32], rules[MAX_PATH + 32], *slash;
    unsigned v[4];
    unsigned long err = 0, err_own = 0;
    SdSigner who, own;
    SdOffer o;
    int signed_ok, own_ok, why, is_rules;

    if (sd_file_sha256(path, hex) != 0) { fprintf(stderr, "checkfile: cannot read %s\n", path); return 2; }
    printf("file       : %s\nsha256     : %s\n", path, hex);
    signed_ok = sd_file_signer(path, &who, &err) == 0;
    if (signed_ok) printf("signed by  : %s (%s, %s)\n", who.org, who.serial[0] ? who.serial : "no registration number", who.country);
    else           printf("signed by  : no signature Windows accepts (0x%08lx)\n", err);
    if (sd_file_version(path, v, orig, sizeof orig) != 0) { printf("version    : none in the file\n"); return 1; }
    printf("version    : %u.%u.%u.%u (%s)\n", v[0], v[1], v[2], v[3], orig);

    GetModuleFileNameA(NULL, me, sizeof me);
    own_ok = sd_file_signer(me, &own, &err_own) == 0;
    if (own_ok) printf("this program: %s, signed by %s (%s)\n", SD_VERSION, own.org, own.serial);
    else        printf("this program: %s, not signed (0x%08lx): it takes no updates\n", SD_VERSION, err_own);
    if (!signed_ok || !own_ok) { printf("verdict    : not taken\n"); return 1; }

    memset(&o, 0, sizeof o);
    sd_copy(o.sha256, sizeof o.sha256, hex);
    is_rules = _stricmp(orig, "sheepdog-rules.dll") == 0;
    if (v[3] || is_rules) snprintf(o.version, sizeof o.version, "%u.%u.%u.%u", v[0], v[1], v[2], v[3]);
    else                  snprintf(o.version, sizeof o.version, "%u.%u.%u", v[0], v[1], v[2]);
    if (is_rules) {
        /* against the rules installed beside this exe; nothing is written (the trial goes to the temp folder) */
        char tmp[MAX_PATH], out[MAX_PATH + 40];
        sd_copy(rules, sizeof rules, me);
        slash = strrchr(rules, '\\');
        if (slash) strcpy(slash + 1, "rules\\sheepdog.rules");
        rv[0] = 0;
        rules_peek_version(rules, rv, sizeof rv);
        printf("rules here : %s\n", rv[0] ? rv : "version not stated");
        GetTempPathA(sizeof tmp, tmp);
        snprintf(out, sizeof out, "%ssheepdog-checkfile-%lu.rules", tmp, GetCurrentProcessId());
        why = update_check_rules(path, &o, &own, rv, out);
        DeleteFileA(out);
        snprintf(tmp, sizeof tmp, "%s.bak", out);
        DeleteFileA(tmp);
    } else {
        why = update_check_installer(path, &o, &own, SD_VERSION);
    }
    printf("verdict    : %s\n", why == SD_UPD_OK ? "taken (signed by the same publisher, and newer)"
                                 : why == SD_UPD_NOT_NEWER ? "signed by the same publisher, but not newer than what is here"
                                 : sd_upd_word(why));
    return why == SD_UPD_OK ? 0 : 1;
}

#ifndef SD_UPDATE_TEST_ONLY_CHECKS
/* ------------------------------------------------------------------ the service's side */

static char      g_dir[MAX_PATH];       /* <data>\update; "" = updates are off in this process */
static SdSigner  g_own;
static int       g_own_known;           /* 1 = g_own is set; -1 = this build is not signed */
static char      g_err[24];             /* the word of the last failure; "" after a success */
/* what failed last and when, so the same file is not fetched again every minute */
static int       g_sweeps;              /* heartbeats at which what an installer left in g_dir is still looked for */
static char      g_bad_sha[2][65];
static long long g_bad_at[2];
enum { K_INSTALLER, K_RULES };

const char* update_error_word(void) { return g_err; }

static void set_err(int why) { sd_copy(g_err, sizeof g_err, sd_upd_word(why)); }

static int own_signer(void) {
    char me[MAX_PATH];
    unsigned long err = 0;
    if (g_own_known) return g_own_known;
    if (!GetModuleFileNameA(NULL, me, sizeof me)) return 0;
    if (sd_file_signer(me, &g_own, &err) == 0 && g_own.org[0] && g_own.serial[0]) {
        g_own_known = 1;
        sd_log("update: this program is signed by \"%s\" (%s); updates must be too", g_own.org, g_own.serial);
    } else if (err == (unsigned long)TRUST_E_NOSIGNATURE) {
        g_own_known = -1;
        sd_log("update: this build is not signed; it does not update itself");
    } else {
        /* e.g. no way to check revocation right now: look again at the next offer */
        sd_log("update: could not establish who signed this program (0x%08lx); will look again", err);
        return 0;
    }
    return g_own_known;
}

/* <update dir>\tried.txt: "<version> <sha256> <unix time> <runs>" - the
 * installer this service last started. It outlives the service on purpose:
 * the installer restarts the service, and the service must know afterwards
 * whether it is the new version (done) or still the old one (it failed). */
static void tried_path(char* out, int sz) { snprintf(out, sz, "%s\\tried.txt", g_dir); }

static int tried_read(char* version, char* sha, long long* at, int* runs) {
    char p[MAX_PATH + 16], line[200];
    FILE* f;
    int ok = 0;
    tried_path(p, sizeof p);
    f = fopen(p, "rb");
    if (!f) return 0;
    if (fgets(line, sizeof line, f)) ok = sscanf(line, "%31s %64s %lld %d", version, sha, at, runs) == 4;
    fclose(f);
    return ok;
}

static void tried_write(const char* version, const char* sha, int runs) {
    char p[MAX_PATH + 16];
    FILE* f;
    tried_path(p, sizeof p);
    f = fopen(p, "wb");
    if (!f) return;
    fprintf(f, "%s %s %lld %d\n", version, sha, sd_unix_now(), runs);
    fclose(f);
}

static void remove_matching(const char* pattern) {
    char find[MAX_PATH + 40], one[MAX_PATH + 300];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    snprintf(find, sizeof find, "%s\\%s", g_dir, pattern);
    h = FindFirstFileA(find, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        snprintf(one, sizeof one, "%s\\%s", g_dir, fd.cFileName);
        DeleteFileA(one);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

void update_start(void) {
    char version[32], sha[65], *slash;
    long long at = 0;
    int runs = 0;
    unsigned was[4], now[4];
    if (g_offline || g_dir[0]) return;
    sd_copy(g_dir, sizeof g_dir, g_spool_path);
    slash = strrchr(g_dir, '\\');
    if (!slash || (size_t)(slash - g_dir) + 8 >= sizeof g_dir) { g_dir[0] = 0; return; }
    strcpy(slash + 1, "update");
    CreateDirectoryA(g_dir, NULL);      /* inherits <data>: SYSTEM and administrators only */

    remove_matching("sheepdog-setup-*.exe");    /* whatever ran has run */
    remove_matching("sheepdog-rules-*.dll");
    g_sweeps = 3;       /* the installer that started this service is still finishing: its file is in use for a moment */
    if (tried_read(version, sha, &at, &runs) && sd_version_parse(version, was) && sd_version_parse(SD_VERSION, now)) {
        char p[MAX_PATH + 16];
        if (sd_version_cmp(now, was) >= 0) {
            sd_log("update: this is version %s now (the installer for %s was started %lld s ago)",
                   SD_VERSION, version, sd_unix_now() - at);
            tried_path(p, sizeof p);
            DeleteFileA(p);
        } else {
            sd_log("update: the installer for %s was started %d time(s) and this is still %s", version, runs, SD_VERSION);
            set_err(SD_UPD_INSTALL);
        }
    }
}

static int offer_from(const char* resp, const char* kv, const char* ks, const char* kz, SdOffer* o) {
    char size[24];
    memset(o, 0, sizeof *o);
    if (!sd_json_str(resp, kv, o->version, sizeof o->version) || !o->version[0]) return 0;
    if (!sd_json_str(resp, ks, o->sha256, sizeof o->sha256)) return 0;
    if (!sd_json_str(resp, kz, size, sizeof size)) return 0;
    o->size = strtoul(size, NULL, 10);
    return 1;
}

static int held_back(int kind, const SdOffer* o) {
    return strcmp(g_bad_sha[kind], o->sha256) == 0 && sd_unix_now() - g_bad_at[kind] < SD_UPD_RETRY_SECS;
}

static void failed(int kind, const SdOffer* o, int why) {
    sd_copy(g_bad_sha[kind], sizeof g_bad_sha[kind], o->sha256);
    g_bad_at[kind] = sd_unix_now();
    set_err(why);
}

static int fetch(const char* server, const char* key, const char* what, const SdOffer* o, unsigned long max,
                 const char* path) {
    char rel[120], url[700];
    long status = 0;
    if (o->size == 0 || o->size > max) { sd_log("update: an offer of %lu bytes is not taken", o->size); return 0; }
    snprintf(rel, sizeof rel, "/api/v1/update/%s?version=%s", what, o->version);
    sd_join_url(url, sizeof url, server, rel);
    if (http_download(url, key, path, o->size, &status) != 0) {
        sd_log("update: could not fetch %s %s (server %ld)", what, o->version, status);
        return 0;
    }
    return 1;
}

static void take_rules(const SdOffer* o, const char* server, const char* key) {
    char pack[MAX_PATH + 80];
    unsigned offered[4], mine[4];
    int why;
    if (!offer_ok(o, offered)) return;
    if (g_rules_version[0] && sd_version_parse(g_rules_version, mine) && sd_version_cmp(offered, mine) <= 0) return;
    if (held_back(K_RULES, o)) return;
    snprintf(pack, sizeof pack, "%s\\sheepdog-rules-%s.dll", g_dir, o->version);
    if (!fetch(server, key, "rules", o, SD_UPD_RULES_MAX, pack)) { failed(K_RULES, o, SD_UPD_DOWNLOAD); return; }
    why = update_check_rules(pack, o, &g_own, g_rules_version, g_rules_path);
    DeleteFileA(pack);
    if (why == SD_UPD_OK) {
        g_err[0] = 0;
        run_kernel_reload();
    } else if (why != SD_UPD_NOT_NEWER) {
        sd_log("update: rules %s were not taken (%s)", o->version, sd_upd_word(why));
        failed(K_RULES, o, why);
    }
}

/* 1 = the installer is running now: this service is about to be stopped and replaced */
static int take_installer(const SdOffer* o, const char* server, const char* key) {
    char path[MAX_PATH + 80], cmd[MAX_PATH + 100], version[32], sha[65];
    unsigned offered[4], mine[4];
    long long at = 0;
    int runs = 0, why;
    HANDLE hold;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;

    if (!offer_ok(o, offered) || !sd_version_parse(SD_VERSION, mine)) return 0;
    if (sd_version_cmp(offered, mine) <= 0) return 0;          /* nothing newer: the usual answer */
    if (held_back(K_INSTALLER, o)) return 0;
    if (tried_read(version, sha, &at, &runs) && strcmp(sha, o->sha256) == 0) {
        /* this very file was run and this is still the old version */
        if (runs >= SD_UPD_INSTALL_TRIES) { set_err(SD_UPD_INSTALL); return 0; }      /* until a different file is offered */
        if (sd_unix_now() - at < (long long)SD_UPD_RETRY_SECS * runs) return 0;
    } else {
        runs = 0;
    }

    snprintf(path, sizeof path, "%s\\sheepdog-setup-%s.exe", g_dir, o->version);
    if (!fetch(server, key, "installer", o, SD_UPD_INSTALLER_MAX, path)) { failed(K_INSTALLER, o, SD_UPD_DOWNLOAD); return 0; }

    /* from the check to the start nobody can write to the file or swap it */
    hold = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hold == INVALID_HANDLE_VALUE) { DeleteFileA(path); failed(K_INSTALLER, o, SD_UPD_DOWNLOAD); return 0; }
    why = update_check_installer(path, o, &g_own, SD_VERSION);
    if (why != SD_UPD_OK) {
        CloseHandle(hold);
        DeleteFileA(path);
        sd_log("update: the installer %s was not taken (%s)", o->version, sd_upd_word(why));
        if (why != SD_UPD_NOT_NEWER) failed(K_INSTALLER, o, why);
        return 0;
    }

    tried_write(o->version, o->sha256, runs + 1);
    snprintf(cmd, sizeof cmd, "\"%s\" --quiet", path);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    sd_log("update: starting the installer for %s (this is %s); it stops this service and starts the new one",
           o->version, SD_VERSION);
    if (!CreateProcessA(path, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, g_dir, &si, &pi)) {
        sd_log("update: the installer did not start (err %lu)", GetLastError());
        CloseHandle(hold);
        failed(K_INSTALLER, o, SD_UPD_INSTALL);
        return 0;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hold);
    /* held back from here on: the next heartbeats arrive while the installer works */
    sd_copy(g_bad_sha[K_INSTALLER], sizeof g_bad_sha[K_INSTALLER], o->sha256);
    g_bad_at[K_INSTALLER] = sd_unix_now();
    return 1;
}

/* On the uploader's thread, after a heartbeat the server accepted. */
void update_on_heartbeat(const char* resp, const char* server, const char* key) {
    SdOffer rules, inst;
    int have_rules, have_inst;
    if (!g_dir[0]) return;                       /* not the service */
    if (g_sweeps > 0) { g_sweeps--; remove_matching("sheepdog-setup-*.exe"); }
    have_rules = offer_from(resp, "rules_version", "rules_sha256", "rules_size", &rules);
    have_inst = offer_from(resp, "upd_version", "upd_sha256", "upd_size", &inst);
    if (!have_rules && !have_inst) return;
    if (own_signer() <= 0) { if (g_own_known < 0) set_err(SD_UPD_UNSIGNED); return; }
    /* with the installer started, the rules wait for the new version: the
     * installer is about to write the rules folder itself */
    if (have_inst && take_installer(&inst, server, key)) return;
    if (have_rules) take_rules(&rules, server, key);
}
#endif

/* ---- as a part (modules.c): a newer installer or newer rules, when the server's answer offers them ---- */
const SdModule sd_mod_update = { "update", NULL, NULL, NULL, update_on_heartbeat };
