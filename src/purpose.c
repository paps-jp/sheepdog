/* purpose.c - what this PC is mainly used for: everyday work (1), development (2), IT administration (3).
 *
 * A PC where programs are written gives detections of the "Check" kind all day long. Said once
 * which of the three a PC is, the ordinary ones among them are not put before the person each
 * time. The management server does that for what it lists (server: app/purpose.py, where what it
 * changes and what it never changes is written down); here it is about the notification by the
 * clock (recent.c, popup_worth), and only for the "Check" kind:
 *   2: nothing is said about what a development app started
 *   3: what an administrator's tool did is said once for each rule, whatever started the tool
 * Everything is recorded, sent and listed as before, and an important detection is said as before.
 *
 * Who decides: the server holds the answer and says it with every heartbeat. The person at the PC
 * is asked once, on its page, and what is chosen there holds; an organization's administrators can
 * choose too, and theirs goes first ("purpose_held"): from then on the person at the PC can only
 * ask for another one ("purpose_wish"). A PC used without registering has no server
 * to hold it: it is kept here, in status.json.
 *
 * The request comes over the pipe of ask.c ("purpose <0..3>", 0 = "not now", which is an answer
 * too: it is not asked again). How it went is in status.json: purpose (what holds, "" = the server
 * has no such thing), purpose_ask ("1" = the person is to be asked), purpose_wish, purpose_at
 * (when it was last chosen here), purpose_bad ("1" = the server did not take it).
 *
 * Whether a development app is installed is looked at for the page alone, which then offers "2"
 * by name (purpose_dev_app). It is never switched by itself, and it is not sent anywhere. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>

#define PURPOSE_SETTLE_MS 5000      /* as in share.c: a heartbeat that was under way may still carry the old answer */

static SRWLOCK g_pu_lock = SRWLOCK_INIT;
static char g_pu_server[512], g_pu_key[256];
static volatile LONG g_pu_busy;
static ULONGLONG g_pu_told;

static int is_purpose(const char* v) { return v[0] >= '1' && v[0] <= '3' && !v[1]; }

/* what the server says, out of its answer: 1 = it knows of this at all */
static int purpose_read(const char* answer, char use[4], char wish[4], char ask[4], char held[4]) {
    if (!sd_json_str(answer, "purpose", use, 4) || !is_purpose(use)) { use[0] = wish[0] = ask[0] = held[0] = 0; return 0; }
    if (!sd_json_str(answer, "purpose_wish", wish, 4) || !is_purpose(wish)) wish[0] = 0;
    if (!sd_json_str(answer, "purpose_ask", ask, 4) || strcmp(ask, "1") != 0) ask[0] = 0;
    if (!sd_json_str(answer, "purpose_held", held, 4) || strcmp(held, "1") != 0) held[0] = 0;
    return 1;
}

static void purpose_tell(char use) {
    char server[512], key[256], url[600], body[24], at[32], resp[256], now[4], wish[4], ask[4], held[4];
    long status = 0;
    int ok;
    AcquireSRWLockShared(&g_pu_lock);
    sd_copy(server, sizeof server, g_pu_server);
    sd_copy(key, sizeof key, g_pu_key);
    ReleaseSRWLockShared(&g_pu_lock);
    sd_join_url(url, sizeof url, server, "/api/v1/purpose");
    snprintf(body, sizeof body, "{\"use\":\"%c\"}", use);
    resp[0] = 0;
    ok = server[0] && key[0] && http_post_json(url, key, body, &status, resp, sizeof resp) == 0 && status == 200
         && purpose_read(resp, now, wish, ask, held) && (use == '0' || now[0] == use || wish[0] == use);
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    if (ok) {
        AcquireSRWLockExclusive(&g_pu_lock);
        g_pu_told = GetTickCount64(); if (!g_pu_told) g_pu_told = 1;
        ReleaseSRWLockExclusive(&g_pu_lock);
        status_setv("purpose", now, "purpose_wish", wish, "purpose_ask", ask, "purpose_held", held, "purpose_at", at, "purpose_bad", "", NULL);
        sd_log("purpose: the server took what was chosen on this PC's page (%c; %s holds)", use, now);
    } else {
        status_setv("purpose_at", at, "purpose_bad", "1", NULL);
        sd_log("purpose: the server did not take what was chosen on this PC's page (%ld)", status);
    }
}

static DWORD WINAPI purpose_thread(LPVOID arg) {
    purpose_tell((char)(INT_PTR)arg);
    InterlockedExchange(&g_pu_busy, 0);
    return 0;
}

/* "purpose <0..3>": 0 = done, or on its way (the page waits for purpose_at) */
static int purpose_asked(const SdAsk* a, char* why, int cap) {
    char local[8], have[8], at[32];
    int known;
    HANDLE t;
    if (strcmp(a->what, "0") != 0 && !is_purpose(a->what)) { snprintf(why, cap, "purpose: bad request"); return -1; }
    status_get("local", local, sizeof local);
    status_get("purpose", have, sizeof have);
    if (strcmp(local, "1") == 0) {              /* used without registering: this PC holds it itself */
        snprintf(at, sizeof at, "%lld", sd_unix_now());
        status_setv("purpose", a->what[0] != '0' ? a->what : have[0] ? have : "1", "purpose_wish", "", "purpose_ask", "",
                    "purpose_at", at, "purpose_bad", "", NULL);
        snprintf(why, cap, "purpose: done");
        return 0;
    }
    AcquireSRWLockShared(&g_pu_lock);
    known = g_pu_server[0] && g_pu_key[0];
    ReleaseSRWLockShared(&g_pu_lock);
    if (!have[0] || !known) { snprintf(why, cap, "purpose: not now"); return -1; }
    if (InterlockedCompareExchange(&g_pu_busy, 1, 0) != 0) { snprintf(why, cap, "purpose: busy"); return -1; }
    t = CreateThread(NULL, 0, purpose_thread, (LPVOID)(INT_PTR)a->what[0], 0, NULL);
    if (!t) { InterlockedExchange(&g_pu_busy, 0); snprintf(why, cap, "purpose: not now"); return -1; }
    CloseHandle(t);
    snprintf(why, cap, "purpose: asked");
    return 0;
}

static void purpose_on_heartbeat(const char* answer, const char* server, const char* key) {
    char use[4], wish[4], ask[4], held[4], u0[8], w0[8], a0[8], h0[8];
    ULONGLONG told;
    if (!answer) return;
    AcquireSRWLockExclusive(&g_pu_lock);
    sd_copy(g_pu_server, sizeof g_pu_server, server ? server : "");
    sd_copy(g_pu_key, sizeof g_pu_key, key ? key : "");
    told = g_pu_told;
    ReleaseSRWLockExclusive(&g_pu_lock);
    if (InterlockedCompareExchange(&g_pu_busy, 0, 0) != 0 || (told && GetTickCount64() - told < PURPOSE_SETTLE_MS)) return;
    purpose_read(answer, use, wish, ask, held);
    status_get("purpose", u0, sizeof u0);
    status_get("purpose_wish", w0, sizeof w0);
    status_get("purpose_ask", a0, sizeof a0);
    status_get("purpose_held", h0, sizeof h0);
    if (strcmp(use, u0) != 0 || strcmp(wish, w0) != 0 || strcmp(ask, a0) != 0 || strcmp(held, h0) != 0)
        status_setv("purpose", use, "purpose_wish", wish, "purpose_ask", ask, "purpose_held", held, NULL);
}

/* the page is to ask, and this person is the one who answers */
int purpose_to_ask(const SdClientState* st) {
    if (st->kind != SD_ST_OK && st->kind != SD_ST_ATTENTION) return 0;
    if (st->local) return st->purpose == 0;
    return st->purpose != 0 && !st->purpose_held && st->purpose_ask && st->server[0] && !st->auth_rejected;
}

/* ---- what a detection has to do with it ---- */

static int begins(const char* s, const char* with) { return s && _strnicmp(s, with, strlen(with)) == 0; }

/* a development app, by its file name and how its signer's name begins (server: app/purpose.py, DEV_APPS) */
static const struct { const char* name; const char* signer; } DEV_APPS[] = {
    { "code.exe", "microsoft corporation" }, { "code - insiders.exe", "microsoft corporation" }, { "devenv.exe", "microsoft corporation" },
    { "claude.exe", "anthropic" }, { "cursor.exe", "anysphere" }, { "windsurf.exe", "exafunction" },
    { "idea64.exe", "jetbrains" }, { "pycharm64.exe", "jetbrains" }, { "webstorm64.exe", "jetbrains" }, { "phpstorm64.exe", "jetbrains" },
    { "rider64.exe", "jetbrains" }, { "clion64.exe", "jetbrains" }, { "goland64.exe", "jetbrains" }, { "rubymine64.exe", "jetbrains" },
    { "studio64.exe", "google" }, { "githubdesktop.exe", "github" },
};
static const char* const ADMIN_TOOLS[] = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "net.exe", "net1.exe", "sc.exe", "schtasks.exe", "wmic.exe", "reg.exe",
    "netsh.exe", "mmc.exe", "nltest.exe", "whoami.exe", "systeminfo.exe", "tasklist.exe", "quser.exe", "psexec.exe", "psexec64.exe",
};
static const char* const SHELLS[] = { "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "wsl.exe", "conhost.exe" };
/* words of a command that is spoken of whatever the PC is used for. The server looks closer (it
 * unpacks the command); this is only about the notification */
static const char* const MATTERS[] = {
    "lsass", "mimikatz", "sekurlsa", "comsvcs", "procdump", "ntds.dit", "reg save", "reg.exe save", "vaultcmd", "dpapi",
    "schtasks", "scheduledtask", "currentversion\\run", "new-service", "sc create", "sc.exe create", "\\startup\\", "eventconsumer",
    "mppreference", "amsi", "advfirewall", "wevtutil", "clear-eventlog", "vssadmin", "wbadmin", "bcdedit", "shadowcopy", "cipher /w", "format-volume",
    "invoke-command", "pssession", "psexec", "/node", "admin$", "c$",
    "downloadstring", "downloadfile", "invoke-expression", "iex",
};

static int one_of(const char* name, const char* const* list, int n) {
    int i;
    for (i = 0; i < n; i++) if (_stricmp(name, list[i]) == 0) return 1;
    return 0;
}
static int is_dev_app(const char* name, const char* signer) {
    int i;
    for (i = 0; i < (int)(sizeof DEV_APPS / sizeof DEV_APPS[0]); i++)
        if (_stricmp(name, DEV_APPS[i].name) == 0) return begins(signer, DEV_APPS[i].signer);
    return 0;
}
static int has_word(const char* text, const char* word) {
    size_t n = strlen(word);
    for (; text && *text; text++) if (_strnicmp(text, word, n) == 0) return 1;
    return 0;
}

/* "" | "d" (a development app did it or started it) | "a" (a tool of an administrator did it) | "da".
 * By the names and the signers who.c put on the detection; shells in between are stepped over. */
void purpose_mark(const SdEvent* e, char out[4]) {
    static const char* const IMG[] = { "ParentImage", "ParentImage2", "ParentImage3" };
    static const char* const SIG[] = { "ParentSigner", "ParentSigner2", "ParentSigner3" };
    const char* image = sd_event_get(e, "Image");
    const char* signer = sd_event_get(e, "Signer");
    const char* cmd = sd_event_get(e, "CommandLine");
    const char* spoofed = sd_event_get(e, "ParentSpoofed");
    char name[128];
    int i, dev, n = 0;
    out[0] = 0;
    if (!image) return;
    for (i = 0; i < (int)(sizeof MATTERS / sizeof MATTERS[0]); i++) if (has_word(cmd, MATTERS[i])) return;
    sd_base_name(image, name, sizeof name);
    dev = is_dev_app(name, signer);
    for (i = 0; !dev && i < 3 && !(spoofed && _stricmp(spoofed, "true") == 0); i++) {
        char up[128];
        const char* pi = sd_event_get(e, IMG[i]);
        const char* ps = sd_event_get(e, SIG[i]);
        if (!pi || !pi[0] || !ps || !ps[0]) break;
        sd_base_name(pi, up, sizeof up);
        if (one_of(up, SHELLS, (int)(sizeof SHELLS / sizeof SHELLS[0]))) continue;
        dev = is_dev_app(up, ps);
        break;
    }
    if (dev) out[n++] = 'd';
    if (signer && signer[0] && one_of(name, ADMIN_TOOLS, (int)(sizeof ADMIN_TOOLS / sizeof ADMIN_TOOLS[0]))) out[n++] = 'a';
    out[n] = 0;
}

/* ---- is there a development app on this PC? (the tray asks, as the person: only for the page) ---- */

static int there(const char* var, const char* rest) {
    char p[MAX_PATH];
    DWORD n = GetEnvironmentVariableA(var, p, sizeof p);
    if (!n || n + strlen(rest) + 1 > sizeof p) return 0;
    strcat(p, rest);
    return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES;
}

const char* purpose_dev_app(void) {
    static const struct { const char* name; const char* var; const char* rest; } LOOK[] = {
        { "Claude Code", "USERPROFILE", "\\.local\\bin\\claude.exe" }, { "Claude Code", "APPDATA", "\\npm\\claude.cmd" },
        { "Visual Studio Code", "LOCALAPPDATA", "\\Programs\\Microsoft VS Code\\Code.exe" },
        { "Visual Studio Code", "ProgramFiles", "\\Microsoft VS Code\\Code.exe" },
        { "Cursor", "LOCALAPPDATA", "\\Programs\\cursor\\Cursor.exe" },
        { "Visual Studio", "ProgramFiles", "\\Microsoft Visual Studio\\2022" },
        { "Git", "ProgramFiles", "\\Git\\cmd\\git.exe" }, { "Git", "LOCALAPPDATA", "\\Programs\\Git\\cmd\\git.exe" },
    };
    static const char* found = "";
    static ULONGLONG at;
    ULONGLONG now = GetTickCount64();
    int i;
    if (at && now - at < 600000) return found;
    at = now ? now : 1;
    found = "";
    for (i = 0; i < (int)(sizeof LOOK / sizeof LOOK[0]); i++) if (there(LOOK[i].var, LOOK[i].rest)) { found = LOOK[i].name; break; }
    return found;
}

static const SdAskVerb PURPOSE_ASKS[] = {
    { "purpose", SD_ASK_DO, purpose_asked },
    { NULL, 0, NULL }
};
const SdModule sd_mod_purpose = { "purpose", NULL, NULL, NULL, purpose_on_heartbeat, NULL, PURPOSE_ASKS };
