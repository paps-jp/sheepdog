/* share.c - whether sheepdog support may look at what was found on this PC ("Help improve detection").
 *
 * The management server holds the answer, one for the whole organization, and says it with every
 * heartbeat: "share" = "1" (yes), "0" (no), "ask" (one person's own PC, and that person has not
 * been asked yet). A server without this says nothing, and the page then shows nothing of it.
 *
 * Who decides: in an organization its administrators, on the admin page; the PC only shows what
 * they chose. One person's own PC has nobody else: there the page asks, right after the
 * installation (tray.c opens it), and the choice can be changed on it. The request comes over the
 * pipe of ask.c ("share 1" / "share 0"), like the page's other buttons: any program of the person
 * could send it too, and gets no more by it than the person has. The server refuses it for an
 * organization's PC, whatever this PC believes.
 *
 * Nothing is sent from here but the choice itself. How it went is in status.json for the page:
 * share (what holds), share_at (when it was last asked for here), share_bad ("1" = not done). */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>

#define SHARE_SETTLE_MS 5000        /* a heartbeat that was under way when the choice was told may still carry the old answer */

static SRWLOCK g_sh_lock = SRWLOCK_INIT;
static char g_sh_server[512], g_sh_key[256];      /* as the last heartbeat used them */
static volatile LONG g_sh_busy;                   /* a choice is on its way to the server */
static ULONGLONG g_sh_told;                       /* when the last one arrived there, 0 = none */

/* tell the server: 1 = it holds now what was asked for. The result is in status.json either way. */
static int share_tell(int use) {
    char server[512], key[256], url[600], at[32], resp[256], now[8];
    long status = 0;
    int ok;
    AcquireSRWLockShared(&g_sh_lock);
    sd_copy(server, sizeof server, g_sh_server);
    sd_copy(key, sizeof key, g_sh_key);
    ReleaseSRWLockShared(&g_sh_lock);
    sd_join_url(url, sizeof url, server, "/api/v1/share");
    resp[0] = 0; now[0] = 0;
    ok = server[0] && key[0]
         && http_post_json(url, key, use ? "{\"use\":\"1\"}" : "{\"use\":\"0\"}", &status, resp, sizeof resp) == 0 && status == 200
         && sd_json_str(resp, "share", now, sizeof now) && strcmp(now, use ? "1" : "0") == 0;
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    if (ok) {
        AcquireSRWLockExclusive(&g_sh_lock);
        g_sh_told = GetTickCount64(); if (!g_sh_told) g_sh_told = 1;
        ReleaseSRWLockExclusive(&g_sh_lock);
        status_setv("share", now, "share_at", at, "share_bad", "", NULL);
        sd_log("share: the server holds the choice made on this PC's page (%s)", now);
    } else {
        status_setv("share_at", at, "share_bad", "1", NULL);
        sd_log("share: the server did not take the choice made on this PC's page (%ld)", status);
    }
    return ok;
}

static DWORD WINAPI share_thread(LPVOID arg) {
    share_tell(arg != NULL);
    InterlockedExchange(&g_sh_busy, 0);
    return 0;
}
#ifndef SD_SHARE_START
static int share_start(int use) {
    HANDLE t = CreateThread(NULL, 0, share_thread, use ? (LPVOID)1 : NULL, 0, NULL);
    if (!t) return 0;
    CloseHandle(t);
    return 1;
}
#define SD_SHARE_START share_start
#endif

/* "share <0|1>": 0 = it is on its way (the page waits for share_at) */
static int share_ask(const SdAsk* a, char* why, int cap) {
    char solo[8], have[8];
    int known;
    if (strcmp(a->what, "0") != 0 && strcmp(a->what, "1") != 0) { snprintf(why, cap, "share: bad request"); return -1; }
    status_get("solo", solo, sizeof solo);
    status_get("share", have, sizeof have);
    if (strcmp(solo, "1") != 0) { snprintf(why, cap, "share: decided on the admin page"); return -1; }
    AcquireSRWLockShared(&g_sh_lock);
    known = g_sh_server[0] && g_sh_key[0];
    ReleaseSRWLockShared(&g_sh_lock);
    if (!have[0] || !known) { snprintf(why, cap, "share: not now"); return -1; }
    if (InterlockedCompareExchange(&g_sh_busy, 1, 0) != 0) { snprintf(why, cap, "share: busy"); return -1; }
    if (!SD_SHARE_START(a->what[0] == '1')) { InterlockedExchange(&g_sh_busy, 0); snprintf(why, cap, "share: not now"); return -1; }
    snprintf(why, cap, "share: asked");
    return 0;
}

static void share_on_heartbeat(const char* answer, const char* server, const char* key) {
    char v[8] = "", had[8];
    ULONGLONG told;
    if (!answer) return;
    AcquireSRWLockExclusive(&g_sh_lock);
    sd_copy(g_sh_server, sizeof g_sh_server, server ? server : "");
    sd_copy(g_sh_key, sizeof g_sh_key, key ? key : "");
    told = g_sh_told;
    ReleaseSRWLockExclusive(&g_sh_lock);
    if (InterlockedCompareExchange(&g_sh_busy, 0, 0) != 0 || (told && GetTickCount64() - told < SHARE_SETTLE_MS)) return;
    if (!sd_json_str(answer, "share", v, sizeof v) || (strcmp(v, "0") != 0 && strcmp(v, "1") != 0 && strcmp(v, "ask") != 0)) v[0] = 0;
    status_get("share", had, sizeof had);
    if (strcmp(v, had) != 0) status_setv("share", v, NULL);
}

/* the page is to ask, and this person is the one who answers */
int share_to_ask(const SdClientState* st) {
    return st->solo && st->share == SD_SHARE_ASK && st->server[0] && !st->auth_rejected
           && (st->kind == SD_ST_OK || st->kind == SD_ST_ATTENTION);
}

static const SdAskVerb SHARE_ASKS[] = {
    { "share", SD_ASK_DO, share_ask },
    { NULL, 0, NULL }
};
const SdModule sd_mod_share = { "share", NULL, NULL, NULL, share_on_heartbeat, NULL, SHARE_ASKS };
