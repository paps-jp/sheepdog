/* Local, login-free status page served on 127.0.0.1 only (loopback = the trust
 * boundary). Hosted by the tray (user session).
 *
 * The page itself is four files kept apart from this one - ui\index.html, ui\app.css,
 * ui\view.js (what the page says) and ui\app.js (putting it on the screen) - built into
 * the exe as resources (src\sheepdog.rc). To change the page, edit those and look at them
 * with tools\ui_preview.py: no C build is needed for that. This file only
 *
 *   GET  /  /app.css  /view.js  /app.js  /lang.js  /favicon.ico    hands those files out
 *   GET  /api/state   says how this PC is, as JSON: the state, the contact, the detections
 *                     (recent.c), the counts and the log (live.c), the PC's own protection
 *                     (posture.c)
 *   GET  /api/live    every two seconds: the counts and the log, and a signature of all the
 *                     rest, so the page knows when to ask for /api/state again
 *   GET  /api/net     while that part of the page is open: the devices on the PC's network
 *   GET  /api/apps    while that part of the page is open: the programs that are running, who
 *                     made each and when it was first seen (apps.c)
 *   GET  /api/icon/k  the picture Windows shows for a file the page was just told about (a
 *                     program that is running, the program of a detection), by the key that
 *                     came with its name - never by a place (fileicon.c)
 *   POST /api/do/...  the buttons at a program: "do not let it start", "put it away" and their
 *                     undoing - asked of the monitoring process, which decides (ask.c)
 *   POST /api/lang/.. the language the person picked on the page: the icon's menu and its
 *                     notifications are said in it too (src\lang.c)
 *   POST /t  /d       starts the test detection / asks for diagnostic information
 *   POST /a           one person's own PC: asks the server to mark what was found as dealt with
 *   POST /r           a PC whose registration is missing or refused: opens the setup window,
 *                     where the new code is typed (Windows asks for an administrator first)
 *
 * Every number and every line is what the monitoring process really saw. The state comes
 * from status_client_state(), the same source as the tray icon.
 *
 * Nothing that comes from outside (names of programs, paths, the contact's message) is put
 * into markup here: it leaves as a JSON string (bjson), and the page sets it as text. The
 * policy sent with every answer allows scripts and styles from this address only - none
 * written into the page - so a name with markup in it stays a name. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "ws2_32.lib")

#define SD_LOCAL_PORT  27604     /* the page's address; when another session's tray (or anything else) has it, */
#define SD_LOCAL_PORTS 10        /* ...the next free one of this many: each person at the PC gets a page of their own */
#define SD_LIVE_JSON_MAX  (256 * 1024)        /* the counts and every line of the log, each name escaped at its longest */
#define SD_STATE_JSON_MAX (3 * 1024 * 1024)   /* ...and a full history of the longest paths, the same way */
#define SD_CHECK_STALE (5 * 60)               /* the self-check is done every minute */
#define SD_MINE_JSON_MAX  (384 * 1024)        /* what the monitoring process answers to "list" (ask.c) */
#define SD_APPS_JSON_MAX  (2 * 1024 * 1024)   /* every row of the list of programs, each text escaped at its longest */
#define SD_APP_JSON_ROW   (6 * (SD_APP_PATHSZ + SD_APP_NAMESZ + SD_APP_ORGSZ) + 300)
#define SD_NET_JSON_ROW 2200       /* the longest a device's row can be (its five texts, 333 bytes together, each byte up to six as JSON) */
#define SD_NET_JSON_MAX (SD_NETDEV_MAX * SD_NET_JSON_ROW + 512)

/* the page's files inside the exe (src\sheepdog.rc) */
#define SD_UI_INDEX 201
#define SD_UI_CSS   202
#define SD_UI_VIEW  203
#define SD_UI_APP   204
#define SD_UI_ICON  207
#define SD_UI_LANG  206       /* (205 is the list of who makes which network device) */

static volatile LONG g_stop;
static HANDLE        g_thread;
static SOCKET        g_listen = INVALID_SOCKET;
static int           g_port = SD_LOCAL_PORT;     /* the one this tray answers on */

/* --- a piece of JSON being written --- */
typedef struct { char* b; int cap; int len; int full; } Buf;
static void bputs(Buf* x, const char* s) {
    while (*s && x->len < x->cap - 1) x->b[x->len++] = *s++;
    if (*s) x->full = 1;                    /* cut short: not something to send */
    x->b[x->len] = 0;
}
static void bfmt(Buf* x, const char* fmt, ...) {
    char t[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(t, sizeof t, fmt, ap);
    va_end(ap);
    t[sizeof t - 1] = 0;
    bputs(x, t);
}
/* How many bytes follow the first one of a UTF-8 character, when they are all there and the
 * character is one that may be written (no overlong forms, no surrogates); -1 otherwise. */
static int utf8_more(const unsigned char* p) {
    unsigned c = p[0];
    int n = c < 0x80 ? 0 : (c >= 0xC2 && c <= 0xDF) ? 1 : (c >= 0xE0 && c <= 0xEF) ? 2 : (c >= 0xF0 && c <= 0xF4) ? 3 : -1;
    int i;
    for (i = 1; i <= n; i++) if ((p[i] & 0xC0) != 0x80) return -1;      /* also stops at the end of the string */
    if ((c == 0xE0 && p[1] < 0xA0) || (c == 0xED && p[1] > 0x9F) || (c == 0xF0 && p[1] < 0x90) || (c == 0xF4 && p[1] > 0x8F)) return -1;
    return n;
}
/* A string as JSON, quotes included. Whatever the bytes are, what comes out is one valid JSON
 * string: quotes, backslashes and control characters are escaped, bytes that are not UTF-8
 * become U+FFFD, and < > & are written as \u00XX so the text can never be read as markup. */
static void bjson(Buf* x, const char* s) {
    const unsigned char* p = (const unsigned char*)(s ? s : "");
    bputs(x, "\"");
    while (*p) {
        int n = utf8_more(p);
        if (n < 0) { bputs(x, "\\ufffd"); p++; continue; }
        if (n == 0) {
            unsigned c = *p++;
            if (c == '"') bputs(x, "\\\"");
            else if (c == '\\') bputs(x, "\\\\");
            else if (c < 0x20 || c == 0x7f || c == '<' || c == '>' || c == '&') bfmt(x, "\\u%04x", c);
            else { char one[2]; one[0] = (char)c; one[1] = 0; bputs(x, one); }
            continue;
        }
        if (x->len + n + 1 < x->cap - 1) { memcpy(x->b + x->len, p, (size_t)n + 1); x->len += n + 1; x->b[x->len] = 0; }
        else x->full = 1;                   /* a character is written whole or not at all */
        p += n + 1;
    }
    bputs(x, "\"");
}
static const char* const USE_WORD[4] = { "", "1", "2", "3" };         /* SdClientState.purpose, as the page has it */
static void bkey(Buf* x, const char* key, const char* value) {       /* ,"key":"value" */
    bfmt(x, ",\"%s\":", key);
    bjson(x, value);
}

typedef struct {
    const SdClientState* st;
    const SdLive*   lv;         /* NULL = no counts (an older service, or it is not running) */
    const SdRecent* rc;         /* the newest detections, newest first */
    int             nrc;
    long long       now;
    const char*     host;
    long long       rules_at;   /* when the rules file was last changed, 0 = not known */
    const char*     rules_ver;  /* the issue the rules file says it is ("2026.12.26.1"); NULL or "" = not stated */
    const SdPosture* po;        /* what Windows itself does to protect the PC; NULL = not looked at yet */
} PageIn;

/* whole days since the server last answered; 0 = recently, or never yet */
static int server_quiet_days(const SdClientState* st, long long now) {
    long long d;
    if (!st->server[0] || st->server_ok <= 0) return 0;
    d = (now - st->server_ok) / 86400;
    return d > 0 ? (int)(d > 999 ? 999 : d) : 0;
}

/* the server answered a heartbeat in the last few minutes and takes this PC's key */
static int server_connected(const SdClientState* st, long long now) {
    return st->server[0] && !st->auth_rejected && st->server_ok > 0 && now - st->server_ok <= 300;
}

/* the self-check of the monitoring process, as the page says it: 0 = none yet, 1 = fine,
 * 2 = it did not see what it should have, 3 = it has not been done for a while */
static int check_state(const SdClientState* st, long long now) {
    if (st->check_at <= 0) return 0;
    if (st->check_bad) return 2;
    return now - st->check_at > SD_CHECK_STALE ? 3 : 1;
}

/* nobody is counting when it is stopped: old numbers and old answers would say otherwise */
static const SdLive* live_of(const PageIn* in)       { return in->st->kind == SD_ST_STOPPED ? NULL : in->lv; }
static const SdPosture* posture_of(const PageIn* in) { return in->st->kind == SD_ST_STOPPED ? NULL : in->po; }

/* the server called the rules this PC has the newest, not longer than a day ago */
static int rules_now(const PageIn* in) {
    const SdClientState* st = in->st;
    return st->rules_ok[0] && in->rules_ver && strcmp(st->rules_ok, in->rules_ver) == 0
           && in->now - st->server_ok >= -300 && in->now - st->server_ok < 24 * 60 * 60;
}

/* Short token that changes whenever anything but the counts and the log would look different:
 * the page asks for the whole state again when it does. A number, not the text it is made
 * from (which names the contact). */
static void state_sig(const PageIn* in, char* out, int outsz) {
    const SdClientState* st = in->st;
    const SdPosture* pp = posture_of(in);
    char po[64] = "-", t[1400];
    unsigned long long h = 1469598103934665603ULL;      /* FNV-1a */
    const unsigned char* p;
    if (pp)         /* what the part about the PC's own protection says (not when it was looked at) */
        snprintf(po, sizeof po, "%d.%d.%d.%d.%d.%d%d%d%d%d", pp->av, pp->fw, pp->wu_days, pp->reboot, pp->enc,
                 pp->rdp, pp->smb1, pp->uac_off, pp->autologon, pp->wdigest);
    /* SD_VERSION: after an update the new tray answers with another signature */
    snprintf(t, sizeof t, SD_VERSION "|%d.%lld.%d|%d.%d.%d.%lld.%d|%d%d|%d%d%d%d%d%d%d%d%d|%d%d%s|%s|%d.%lld|%lld.%lld.%d|%s|%s|%s|%s|%s", st->share, st->share_at, st->share_bad != 0,
             st->purpose, (st->purpose_ask != 0) + 2 * (st->purpose_held != 0), st->purpose_wish, st->purpose_at, st->purpose_bad != 0, st->local != 0, rules_now(in), (int)st->kind, status_delivering(st), st->auth_rejected,
             st->open_known != 0, st->solo != 0, st->ai_invite != 0,
             server_quiet_days(st, in->now) > 0, server_connected(st, in->now), live_of(in) != NULL,
             check_state(st, in->now), st->drv_dropped > 0, st->drv_ver, po,
             in->nrc, in->nrc ? in->rc[0].t : 0LL,
             st->notice_at, st->diag_at + st->dealt_at, st->diag_failed + 2 * (st->dealt_n < 0),     /* a new message from the contact; how the sending (and "all dealt with") went */
             st->sensor, st->contact_name, st->contact_phone,
             in->rules_ver ? in->rules_ver : "",          /* new rules arrived: an open page shows their issue */
             st->notice);
    t[sizeof t - 1] = 0;
    for (p = (const unsigned char*)t; *p; p++) { h ^= *p; h *= 1099511628211ULL; }
    {   /* what became of the detections at the console: a line that was settled there looks different */
        int i;
        for (i = 0; i < in->nrc; i++) {
            h ^= (unsigned char)in->rc[i].res; h *= 1099511628211ULL;
            h ^= (unsigned long long)in->rc[i].judged; h *= 1099511628211ULL;
        }
    }
    snprintf(out, outsz, "%016llx", h);
}

/* the issue of the rules as the page may print it: digits and dots only ("2026.12.26.1"), or "" */
static const char* rules_ver_text(const PageIn* in) {
    const char* p = in->rules_ver;
    int n = 0;
    if (!p || !p[0]) return "";
    for (; p[n]; n++) if (n >= 31 || !((p[n] >= '0' && p[n] <= '9') || p[n] == '.')) return "";
    return in->rules_ver;
}

/* ---- the state as JSON ---- */

static const char* kind_name(SdClientKind k) {
    switch (k) {
        case SD_ST_OK:           return "ok";
        case SD_ST_ATTENTION:    return "attention";
        case SD_ST_ISOLATED:     return "isolated";
        case SD_ST_NOT_ENROLLED: return "not_enrolled";
        default:                 return "stopped";
    }
}

static int is_test(const SdRecent* r) { return strcmp(r->id, SD_TEST_RULE_ID) == 0; }

/* ---- the pictures of the files the page names (/api/icon/<key>) ----
 * The page cannot ask for the picture of any file it likes: only of one this process has just
 * named to it (a program that is running, the program of a detection). Each such file gets a
 * key - a number made from its place - and the picture is asked for by that key.
 * One thread answers all requests, so these tables need no lock. */
#ifndef SD_ASK
#define SD_ASK sd_ask                  /* ask.c: the monitoring process; a test puts its own in */
#endif
#ifndef SD_FILE_ICON
#define SD_FILE_ICON sd_file_icon      /* fileicon.c; a test puts its own in */
#endif
#define SD_ICON_KNOWN  1024       /* files the page was told about, the oldest make room */
#define SD_ICON_KEPT   160        /* pictures kept ready (about 4 KB each) */
#define SD_ICON_KEEP_MS (10 * 60 * 1000)
typedef struct { unsigned long long key; char path[SD_APP_PATHSZ]; } IconKnown;
typedef struct { unsigned long long key; unsigned char* ico; int len; ULONGLONG at; } IconKept;
static IconKnown* g_icon_known;
static unsigned g_icon_next, g_icon_n;
static IconKept g_icon_kept[SD_ICON_KEPT];
static unsigned g_icon_kept_next;

static unsigned long long icon_key(const char* path) {
    unsigned long long h = 1469598103934665603ULL;      /* FNV-1a over the place, capitals folded */
    const unsigned char* p;
    for (p = (const unsigned char*)path; *p; p++) { h ^= (*p >= 'A' && *p <= 'Z') ? (unsigned char)(*p + 32) : *p; h *= 1099511628211ULL; }
    return h ? h : 1;
}

/* the page is being told about this file: remember it. Its key, or 0 = it has no picture */
static unsigned long long icon_tell(const char* path) {
    unsigned long long key;
    unsigned i;
    /* a whole place on a disk; anything else (a device on the network, nothing) has no picture */
    if (!path || !(((path[0] | 32) >= 'a' && (path[0] | 32) <= 'z') && path[1] == ':' && path[2] == '\\') || strlen(path) >= SD_APP_PATHSZ) return 0;
    if (!g_icon_known) g_icon_known = (IconKnown*)calloc(SD_ICON_KNOWN, sizeof(IconKnown));
    if (!g_icon_known) return 0;
    key = icon_key(path);
    for (i = 0; i < g_icon_n; i++) if (g_icon_known[i].key == key) break;
    if (i == g_icon_n) {
        i = g_icon_next;
        g_icon_next = (g_icon_next + 1) % SD_ICON_KNOWN;
        if (g_icon_n < SD_ICON_KNOWN) g_icon_n++;
        g_icon_known[i].key = key;
        sd_copy(g_icon_known[i].path, SD_APP_PATHSZ, path);
    }
    return key;
}

/* ...and write its key as ,"<name>":"<16 hex>" (nothing when it has no picture) */
static void bicon(Buf* b, const char* name, const char* path) {
    unsigned long long key = icon_tell(path);
    if (key) bfmt(b, ",\"%s\":\"%016llx\"", name, key);
}

/* The picture for "GET /api/icon/<16 hex> ". NULL = no such key, or no picture (not to free:
 * it is kept here). */
static const unsigned char* icon_answer(const char* req, int* len) {
    const char* p = req + 14;       /* after "GET /api/icon/" */
    unsigned long long key = 0;
    ULONGLONG tick = GetTickCount64();
    IconKept* k;
    unsigned i;
    *len = 0;
    for (i = 0; i < 16; i++) {
        char c = p[i];
        if (c >= '0' && c <= '9') key = key << 4 | (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') key = key << 4 | (unsigned)(c - 'a' + 10);
        else return NULL;
    }
    if (p[16] != ' ' || !key) return NULL;
    for (i = 0; i < SD_ICON_KEPT; i++) {
        k = &g_icon_kept[i];
        if (k->key == key && tick - k->at < SD_ICON_KEEP_MS) { *len = k->len; return k->ico; }
    }
    for (i = 0; i < g_icon_n; i++) if (g_icon_known[i].key == key) break;
    if (i == g_icon_n) return NULL;                     /* not a file the page was told about */
    k = &g_icon_kept[g_icon_kept_next];
    g_icon_kept_next = (g_icon_kept_next + 1) % SD_ICON_KEPT;
    free(k->ico);
    k->key = key; k->at = tick; k->len = 0;
    k->ico = SD_FILE_ICON(g_icon_known[i].path, &k->len);     /* NULL is kept too: not asked again for a while */
    *len = k->len;
    return k->ico;
}

/* ---- the pictures for the lines of the log ----
 * The log holds file names only (live.c). The place a picture is asked for by is looked up
 * among the programs that are running (apps.c) - the ones this person may see - by that name.
 * A name two different programs have gets no picture: the wrong one would say more than none.
 * The table is filled by the tray's page only (feed_pics_load, below); in the monitoring
 * process it stays empty, and what the console is told has no pictures in it. */
#ifndef SD_APPS_READ
#define SD_APPS_READ apps_read         /* apps.c; a test puts its own in */
#endif
#define SD_FEED_PICS_MS 10000           /* the running programs are read again this often, while the log is looked at */
typedef struct { char name[SD_LIVE_NAMESZ]; char path[SD_APP_PATHSZ]; int twice; } FeedPic;
static FeedPic* g_feed_pic;
static int g_feed_pic_n;
static ULONGLONG g_feed_pic_at;        /* when the running programs were last read; 0 = never */

/* the key of the picture for a line's program (who = its file name as the log has it), or 0 */
static unsigned long long feed_pic(const char* who) {
    int i;
    if (!who[0]) return 0;
    for (i = 0; i < g_feed_pic_n; i++)
        if (_stricmp(g_feed_pic[i].name, who) == 0) return g_feed_pic[i].twice ? 0 : icon_tell(g_feed_pic[i].path);
    return 0;
}

/* the counts and the log: {"seen","rules","started_at","last_at","g":[kinds],"m":[minutes, oldest first],"f":[lines, newest first]} */
static void json_live(Buf* b, const SdLive* lv, long long now) {
    const SdLiveItem* it;
    int i;
    bfmt(b, "{\"seen\":%llu,\"rules\":%u,\"started_at\":%lld,\"last_at\":%lld,\"g\":[", lv->seen, lv->rules, lv->started_at, lv->last_event_at);
    for (i = 0; i < SD_LG_COUNT; i++) bfmt(b, "%s%llu", i ? "," : "", lv->group[i]);
    bputs(b, "],\"m\":[");
    for (i = SD_LIVE_MINUTES - 1; i >= 0; i--) bfmt(b, "%u%s", sd_live_minute(lv, now, i), i ? "," : "");
    bputs(b, "],\"f\":[");
    for (i = 0; (it = sd_live_item(lv, i)) != NULL; i++) {
        char who[SD_LIVE_NAMESZ + 1], what[SD_LIVE_NAMESZ + 1];      /* the block is shared memory: do not trust it to end its names */
        unsigned long long pic;
        if (b->cap - b->len < 2 * 6 * SD_LIVE_NAMESZ + 240) break;   /* always room to close the list */
        memcpy(who, it->who, SD_LIVE_NAMESZ);   who[SD_LIVE_NAMESZ] = 0;
        memcpy(what, it->what, SD_LIVE_NAMESZ); what[SD_LIVE_NAMESZ] = 0;
        bfmt(b, "%s{\"t\":%lld,\"g\":%d,\"h\":%d,\"n\":%u,\"who\":", i ? "," : "", it->t,
             it->group < SD_LG_COUNT ? it->group : SD_LG_OTHER, it->hit != 0, it->count);
        bjson(b, who);
        bputs(b, ",\"what\":");
        bjson(b, what);
        if ((pic = feed_pic(who)) != 0) bfmt(b, ",\"ic\":\"%016llx\"", pic);
        bputs(b, "}");
    }
    bputs(b, "]}");
}

/* what /api/live answers: the time, the signature, the counts and the log - and every time the
 * page measures an age from (the last answer of the server, the last self-check). The signature
 * holds only whether those are recent, so an open page would otherwise keep the times it began
 * with while its clock goes on, and say "not connected" and "the check has stopped" five minutes
 * later of a PC where both are fine. The page takes all of them (ui/app.js; ui/test/files.test.js). */
static void build_live_json(Buf* b, const PageIn* in) {
    char sig[24];
    state_sig(in, sig, sizeof sig);
    bfmt(b, "{\"sig\":\"%s\",\"now\":%lld,\"server_ok\":%lld,\"check_at\":%lld,\"live\":", sig, in->now, in->st->server_ok, in->st->check_at);
    if (live_of(in)) json_live(b, live_of(in), in->now); else bputs(b, "null");
    bputs(b, "}");
}

/* what Windows itself does to protect the PC: {"at","av","fw","wu_days","enc","on":{point: 0|1}}, or null */
static void json_posture(Buf* b, const SdPosture* po) {
    static const char* const NAME[SD_PF_COUNT] = { "av", "fw", "wu", "reboot", "enc", "rdp", "smb1", "uac", "autologon", "wdigest" };
    unsigned char on[SD_PF_COUNT];
    int i;
    if (!po) { bputs(b, "null"); return; }
    posture_findings(po, on);           /* which points deserve a look is decided here, in one place */
    bfmt(b, "{\"at\":%lld,\"av\":%d,\"fw\":%d,\"wu_days\":%d,\"enc\":%d,\"on\":{", po->at, po->av, po->fw, po->wu_days, po->enc);
    for (i = 0; i < SD_PF_COUNT; i++) bfmt(b, "%s\"%s\":%d", i ? "," : "", NAME[i], on[i] != 0);
    bputs(b, "}}");
}

/* What the organisation's console is told about this PC while somebody has its page open there
 * (the "view state" command, upload.c): what this PC's own page shows of the monitoring - how
 * it is doing, the counts and the log, what Windows itself does to protect the PC, and the
 * programs sheepdog ended by itself. Left out on purpose: the computer's name, the server, the
 * contact and the notice (the console has them), the detections (it has those too), and what
 * the person at this PC stopped for themselves (SD_STOP_RULE_ID: that stays here).
 * The console reads this in server/app/pcview.py: keep the two in step. */
static void build_view_json(Buf* b, const PageIn* in) {
    const SdClientState* st = in->st;
    int i, n = 0;
    bfmt(b, "{\"now\":%lld,\"v\":\"" SD_VERSION "\",\"kind\":\"%s\",\"server_ok\":%lld", in->now, kind_name(st->kind), st->server_ok);
    bkey(b, "sensor", st->sensor);
    bkey(b, "rules_ver", rules_ver_text(in));
    bfmt(b, ",\"rules_at\":%lld", in->rules_at);
    bkey(b, "drv_ver", st->drv_ver);
    bfmt(b, ",\"drv_dropped\":%lld,\"check_at\":%lld,\"check_bad\":%d", st->drv_dropped, st->check_at, st->check_bad != 0);
    bfmt(b, ",\"limits\":{\"feed\":%d,\"recent\":%d,\"check_stale\":%d}", SD_LIVE_FEED, SD_RECENT_MAX, SD_CHECK_STALE);
    bputs(b, ",\"posture\":");
    json_posture(b, posture_of(in));
    bputs(b, ",\"stopped\":[");
    for (i = 0; i < in->nrc; i++) {
        const SdRecent* r = &in->rc[i];
        if (!r->act || is_test(r) || strcmp(r->id, SD_STOP_RULE_ID) == 0) continue;
        if (b->cap - b->len < 6 * (int)sizeof(SdRecent) + SD_LIVE_JSON_MAX) break;      /* room for this one and all that follows */
        bfmt(b, "%s{\"t\":%lld,\"act\":%d", n++ ? "," : "", r->t, r->act);
        bkey(b, "id", r->id);
        bkey(b, "ja", r->ja);
        bkey(b, "title", r->title);
        bkey(b, "image", r->image);
        bputs(b, "}");
    }
    bputs(b, "],\"live\":");
    if (live_of(in)) json_live(b, live_of(in), in->now); else bputs(b, "null");
    bputs(b, "}");
}

/* what /api/state answers: everything the page shows (ui\view.js turns it into words) */
static void build_state_json(Buf* b, const PageIn* in) {
    const SdClientState* st = in->st;
    const SdPosture* po = posture_of(in);
    char sig[24];
    int i;
    state_sig(in, sig, sizeof sig);
    bfmt(b, "{\"sig\":\"%s\",\"now\":%lld,\"v\":\"" SD_VERSION "\",\"kind\":\"%s\"", sig, in->now, kind_name(st->kind));
    bkey(b, "host", in->host);
    /* used without registering: there is no admin page, so there is no address to lead to */
    bkey(b, "server", st->local ? "" : st->server);
    bfmt(b, ",\"local\":%d,\"rules_now\":%d", st->local != 0, rules_now(in));
    bfmt(b, ",\"server_ok\":%lld,\"auth_rejected\":%d,\"delivering\":%d", st->server_ok, st->auth_rejected != 0, status_delivering(st) != 0);
    /* the warning stays up until the contact has dealt with what was found (status_attention): the page says so */
    bfmt(b, ",\"held\":%d", st->open_known != 0);
    /* one person's own PC: the page says 「管理画面」 where it would say 「担当者」 (ui/view.js) */
    bfmt(b, ",\"solo\":%d,\"ai_invite\":%d", st->solo != 0, st->ai_invite != 0);
    /* the language the person picked on the page, as this tray keeps it ("" = none: the language
     * of Windows). The page keeps its own copy; this one brings the two together (ui/app.js). */
    bfmt(b, ",\"lang\":\"%s\"", sd_lang_code(sd_lang_chosen()));
    bkey(b, "sensor", st->sensor);
    bkey(b, "contact_name", st->contact_name);
    bkey(b, "contact_phone", st->contact_phone);
    bkey(b, "notice", st->notice);
    bfmt(b, ",\"notice_at\":%lld", st->notice_at);
    bkey(b, "rules_ver", rules_ver_text(in));
    bfmt(b, ",\"rules_at\":%lld", in->rules_at);
    bkey(b, "drv_ver", st->drv_ver);
    bfmt(b, ",\"drv_dropped\":%lld,\"check_at\":%lld,\"check_bad\":%d,\"diag_at\":%lld,\"diag_failed\":%d",
         st->drv_dropped, st->check_at, st->check_bad != 0, st->diag_at, st->diag_failed != 0);
    /* "all of it is dealt with", asked from this page: when, and how many it marked (-1 = it was not done) */
    bfmt(b, ",\"dealt_at\":%lld,\"dealt_n\":%d", st->dealt_at, st->dealt_at > 0 ? st->dealt_n : 0);
    /* whether support may look at what was found here (share.c): "" = the server does not say */
    bfmt(b, ",\"share\":\"%s\",\"share_at\":%lld,\"share_bad\":%d",
         st->share == SD_SHARE_YES ? "1" : st->share == SD_SHARE_NO ? "0" : st->share == SD_SHARE_ASK ? "ask" : "", st->share_at, st->share_bad != 0);
    /* what this PC is mainly used for (purpose.c): "" = the server has no such thing; dev_app = a development app that is here */
    bfmt(b, ",\"purpose\":\"%s\",\"purpose_ask\":%d,\"purpose_wish\":\"%s\",\"purpose_at\":%lld,\"purpose_bad\":%d,\"purpose_held\":%d",
         USE_WORD[st->purpose & 3], purpose_to_ask(st), USE_WORD[st->purpose_wish & 3], st->purpose_at, st->purpose_bad != 0, st->purpose_held != 0);
    bkey(b, "dev_app", purpose_dev_app());
    bfmt(b, ",\"limits\":{\"feed\":%d,\"recent\":%d,\"check_stale\":%d}", SD_LIVE_FEED, SD_RECENT_MAX, SD_CHECK_STALE);

    bputs(b, ",\"posture\":");
    json_posture(b, po);

    bputs(b, ",\"recent\":[");
    for (i = 0; i < in->nrc; i++) {
        const SdRecent* r = &in->rc[i];
        if (b->cap - b->len < 6 * (int)sizeof(SdRecent) + SD_LIVE_JSON_MAX) break;      /* room for this one and all that follows */
        bfmt(b, "%s{\"t\":%lld,\"act\":%d,\"test\":%d", i ? "," : "", r->t, r->act, is_test(r));
        bkey(b, "level", r->level);
        /* how it stands at the console, when it arrived there and when it was judged; "way" = a line the
         * console can say something about at all (one that an older version wrote has no time of its own) */
        if (SD_RES_IS(r->res)) bfmt(b, ",\"res\":\"%c\",\"got\":%lld,\"judged\":%lld", r->res, r->got, r->judged);
        else if (r->ts[0]) bputs(b, ",\"way\":1");
        bkey(b, "id", r->id);
        bkey(b, "cat", r->category);
        bkey(b, "ja", r->ja);
        bkey(b, "title", r->title);
        if (r->author[0]) bkey(b, "author", r->author);
        bkey(b, "image", r->image);
        bicon(b, "ic", r->image);
        bkey(b, "parent", r->parent);
        bkey(b, "target", r->target);
        bputs(b, "}");
    }
    bputs(b, "],\"live\":");
    if (live_of(in)) json_live(b, live_of(in), in->now); else bputs(b, "null");
    bputs(b, "}");
}

/* ---- the programs that are running ---- */

/* 1 = `path` is in `dir` or below it ("C:\Users\a" holds "C:\Users\a\x.exe", not "C:\Users\ab\x.exe") */
static int path_under(const char* path, const char* dir) {
    size_t n = strlen(dir);
    while (n && (dir[n - 1] == '\\' || dir[n - 1] == '/')) n--;
    return n > 0 && _strnicmp(path, dir, n) == 0 && (path[n] == '\\' || path[n] == '/');
}

/* May the person this page belongs to see that this program exists? A program in another
 * person's own folder (C:\Users\<somebody else>\...) is theirs: its name and where it is are not
 * shown here. `users` = the folder the personal folders are in, `mine` = this person's; with
 * either unknown nothing personal is shown. */
static int app_visible(const char* path, const char* users, const char* mine) {
    char pub[MAX_PATH + 16];
    if (!users || !users[0]) return 1;                      /* no personal folders known: nothing to tell apart */
    if (!path_under(path, users)) return 1;
    if (mine && mine[0] && path_under(path, mine)) return 1;
    snprintf(pub, sizeof pub, "%s\\Public", users);         /* the folder everybody shares */
    return path_under(path, pub);
}

typedef struct { const char* users; const char* mine; } AppWho;
static int app_shown(const char* path, void* arg) { return app_visible(path, ((AppWho*)arg)->users, ((AppWho*)arg)->mine); }

/* what /api/apps answers. ap = NULL: there is no list (no monitoring process, or an older one) */
static void build_apps_json(Buf* b, const SdApps* ap, long long now, const char* users, const char* mine) {
    unsigned i, hidden = 0, cut;
    int first = 1;
    AppWho who;
    char by[SD_APP_BY * 20 + 16];
    who.users = users; who.mine = mine;
    bfmt(b, "{\"now\":%lld,\"new_days\":%d", now, SD_APP_NEW_DAYS);
    if (!ap) { bputs(b, ",\"at\":0,\"since\":0,\"hidden\":0,\"cut\":0,\"apps\":null}"); return; }
    cut = ap->cut;
    bfmt(b, ",\"at\":%lld,\"since\":%lld,\"apps\":[", ap->at, ap->since);
    for (i = 0; i < ap->n && i < SD_APPS_MAX; i++) {
        const SdApp* a = &ap->app[i];
        if (!app_visible(a->path, users, mine)) { hidden++; continue; }
        if (b->cap - b->len < SD_APP_JSON_ROW) { cut++; continue; }        /* always room to close the list */
        bfmt(b, "%s{\"s\":%d,\"k\":%d,\"c\":%u,\"t\":%lld,\"f\":%lld,\"b\":%d,\"p\":", first ? "" : ",",
             a->sig, a->kind, a->n, a->started, a->first, a->base != 0);
        bjson(b, a->path);
        bicon(b, "i", a->path);
        /* what started it: named only when this person may see that program too */
        if (apps_by_json(ap, a, icon_key, app_shown, &who, by, sizeof by)) bputs(b, by);
        if (apps_fixed(a)) bputs(b, ",\"x\":1");
        bputs(b, ",\"n\":");
        bjson(b, a->name);
        bputs(b, ",\"o\":");
        bjson(b, a->org);
        bputs(b, "}");
        first = 0;
    }
    bfmt(b, "],\"hidden\":%u,\"cut\":%u}", hidden, cut);
}

/* this person's own folder and the folder such folders are in, as UTF-8 ("" = not known) */
static void profile_dirs(char* users, int usz, char* mine, int msz) {
    wchar_t w[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", w, MAX_PATH);
    char* slash;
    users[0] = mine[0] = 0;
    if (!n || n >= MAX_PATH || !WideCharToMultiByte(CP_UTF8, 0, w, -1, mine, msz, NULL, NULL)) { mine[0] = 0; return; }
    sd_copy(users, usz, mine);
    slash = strrchr(users, '\\');
    if (!slash || slash == users) { users[0] = 0; return; }
    *slash = 0;
}

/* The programs that are running, by file name, for the pictures of the log's lines (feed_pic).
 * Read again at most every SD_FEED_PICS_MS: the log is asked for every two seconds. A program
 * that has ended keeps its entry (the log still has its lines); when the table is full it is
 * started over. */
static void feed_pics_load(void) {
    ULONGLONG tick = GetTickCount64();
    char users[MAX_PATH * 3], mine[MAX_PATH * 3];
    SdApps* ap;
    unsigned i;
    int k;
    if (g_feed_pic_at && tick - g_feed_pic_at < SD_FEED_PICS_MS) return;
    g_feed_pic_at = tick ? tick : 1;
    if (!g_feed_pic) g_feed_pic = (FeedPic*)calloc(SD_APPS_MAX, sizeof(FeedPic));
    ap = (SdApps*)malloc(sizeof(SdApps));
    if (!g_feed_pic || !ap || !SD_APPS_READ(ap)) { free(ap); return; }
    profile_dirs(users, sizeof users, mine, sizeof mine);
    if (g_feed_pic_n + (int)ap->n > SD_APPS_MAX) g_feed_pic_n = 0;
    for (i = 0; i < ap->n && i < SD_APPS_MAX && g_feed_pic_n < SD_APPS_MAX; i++) {
        char name[SD_LIVE_NAMESZ];
        const char* path = ap->app[i].path;
        if (!app_visible(path, users, mine)) continue;         /* another person's program: neither its name nor its picture */
        sd_base_name(path, name, sizeof name);                  /* cut as the log cuts it */
        if (!name[0]) continue;
        for (k = 0; k < g_feed_pic_n; k++) if (_stricmp(g_feed_pic[k].name, name) == 0) break;
        if (k < g_feed_pic_n) {
            if (_stricmp(g_feed_pic[k].path, path) != 0) g_feed_pic[k].twice = 1;
            continue;
        }
        sd_copy(g_feed_pic[k].name, SD_LIVE_NAMESZ, name);
        sd_copy(g_feed_pic[k].path, SD_APP_PATHSZ, path);
        g_feed_pic[k].twice = 0;
        g_feed_pic_n++;
    }
    free(ap);
}

/* The pictures for the programs that are not to start (the contact's list and the person's own):
 * the page is told about those files too, as ,"mpics":{"<id>":"<16 hex>",...}. Not for a file
 * that was put away: it is no longer at its place, so there is no picture to take.
 * m..end = the lists as the monitoring process wrote them (ask.c): the contact's, the person's
 * own, then the files put away; an entry starts {"i":"<id>","p":"<place>" and the place has only
 * \" and \\ escaped (sd_json_escape). */
#define SD_MINE_PICS      400               /* entries looked at */
#define SD_MINE_PICS_JSON (24 * 1024)
static const char* mem_find(const char* p, const char* end, const char* what) {
    size_t w = strlen(what);
    for (; p + w <= end; p++) if (memcmp(p, what, w) == 0) return p;
    return NULL;
}
static void mine_pics(Buf* b, const char* m, const char* end) {
    const char* kept = mem_find(m, end, ",\"kept\":[");
    const char* p = m;
    int first = 1, left = SD_MINE_PICS;
    if (kept) end = kept;
    bputs(b, ",\"mpics\":{");
    while (left-- > 0 && (p = mem_find(p, end, "{\"i\":\"")) != NULL) {
        char id[20], path[SD_APP_PATHSZ];
        unsigned long long key;
        int i = 0, o = 0;
        p += 6;
        while (p < end && i < (int)sizeof id - 1 && ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) id[i++] = *p++;
        id[i] = 0;
        if (i != 16 || end - p < 7 || memcmp(p, "\",\"p\":\"", 7) != 0) continue;
        p += 7;
        while (p < end && *p != '"' && o < SD_APP_PATHSZ - 1) {
            if (*p == '\\' && p + 1 < end) p++;
            path[o++] = *p++;
        }
        path[o] = 0;
        if (p >= end || *p != '"') continue;            /* too long to be a place, or cut */
        key = icon_tell(path);
        if (!key) continue;
        bfmt(b, "%s\"%s\":\"%016llx\"", first ? "" : ",", id, key);
        first = 0;
    }
    bputs(b, "}");
}

/* the programs as they are now, as JSON; free() the result. NULL = no memory, or it did not fit */
static char* build_apps_answer(int* len) {
    SdClientState st;
    SdApps* ap = (SdApps*)malloc(sizeof(SdApps));
    char* out = (char*)malloc(SD_APPS_JSON_MAX + SD_MINE_JSON_MAX + SD_MINE_PICS_JSON + 16);
    char users[MAX_PATH * 3], mine[MAX_PATH * 3];
    Buf b;
    int n;
    if (!ap || !out) { free(ap); free(out); return NULL; }
    status_client_state(&st);
    profile_dirs(users, sizeof users, mine, sizeof mine);
    b.b = out; b.cap = SD_APPS_JSON_MAX; b.len = 0; b.full = 0; out[0] = 0;
    /* nobody is looking when it is stopped: an old list would say otherwise */
    build_apps_json(&b, st.kind != SD_ST_STOPPED && apps_read(ap) ? ap : NULL, sd_unix_now(), users, mine);
    free(ap);
    if (b.full || b.len < 2) { free(out); return NULL; }
    /* ...and what this person has asked the monitoring process for: the programs that are not
     * to start, the files put away ("mine": null = it cannot be asked now) */
    b.len--;                                            /* the closing brace */
    memcpy(out + b.len, ",\"mine\":", 8); b.len += 8;
    n = st.kind != SD_ST_STOPPED ? SD_ASK("list", out + b.len, SD_MINE_JSON_MAX) : -1;
    if (n > 2 && out[b.len] == '{' && out[b.len + n - 1] == '}') {
        Buf pics;
        pics.b = out + b.len + n; pics.cap = SD_MINE_PICS_JSON; pics.len = 0; pics.full = 0;
        mine_pics(&pics, out + b.len, out + b.len + n);
        b.len += n + (pics.full ? 0 : pics.len);        /* without the pictures when they do not fit */
    } else { memcpy(out + b.len, "null", 4); b.len += 4; }
    out[b.len++] = '}';
    out[b.len] = 0;
    *len = b.len;
    return out;
}

/* what /api/net answers. nd = NULL: there is no list (no monitoring process, or an older one) */
static void build_net_json(Buf* b, const SdNetDevs* nd, long long now) {
    unsigned i;
    const unsigned char* g;
    long long learn;
    bfmt(b, "{\"now\":%lld,\"new_days\":%d", now, SD_NETDEV_NEW_DAYS);
    if (!nd) { bputs(b, ",\"state\":0,\"at\":0,\"since\":0,\"learn\":0,\"gw\":\"\",\"devs\":null}"); return; }
    g = (const unsigned char*)&nd->gw;
    learn = nd->since > 0 ? nd->since + SD_NETDEV_LEARN_SECS - now : 0;
    bfmt(b, ",\"state\":%d,\"at\":%lld,\"since\":%lld,\"learn\":%lld,\"gw\":\"", nd->state, nd->at, nd->since, learn > 0 ? learn : 0);
    if (nd->gw) bfmt(b, "%u.%u.%u.%u", g[0], g[1], g[2], g[3]);
    bputs(b, "\",\"devs\":[");
    for (i = 0; i < nd->n && i < SD_NETDEV_MAX; i++) {
        const SdNetDev* d = &nd->dev[i];
        const unsigned char* a = (const unsigned char*)&d->ip;
        if (b->cap - b->len < SD_NET_JSON_ROW) break;                      /* always room to close the list */
        bfmt(b, "%s{\"i\":\"%u.%u.%u.%u\",\"m\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"f\":%lld,\"l\":%lld,\"r\":%d,\"s\":%d,\"b\":%d,\"h\":%d,\"p\":%d,\"c\":%d,\"n\":",
             i ? "," : "", a[0], a[1], a[2], a[3], d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5], d->first, d->last,
             (d->flags & SD_ND_ROUTER) != 0, (d->flags & SD_ND_SELF) != 0, (d->flags & SD_ND_BASE) != 0, (d->flags & SD_ND_HERE) != 0,
             (d->mac[0] & 2) != 0, d->cover);
        bjson(b, d->name);
        bputs(b, ",\"v\":");
        bjson(b, d->vendor);
        bputs(b, ",\"k\":");
        bjson(b, d->kind);
        bputs(b, ",\"o\":");
        bjson(b, d->model);
        bputs(b, ",\"u\":");
        bjson(b, d->url);
        bputs(b, "}");
    }
    bputs(b, "]}");
}

/* The devices on the network as they were at the last look, as JSON; free() the result.
 * ...and, as "blocked", the devices this PC is not to talk with (netblock.c): [{"i": the
 * entry's id, "m": the device's hardware address, "n": what it was called, "t": since when,
 * "w": whose (0 = of the one who looks, 1 = the contact's, 2 = somebody else's of this PC),
 * 3 = blocked by the rule about unknown devices, "x": 1 = left alone for now (the PC needs that
 * device), "a": the addresses filtered now}], and "pol", that rule and the devices allowed
 * (netpolicy_json). null = it cannot be asked now. The page of the PC asks the monitoring process (as the person
 * who looks); the monitoring process, answering the contact's page, reads its own list. */
static char* net_answer(int* len, int contact) {
    SdClientState st;
    SdNetDevs* nd = (SdNetDevs*)malloc(sizeof(SdNetDevs));
    char* out = (char*)malloc(SD_NET_JSON_MAX + SD_NB_JSON_MAX + SD_NP_JSON_MAX + 64);
    Buf b;
    int n;
    if (!nd || !out) { free(nd); free(out); return NULL; }
    status_client_state(&st);
    b.b = out; b.cap = SD_NET_JSON_MAX; b.len = 0; b.full = 0; out[0] = 0;
    build_net_json(&b, st.kind != SD_ST_STOPPED && netdev_read(nd) ? nd : NULL, sd_unix_now());
    free(nd);
    if (b.full || b.len < 2) { free(out); return NULL; }
    b.len--;                                            /* the closing brace */
    memcpy(out + b.len, ",\"blocked\":", 11); b.len += 11;
    if (contact) n = netblock_json_for(SD_STOP_ALL, out + b.len, SD_NB_JSON_MAX);
    else n = st.kind != SD_ST_STOPPED ? SD_ASK("blocks", out + b.len, SD_NB_JSON_MAX) : -1;
    if (n >= 2 && out[b.len] == '[' && out[b.len + n - 1] == ']') b.len += n;
    else { memcpy(out + b.len, "null", 4); b.len += 4; }
    memcpy(out + b.len, ",\"pol\":", 7); b.len += 7;
    if (contact) n = netpolicy_json(1, out + b.len, SD_NP_JSON_MAX);
    else n = st.kind != SD_ST_STOPPED ? SD_ASK("netpol", out + b.len, SD_NP_JSON_MAX) : -1;
    if (n >= 2 && out[b.len] == '{' && out[b.len + n - 1] == '}') b.len += n;
    else { memcpy(out + b.len, "null", 4); b.len += 4; }
    out[b.len++] = '}';
    out[b.len] = 0;
    *len = b.len;
    return out;
}
static char* build_net_answer(int* len) { return net_answer(len, 0); }
static char* build_net_view(int* len)   { return net_answer(len, 1); }

static long long rules_changed_at(void) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    ULARGE_INTEGER u;
    if (!g_rules_path[0] || !GetFileAttributesExA(g_rules_path, GetFileExInfoStandard, &fa)) return 0;
    u.LowPart = fa.ftLastWriteTime.dwLowDateTime; u.HighPart = fa.ftLastWriteTime.dwHighDateTime;
    return (long long)(u.QuadPart / 10000000ULL) - 11644473600LL;
}


/* this PC as it is now, as JSON (whole = 1: /api/state, 2: what the console is told, otherwise
 * /api/live); free() the result. NULL = no memory, or it did not fit */
static char* build_answer(int whole, int* len) {
    SdClientState st;
    SdLive* lv = (SdLive*)malloc(sizeof(SdLive));
    SdRecent* rc = (SdRecent*)malloc(sizeof(SdRecent) * SD_RECENT_MAX);
    int cap = whole ? SD_STATE_JSON_MAX : SD_LIVE_JSON_MAX;
    char* out = (char*)malloc((size_t)cap);
    char host[128];
    PageIn in;
    SdPosture po;
    char rules_ver[32];
    Buf b;
    if (!lv || !rc || !out) { free(lv); free(rc); free(out); return NULL; }
    sd_computer_name(host, sizeof host);
    status_client_state(&st);
    in.st = &st;
    in.lv = live_read(lv) ? lv : NULL;
    in.nrc = recent_load(rc, SD_RECENT_MAX);
    sd_settled_mark(rc, in.nrc);
    in.rc = rc;
    in.now = sd_unix_now();
    in.host = host;
    in.rules_at = rules_changed_at();
    in.rules_ver = (g_rules_path[0] && rules_peek_version(g_rules_path, rules_ver, sizeof rules_ver)) ? rules_ver : "";
    in.po = posture_load(&po) ? &po : NULL;
    b.b = out; b.cap = cap; b.len = 0; b.full = 0; out[0] = 0;
    if (whole != 2 && in.lv) feed_pics_load();      /* the page's own log gets pictures; what the console is told does not */
    if (whole == 2) build_view_json(&b, &in); else if (whole) build_state_json(&b, &in); else build_live_json(&b, &in);
    free(lv); free(rc);
    if (b.full) { free(out); return NULL; }
    *len = b.len;
    return out;
}

/* What the console is told while somebody has this PC's page open there (upload.c, the "view"
 * command; this runs in the monitoring process, the page's own answers in the person's):
 * "state" = build_view_json above, "net" = the devices on this PC's network, as /api/net says
 * them. free() the result; NULL = an unknown `what`, no memory, or it did not fit. */
typedef struct { const char* name; char* (*build)(int* len); } PageJson;
static char* build_view_answer(int* len) { return build_answer(2, len); }
static const PageJson VIEWS[] = {
    { "state", build_view_answer },
    { "net", build_net_view },
};
char* localui_view_json(const char* what, int* len) {
    int i;
    *len = 0;
    for (i = 0; i < (int)(sizeof VIEWS / sizeof VIEWS[0]); i++)
        if (strcmp(what, VIEWS[i].name) == 0) return VIEWS[i].build(len);
    return NULL;
}

/* "view": somebody has this PC's page open at the console and it asks what only this PC knows -
 * args "state" (how the monitoring is doing, the counts and the log, what Windows itself does to
 * protect the PC, the programs sheepdog ended by itself) or "net" (the devices on its network).
 * It is asked every few seconds while that page is open and never otherwise; nothing of it is
 * sent by itself. What is said is put together in localui.c (localui_view_json), from the same
 * things this PC's own page shows. 0 = sent. */
static int view_answer(const char* id, const char* args, char* detail, int dsz) {
    char* one;
    char* body;
    long status = 0;
    size_t cap;
    int len = 0, rc;
    {
        int i, known = 0;
        for (i = 0; i < (int)(sizeof VIEWS / sizeof VIEWS[0]); i++) if (strcmp(args, VIEWS[i].name) == 0) known = 1;
        if (!known) { snprintf(detail, dsz, "view: bad request"); return -1; }
    }
    one = localui_view_json(args, &len);
    if (!one) { snprintf(detail, dsz, "view: nothing to send"); return -1; }
    cap = (size_t)len + 96;
    body = (char*)malloc(cap);
    if (!body) { free(one); snprintf(detail, dsz, "view: out of memory"); return -1; }
    snprintf(body, cap, "{\"oldest\":0,\"scanned\":1,\"matched\":1,\"events\":[%s]}", one);
    free(one);
    rc = uploader_command_data(id, body, &status);
    free(body);
    if (rc != 0 || status != 200) { snprintf(detail, dsz, "view: could not be sent (http %ld)", status); return -1; }
    snprintf(detail, dsz, "view: sent %s", args);
    return 0;
}

/* ---- as a part (modules.c): what the contact's page is told while it is open ---- */
static const SdCommandKind PAGE_COMMANDS[] = { { "view", view_answer, 0 }, { NULL, NULL, 0 } };
const SdModule sd_mod_page = { "page", NULL, NULL, NULL, NULL, PAGE_COMMANDS };

/* ---- the page's files ---- */

typedef struct { const char* path; int id; const char* type; } Asset;
static const Asset ASSETS[] = {
    { "/",        SD_UI_INDEX, "text/html" },
    { "/app.css", SD_UI_CSS,   "text/css" },
    { "/view.js", SD_UI_VIEW,  "text/javascript" },
    { "/app.js",  SD_UI_APP,   "text/javascript" },
    { "/lang.js", SD_UI_LANG,  "text/javascript" },       /* the page in Japanese and in Korean */
    { "/favicon.ico", SD_UI_ICON, "image/x-icon" },       /* the shield in the window's title: without it Edge puts a globe there */
};
static const char* asset_bytes(int id, int* len) {
    HRSRC r = FindResourceA(NULL, MAKEINTRESOURCEA(id), (LPCSTR)RT_RCDATA);
    HGLOBAL g = r ? LoadResource(NULL, r) : NULL;
    const char* p = g ? (const char*)LockResource(g) : NULL;
    *len = p ? (int)SizeofResource(NULL, r) : 0;
    return p;
}
/* the file a request line asks for ("GET /app.js HTTP/1.1"): exactly one of the six, or NULL */
static const Asset* asset_for(const char* req) {
    int i;
    if (strncmp(req, "GET ", 4) != 0) return NULL;
    for (i = 0; i < (int)(sizeof ASSETS / sizeof ASSETS[0]); i++) {
        size_t n = strlen(ASSETS[i].path);
        if (strncmp(req + 4, ASSETS[i].path, n) == 0 && req[4 + n] == ' ') return &ASSETS[i];
    }
    return NULL;
}

/* ---- answering ---- */

/* Sent with every answer. Scripts and styles only from this address and none written into a
 * page; nothing may frame it, nothing else may load its files or read its answers. */
#define SD_UI_HEADERS_REST \
    "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n" \
    "Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n" \
    "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " \
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"
#define SD_UI_HEADERS "Cache-Control: no-store\r\n" SD_UI_HEADERS_REST

static void send_all(SOCKET c, const char* status, const char* type, const char* body, int len) {
    char hdr[768];
    int hl = snprintf(hdr, sizeof hdr,
                      "HTTP/1.1 %s\r\nContent-Type: %s; charset=utf-8\r\n"
                      "Content-Length: %d\r\nConnection: close\r\n" SD_UI_HEADERS "\r\n",
                      status, type, len);
    int sent = 0;
    send(c, hdr, hl, 0);
    while (sent < len) {
        int n = send(c, body + sent, len - sent, 0);
        if (n <= 0) break;
        sent += n;
    }
}

/* a picture: the browser may keep it for a while (the list is made again every few seconds) */
static void send_icon(SOCKET c, const unsigned char* ico, int len) {
    char hdr[768];
    int hl = snprintf(hdr, sizeof hdr,
                      "HTTP/1.1 200 OK\r\nContent-Type: image/x-icon\r\nContent-Length: %d\r\nConnection: close\r\n"
                      "Cache-Control: private, max-age=600\r\n" SD_UI_HEADERS_REST "\r\n", len);
    int sent = 0;
    send(c, hdr, hl, 0);
    while (sent < len) {
        int n = send(c, (const char*)ico + sent, len - sent, 0);
        if (n <= 0) break;
        sent += n;
    }
}

static void send_text(SOCKET c, const char* status, const char* text) {
    send_all(c, status, "text/plain", text, (int)strlen(text));
}

/* value of an HTTP header (case-insensitive name), trimmed. 1 = found */
static int header_value(const char* req, const char* name, char* out, int outsz) {
    size_t nl = strlen(name);
    const char* p = strstr(req, "\r\n");
    out[0] = 0;
    while (p) {
        p += 2;
        if (*p == '\r' || *p == 0) break;                 /* end of headers */
        if (_strnicmp(p, name, nl) == 0 && p[nl] == ':') {
            int i = 0;
            p += nl + 1;
            while (*p == ' ' || *p == '\t') p++;
            while (*p && *p != '\r' && *p != '\n' && i < outsz - 1) out[i++] = *p++;
            while (i > 0 && (out[i - 1] == ' ' || out[i - 1] == '\t')) i--;
            out[i] = 0;
            return 1;
        }
        p = strstr(p, "\r\n");
    }
    return 0;
}

/* The page names a person and a phone number. A web page on another origin
 * must not be able to read it by pointing its own host name at 127.0.0.1
 * (DNS rebinding): answer only when the browser says it is talking to us. */
static int host_is_ours(const char* req) {
    char host[128];
    char want1[32], want2[32];
    if (!header_value(req, "Host", host, sizeof host)) return 0;
    snprintf(want1, sizeof want1, "127.0.0.1:%d", g_port);
    snprintf(want2, sizeof want2, "localhost:%d", g_port);
    return _stricmp(host, want1) == 0 || _stricmp(host, want2) == 0;
}

/* The one request that does something. A page of another site can make the browser send a
 * POST here (the Host header is then ours), so it must also come from this page itself. */
static int origin_is_ours(const char* req) {
    char origin[128];
    char want1[40], want2[40];
    if (!header_value(req, "Origin", origin, sizeof origin)) return 0;
    snprintf(want1, sizeof want1, "http://127.0.0.1:%d", g_port);
    snprintf(want2, sizeof want2, "http://localhost:%d", g_port);
    return _stricmp(origin, want1) == 0 || _stricmp(origin, want2) == 0;
}

/* the command line of the test detection: cmd.exe doing nothing (rem), with the words the rule looks for */
static int test_command(char* exe, int exesz, char* cmd, int cmdsz) {
    UINT n = GetSystemDirectoryA(exe, (UINT)exesz);
    if (n == 0 || (int)n > exesz - 12) return 0;
    strcat(exe, "\\cmd.exe");
    snprintf(cmd, cmdsz, "\"%s\" /d /c rem " SD_TEST_MARK, exe);
    return 1;
}

/* start it. >0 = started (the time), 0 = one was started a moment ago, -1 = not possible now */
#define SD_TEST_EVERY_MS 5000
static long long test_detection(void) {
    static ULONGLONG last;
    ULONGLONG tick = GetTickCount64();
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    SdClientState st;
    if (last && tick - last < SD_TEST_EVERY_MS) return 0;
    status_client_state(&st);
    if (st.kind == SD_ST_STOPPED) return -1;                 /* nobody would notice it */
    if (!test_command(exe, sizeof exe, cmd, sizeof cmd)) return -1;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return -1;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    last = tick;
    return sd_unix_now();
}

/* ask the monitoring process to send diagnostic information. >0 = asked (the time), 0 = asked a
 * moment ago, -1 = not possible now. The answer arrives in status.json (diag_at, diag). */
#define SD_DIAG_EVERY_MS 30000
#ifndef SD_DIAG_SIGNAL
static int diag_signal(void) {
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, SD_DIAG_EVENT_NAME);
    int ok;
    if (!ev) return 0;
    ok = SetEvent(ev) != 0;
    CloseHandle(ev);
    return ok;
}
#define SD_DIAG_SIGNAL diag_signal
#endif
static long long diag_ask(void) {
    static ULONGLONG last;
    ULONGLONG tick = GetTickCount64();
    SdClientState st;
    if (last && tick - last < SD_DIAG_EVERY_MS) return 0;
    status_client_state(&st);
    if (st.kind == SD_ST_STOPPED || st.kind == SD_ST_NOT_ENROLLED || !st.server[0] || st.local) return -1;
    if (!SD_DIAG_SIGNAL()) return -1;
    last = tick ? tick : 1;
    return sd_unix_now();
}

/* One person's own PC, and something found is waiting: ask the monitoring process to have the
 * server mark all of it as dealt with. >0 = asked (the time), 0 = asked a moment ago, -1 = not
 * possible now (an organisation's PC: its contact decides that, at the console). The answer
 * arrives in status.json (dealt_at, dealt). */
#define SD_DEALT_EVERY_MS 20000
#ifndef SD_DEALT_SIGNAL
static int dealt_signal(void) {
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, SD_DEALT_EVENT_NAME);
    int ok;
    if (!ev) return 0;
    ok = SetEvent(ev) != 0;
    CloseHandle(ev);
    return ok;
}
#define SD_DEALT_SIGNAL dealt_signal
#endif
static ULONGLONG g_dealt_last;
/* Only where the page offers it: one person's own PC, with the warning up (not while it is
 * stopped, not registered or cut off: those say something else), and a server that says whether
 * anything is still open - without that nothing could take the warning down afterwards. */
static int dealt_may(const SdClientState* st) {
    return st->solo && st->kind == SD_ST_ATTENTION && st->server[0] && st->open_known;
}
static long long dealt_ask(void) {
    ULONGLONG tick = GetTickCount64();
    SdClientState st;
    status_client_state(&st);
    if (!dealt_may(&st)) return -1;
    if (g_dealt_last && tick - g_dealt_last < SD_DEALT_EVERY_MS) return 0;
    if (!SD_DEALT_SIGNAL()) return -1;
    g_dealt_last = tick ? tick : 1;
    return sd_unix_now();
}

/* Open the setup window of the installed copy, as the person at the keyboard: that copy asks
 * Windows for an administrator itself (setup.c), and the code is typed there, never into the
 * page. The address goes with it, so the window does not ask for one. 1 = started, or the
 * window is open already. */
#ifndef SD_SETUP_OPEN
static int setup_open(const char* server) {
    char exe[MAX_PATH], dir[MAX_PATH], inst[MAX_PATH], cmd[MAX_PATH + 600];
    char* slash;
    HWND open = FindWindowW(L"sheepdogSetupWnd", NULL);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    if (open) { SetForegroundWindow(open); return 1; }
    if (!GetModuleFileNameA(NULL, exe, MAX_PATH)) return 0;
    sd_copy(dir, sizeof dir, exe);
    slash = strrchr(dir, '\\');
    if (!slash) return 0;
    *slash = 0;
    /* only the installed copy: one started from a folder anybody can write to must not be
     * what the administrator is asked to approve */
    if (!sd_install_dir(inst, sizeof inst) || !sd_same_dir(inst, dir)) return 0;
    if (server && strchr(server, '"')) return 0;        /* it goes inside quotes (see setup.c) */
    if (server && *server) snprintf(cmd, sizeof cmd, "\"%s\" setup --server \"%s\"", exe, server);
    else snprintf(cmd, sizeof cmd, "\"%s\" setup", exe);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi)) return 0;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
}
#define SD_SETUP_OPEN setup_open
#endif
/* the page's "register again". >0 = the window was asked for (the time), 0 = asked a moment
 * ago, -1 = not now. Only while this PC has no registration the server accepts, or is used
 * without one: a PC that is
 * registered has nothing to type, and no page gets to raise the administrator's prompt there. */
#define SD_REG_EVERY_MS 5000
static long long register_for(const SdClientState* st) {
    static ULONGLONG last;
    ULONGLONG tick = GetTickCount64();
    if (last && tick - last < SD_REG_EVERY_MS) return 0;
    if (st->kind != SD_ST_NOT_ENROLLED && !st->local) return -1;
    if (!SD_SETUP_OPEN(st->server)) return -1;
    last = tick ? tick : 1;
    return sd_unix_now();
}
static long long register_ask(void) {
    SdClientState st;
    status_client_state(&st);
    return register_for(&st);
}

/* A page of another site cannot read our answers (the browser keeps them from it), but it can
 * make the browser ask. Browsers say where a request comes from: one that says it comes from
 * another site gets nothing. (No such header = not a browser of today, or the address typed in.) */
static int fetch_site_ok(const char* req) {
    char v[32];
    if (!header_value(req, "Sec-Fetch-Site", v, sizeof v)) return 1;
    return _stricmp(v, "same-origin") == 0 || _stricmp(v, "none") == 0;
}

/* Read until the end of the request headers (or the buffer / the timeout). There is one thread:
 * a client that sends a byte now and then must not keep the page from everyone else, so the
 * whole request has a deadline, not only each read. */
#define SD_REQ_DEADLINE_MS 3000
static int read_request(SOCKET c, char* req, int cap) {
    ULONGLONG start = GetTickCount64();
    int len = 0;
    while (len < cap - 1) {
        int n;
        ULONGLONG spent = GetTickCount64() - start;
        DWORD left;
        if (spent >= SD_REQ_DEADLINE_MS) break;
        left = (DWORD)(SD_REQ_DEADLINE_MS - spent);
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&left, sizeof left);
        n = recv(c, req + len, cap - 1 - len, 0);
        if (n <= 0) break;
        len += n;
        req[len] = 0;
        if (strstr(req, "\r\n\r\n")) return len;
    }
    req[len] = 0;
    return strstr(req, "\r\n\r\n") ? len : -1;
}

/* The page's buttons at a program or a device: POST /api/do/<what>/<key>.
 *   stop, keep    <key> = the key that came with a file's name (as for its picture): the page
 *                 cannot name a file, only point at one it was told about
 *   unstop, back, unblock  <key> = the id of an entry of the person's own lists
 *   block         <key> = a device's hardware address, twelve digits (the monitoring process
 *                 takes only one it has seen on this PC's network)
 *   allow, unallow  <key> = the same: whatever the rule about unknown devices says, this one is fine
 *   policy        <key> = 0..3, which rule about unknown devices holds (netpolicy.c)
 *   share         <key> = 0 or 1, whether support may look at what was found here (share.c)
 *   purpose       <key> = 0..3, what this PC is mainly used for (purpose.c; 0 = not now)
 * The monitoring process decides and does it (ask.c); its answer goes back as it is, as text
 * for ui\view.js to put into words: {"ok":true|false,"say":"..."}.  */
#define DO_FILE 1       /* <key> = a file this tray told the page about: the page cannot name a file, only point at one */
#define DO_ID   2       /* <key> = the id of an entry of the person's own lists */
#define DO_DEV  3       /* <key> = a device's hardware address */
#define DO_RULE 4       /* <key> = one digit, 0..3 */
static const struct { const char* op; int of; } DO_OPS[] = {
    { "stop", DO_FILE },
    { "keep", DO_FILE },
    { "unstop", DO_ID },
    { "back", DO_ID },
    { "block", DO_DEV },
    { "unblock", DO_ID },
    { "allow", DO_DEV },
    { "unallow", DO_DEV },
    { "policy", DO_RULE },
    { "share", DO_RULE },
    { "purpose", DO_RULE },
};
/* The language the person picked on the page: POST /api/lang/<en|ja|ko|auto>. The menu of the
 * icon and its notifications are said in it from now on (lang.c keeps it for the person). */
static int lang_code_of(const char* req, char* code, int size) {
    const char* p = req + 15;          /* after "POST /api/lang/" */
    int i;
    for (i = 0; i < size - 1 && p[i] >= 'a' && p[i] <= 'z'; i++) code[i] = p[i];
    code[i] = 0;
    return p[i] == ' ' && (sd_lang_of(code) >= 0 || strcmp(code, "auto") == 0);
}
static void lang_asked(SOCKET c, const char* req) {
    char code[8];
    if (!lang_code_of(req, code, sizeof code) || sd_lang_choose(code) != 0) { send_text(c, "404 Not Found", "not found"); return; }
    send_all(c, "200 OK", "application/json", "{\"ok\":true}", 11);
}

static void do_asked(SOCKET c, const char* req) {
    const char* p = req + 13;          /* after "POST /api/do/" */
    char op[8], key[40], ask[SD_APP_PATHSZ + 16], ans[256], js[600];
    Buf b;
    int i, n, hex = 1;
    for (i = 0; i < (int)sizeof op - 1 && p[i] >= 'a' && p[i] <= 'z'; i++) op[i] = p[i];
    op[i] = 0;
    p += i;
    if (*p++ != '/') { send_text(c, "404 Not Found", "not found"); return; }
    for (i = 0; i < (int)sizeof key - 1 && p[i] && p[i] != ' '; i++) {
        key[i] = p[i];
        if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f'))) hex = 0;
    }
    key[i] = 0;
    if (p[i] != ' ' || !hex || i < 1 || i > 32) { send_text(c, "404 Not Found", "not found"); return; }
    for (n = 0; n < (int)(sizeof DO_OPS / sizeof DO_OPS[0]); n++) if (strcmp(op, DO_OPS[n].op) == 0) break;
    if (n >= (int)(sizeof DO_OPS / sizeof DO_OPS[0])) { send_text(c, "404 Not Found", "not found"); return; }
    if (DO_OPS[n].of == DO_FILE) {
        unsigned long long k = i == 16 ? _strtoui64(key, NULL, 16) : 0;
        unsigned j;
        for (j = 0; k && j < g_icon_n; j++) if (g_icon_known[j].key == k) break;
        if (!k || j >= g_icon_n) { send_text(c, "404 Not Found", "not found"); return; }      /* not a file the page was told about */
        snprintf(ask, sizeof ask, "%s %s", op, g_icon_known[j].path);
    } else {
        if (DO_OPS[n].of == DO_DEV ? i != 12 : DO_OPS[n].of == DO_RULE ? i != 1 || key[0] > '3' : i != 16) { send_text(c, "404 Not Found", "not found"); return; }
        snprintf(ask, sizeof ask, "%s %s", op, key);
    }
    n = SD_ASK(ask, ans, sizeof ans);
    if (n < 1) { send_text(c, "503 Service Unavailable", "busy"); return; }
    b.b = js; b.cap = sizeof js; b.len = 0; b.full = 0; js[0] = 0;
    bfmt(&b, "{\"ok\":%s,\"say\":", ans[0] == '+' ? "true" : "false");
    bjson(&b, ans + 1);
    bputs(&b, "}");
    send_all(c, "200 OK", "application/json", js, b.len);
}

/* the answer to a button: when it was started, or why not */
static void send_asked(SOCKET c, long long t) {
    if (t > 0) {
        char js[48];
        send_all(c, "200 OK", "application/json", js, snprintf(js, sizeof js, "{\"t\":%lld}", t));
    } else if (t == 0)  send_text(c, "429 Too Many Requests", "wait");
    else if (t == -1)   send_text(c, "409 Conflict", "not now");
    else                send_text(c, "403 Forbidden", "forbidden");
}

/* The lists the page reads, each at GET /api/<name>. A new list is a line here (and, when the
 * contact's page is to see it too, one in VIEWS above). */
static char* build_state_answer(int* len) { return build_answer(1, len); }
static char* build_live_answer(int* len)  { return build_answer(0, len); }
static const PageJson PAGES[] = {
    { "state", build_state_answer },
    { "live", build_live_answer },
    { "apps", build_apps_answer },
    { "net", build_net_answer },
};
static const PageJson* page_for(const char* req) {
    int i;
    if (strncmp(req, "GET /api/", 9) != 0) return NULL;
    for (i = 0; i < (int)(sizeof PAGES / sizeof PAGES[0]); i++) {
        size_t n = strlen(PAGES[i].name);
        if (strncmp(req + 9, PAGES[i].name, n) == 0 && req[9 + n] == ' ') return &PAGES[i];
    }
    return NULL;
}

#define SD_REQ_MAX (16 * 1024)      /* a browser sends this address the cookies of every other local page too */
static void answer(SOCKET c, char* req) {
    const Asset* a;
    const PageJson* pg;
    if (read_request(c, req, SD_REQ_MAX) < 0) {
        send_text(c, "400 Bad Request", "bad request");
    } else if (!host_is_ours(req)) {
        send_text(c, "403 Forbidden", "forbidden");
    } else if ((a = asset_for(req)) != NULL) {
        int len = 0;
        const char* p = asset_bytes(a->id, &len);
        if (p) send_all(c, "200 OK", a->type, p, len);
        else send_text(c, "404 Not Found", "not found");
    } else if ((pg = page_for(req)) != NULL) {
        int len = 0;
        char* js = fetch_site_ok(req) ? pg->build(&len) : NULL;
        if (js) { send_all(c, "200 OK", "application/json", js, len); free(js); }
        else if (!fetch_site_ok(req)) send_text(c, "403 Forbidden", "forbidden");
        else send_text(c, "503 Service Unavailable", "busy");
    } else if (strncmp(req, "GET /api/icon/", 14) == 0) {
        int len = 0;
        const unsigned char* ico = fetch_site_ok(req) ? icon_answer(req, &len) : NULL;
        if (ico && len > 0) send_icon(c, ico, len);
        else if (!fetch_site_ok(req)) send_text(c, "403 Forbidden", "forbidden");
        else send_text(c, "404 Not Found", "not found");
    } else if (strncmp(req, "POST /api/do/", 13) == 0) {
        if (origin_is_ours(req) && fetch_site_ok(req)) do_asked(c, req);
        else send_text(c, "403 Forbidden", "forbidden");
    } else if (strncmp(req, "POST /api/lang/", 15) == 0) {
        if (origin_is_ours(req) && fetch_site_ok(req)) lang_asked(c, req);
        else send_text(c, "403 Forbidden", "forbidden");
    } else if (strncmp(req, "POST /t ", 8) == 0) {
        send_asked(c, origin_is_ours(req) && fetch_site_ok(req) ? test_detection() : -2);
    } else if (strncmp(req, "POST /d ", 8) == 0) {
        send_asked(c, origin_is_ours(req) && fetch_site_ok(req) ? diag_ask() : -2);
    } else if (strncmp(req, "POST /a ", 8) == 0) {
        send_asked(c, origin_is_ours(req) && fetch_site_ok(req) ? dealt_ask() : -2);
    } else if (strncmp(req, "POST /r ", 8) == 0) {
        send_asked(c, origin_is_ours(req) && fetch_site_ok(req) ? register_ask() : -2);
    } else if (strncmp(req, "GET ", 4) == 0) {
        send_text(c, "404 Not Found", "not found");
    } else {
        send_text(c, "405 Method Not Allowed", "method not allowed");
    }
}

static DWORD WINAPI lui_thread(LPVOID arg) {
    char* req = (char*)malloc(SD_REQ_MAX);
    (void)arg;
    while (!g_stop && req) {
        SOCKET c = accept(g_listen, NULL, NULL);
        DWORD tmo = 2000;   /* one slow or silent client must not hold the page hostage */
        if (c == INVALID_SOCKET) {
            if (g_stop) break;
            Sleep(50);       /* transient accept failure: keep serving */
            continue;
        }
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof tmo);
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tmo, sizeof tmo);
        answer(c, req);
        shutdown(c, SD_SEND);
        closesocket(c);
    }
    free(req);
    return 0;
}

/* The port this tray's page is on, 0 = it has none (localui_start failed). The tray opens only
 * this address: a page on a port something else holds is not ours to show. */
int localui_port(void) { return g_listen != INVALID_SOCKET ? g_port : 0; }

/* Start answering. >0 = the port, -1 = none of the ports could be had. */
int localui_start(void) {
    WSADATA w;
    int i;
    if (g_listen != INVALID_SOCKET) return g_port;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return -1;
    for (i = 0; i < SD_LOCAL_PORTS; i++) {
        struct sockaddr_in a;
        BOOL yes = 1;
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        if (s == INVALID_SOCKET) break;
        /* exclusive: on Windows SO_REUSEADDR would let another process bind the same
         * port and answer in our place */
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char*)&yes, sizeof yes);
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons((u_short)(SD_LOCAL_PORT + i));
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);   /* 127.0.0.1 only */
        if (bind(s, (struct sockaddr*)&a, sizeof a) == 0 && listen(s, 8) == 0) {
            g_listen = s;
            g_port = SD_LOCAL_PORT + i;
            break;
        }
        sd_log("localui: 127.0.0.1:%d is not free (%d)", SD_LOCAL_PORT + i, WSAGetLastError());
        closesocket(s);
    }
    if (g_listen == INVALID_SOCKET) { WSACleanup(); return -1; }
    g_stop = 0;
    g_thread = CreateThread(NULL, 0, lui_thread, NULL, 0, NULL);
    sd_log("local status UI: http://127.0.0.1:%d/", g_port);
    return g_port;
}

void localui_stop(void) {
    int started = g_listen != INVALID_SOCKET || g_thread != NULL;
    g_stop = 1;
    if (g_listen != INVALID_SOCKET) { closesocket(g_listen); g_listen = INVALID_SOCKET; }
    if (g_thread) { WaitForSingleObject(g_thread, 2000); CloseHandle(g_thread); g_thread = NULL; }
    if (started) WSACleanup();
}
