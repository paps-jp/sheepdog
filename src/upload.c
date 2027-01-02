/* Background uploader: durable disk spool (offline queue) drained by a worker
 * thread that batches alerts to POST /api/v1/alerts, retrying on failure, plus
 * a periodic heartbeat. Spool access is guarded by a critical section.
 *
 * An alert leaves the spool only after the server took it: a power cut or a
 * kill in the middle of a request can send a batch twice, never lose it. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <sddl.h>

#define SPOOL_MAX_BYTES (16 * 1024 * 1024)
#define BATCH 200
#define BATCH_MAX_BYTES (512 * 1024)   /* a request body a default reverse proxy (1 MB) still takes */
#define REJECT_RUN_MAX 20              /* this many alerts refused in a row: it is not the alerts */
#ifndef REJECT_HOLD_MS
#define REJECT_HOLD_MS (10 * 60 * 1000) /* ...so stop dropping for this long, then look again */
#endif

int g_uploader_on = 0;

static CRITICAL_SECTION g_cs;          /* the spool file */
static CRITICAL_SECTION g_flush_cs;    /* one sender at a time (the worker / the final drain) */
static HANDLE           g_thread;
static volatile LONG    g_stop;
static volatile LONG    g_gen;         /* bumped by every start: a worker left over from before steps down */
static int              g_batch = BATCH;
static int              g_single_run;
static int              g_reject_run;  /* alerts dropped one after the other with nothing accepted in between */
static ULONGLONG        g_reject_hold; /* tick until which refused alerts are kept instead of dropped */

int g_uploader_quick_stop;             /* the service: on stop, do not go one more round with the server */

/* the locks live for the whole process: a worker that is still inside a slow
 * request when the uploader is stopped must not find them destroyed */
static void locks_init(void) {
    static volatile LONG state;        /* 0 = no, 1 = being made, 2 = ready */
    if (InterlockedCompareExchange(&state, 1, 0) == 0) {
        InitializeCriticalSection(&g_cs);
        InitializeCriticalSection(&g_flush_cs);
        InterlockedExchange(&state, 2);
    }
    while (state != 2) Sleep(1);
}
static char             g_server[512];
static char             g_key[256];
/* This PC is used without registering (SD_LOCAL_KEY). What is found stays here: nothing is
 * queued, flush_locked() sends nothing whatever lies in the queue, no command is asked for, and
 * the only thing the server is told is which version and which rules this PC has. */
static int              g_local;
static int load_state(void) {
    if (state_load(g_server, sizeof g_server, g_key, sizeof g_key) != 0) return -1;
    g_local = sd_key_is_local(g_key);
    return 0;
}

static void spool_append(const char* line) {
    FILE* f;
    EnterCriticalSection(&g_cs);
    f = fopen(g_spool_path, "ab");
    if (f) {
        long sz;
        fseek(f, 0, SEEK_END);
        sz = ftell(f);
        if (sz < SPOOL_MAX_BYTES) { fputs(line, f); fputc('\n', f); }
        else {
            /* the server has been out of reach for a long time. The alert is still
             * in the local alert file; say (once a minute at most) that it will not be sent. */
            static ULONGLONG last_said;
            static unsigned  lost;
            ULONGLONG now = GetTickCount64();
            lost++;
            if (last_said == 0 || now - last_said >= 60000) {
                sd_log("upload: the queue is full (%d MB); %u alert(s) were not queued for the server",
                       SPOOL_MAX_BYTES / (1024 * 1024), lost);
                last_said = now ? now : 1;
                lost = 0;
            }
        }
        fclose(f);
    }
    LeaveCriticalSection(&g_cs);
}

void uploader_enqueue_json(const char* line) {
    if (g_uploader_on && !g_local) spool_append(line);
}

/* tell the tray whether alerts are stuck in the queue / whether the server
 * still accepts this PC's key. Written only when the value changes. */
static volatile LONG g_no_status;     /* the removal: do not write status.json (the folder is being deleted) */

static void note_pending(int pending) {
    static int last = -1;
    if (g_no_status || pending == last) return;
    last = pending;
    status_setv("pending", pending ? "1" : "0", NULL);
}

static void note_auth(int rejected) {
    static int last = -1;
    if (g_no_status || rejected == last) return;
    last = rejected;
    status_setv("auth", rejected ? "rejected" : "ok", NULL);
    if (rejected) sd_log("upload: the server rejects this PC's key (401). Re-run setup with a new code.");
}

/* Remove the batch the server answered for: the first n bytes, which must
 * still be exactly what was sent (a second sheepdog process started by hand on
 * the same queue, or anything else that rewrote it, must not make us delete
 * alerts that were never sent). Lines appended since then stay. Through a temp
 * file, so a crash leaves the old spool. 1 = removed, 0 = not. */
static int spool_drop_head(const char* sent, long n) {
    FILE* f;
    char* data = NULL;
    long fsize = 0;
    char tmp[MAX_PATH + 8];
    int done = 0, changed = 0;

    EnterCriticalSection(&g_cs);
    f = fopen(g_spool_path, "rb");
    if (f) {
        fseek(f, 0, SEEK_END); fsize = ftell(f); fseek(f, 0, SEEK_SET);
        if (fsize > 0) {
            data = (char*)malloc(fsize);
            if (data) fsize = (long)fread(data, 1, fsize, f);
        }
        fclose(f);
    }
    if (data && fsize >= n && memcmp(data, sent, (size_t)n) == 0) {
        snprintf(tmp, sizeof tmp, "%s.tmp", g_spool_path);
        f = fopen(tmp, "wb");
        if (f) {
            size_t want = (size_t)(fsize - n);
            size_t wrote = want ? fwrite(data + n, 1, want, f) : 0;
            if (fclose(f) == 0 && wrote == want)
                done = MoveFileExA(tmp, g_spool_path, MOVEFILE_REPLACE_EXISTING) != 0;
        }
        if (!done) {    /* no room for a second copy, or the rename was refused: in place */
            DeleteFileA(tmp);
            f = fopen(g_spool_path, "wb");
            if (f) {
                size_t want = (size_t)(fsize - n);
                size_t wrote = want ? fwrite(data + n, 1, want, f) : 0;
                if (fclose(f) == 0 && wrote == want) done = 1;
            }
        }
    } else {
        changed = 1;    /* not what we sent any more: whatever is there now was not sent by us */
    }
    LeaveCriticalSection(&g_cs);
    free(data);
    if (changed)    sd_log("upload: the queue changed while a batch was on its way; nothing was removed");
    else if (!done) sd_log("upload: could not take %ld sent byte(s) off the queue; trying again later", n);
    return done;
}

/* one drain step: 1 = the server answered for a batch (maybe more to do),
 * 0 = nothing queued, -1 = could not send (wait before the next try).
 * Call with g_flush_cs held. */
static int flush_locked(void) {
    char* data = NULL;
    char* body = NULL;
    char resp[256];
    long fsize = 0, rest_off = 0, i;
    int count = 0, bp = 0, more;
    long status = 0, rc;
    FILE* f;

    if (g_local) return 0;
    EnterCriticalSection(&g_cs);
    f = fopen(g_spool_path, "rb");
    if (f) {
        fseek(f, 0, SEEK_END); fsize = ftell(f); fseek(f, 0, SEEK_SET);
        if (fsize > 0) {
            data = (char*)malloc(fsize + 1);
            if (data) { fsize = (long)fread(data, 1, fsize, f); data[fsize] = 0; }
        }
        fclose(f);
    }
    LeaveCriticalSection(&g_cs);
    if (!data || fsize == 0) { free(data); note_pending(0); return 0; }

    /* up to g_batch lines, and not more bytes than a proxy in front of the server takes */
    rest_off = fsize;
    for (i = 0; i < fsize; i++) {
        if (data[i] != '\n') continue;
        count++;
        if (count == g_batch || (i + 1 >= BATCH_MAX_BYTES && count >= 1)) { rest_off = i + 1; break; }
    }
    if (rest_off == fsize && data[fsize - 1] != '\n') count++;   /* a last line cut short by a crash */
    more = rest_off < fsize;

    /* build {"alerts":[ obj,obj,... ]} from the first rest_off bytes */
    body = (char*)malloc(rest_off + 32);
    if (!body) { free(data); return -1; }
    bp = snprintf(body, rest_off + 32, "{\"alerts\":[");
    for (i = 0; i < rest_off; i++) {
        char c = data[i];
        if (c == '\r') continue;
        if (c == '\n') body[bp++] = ',';
        else body[bp++] = c;
    }
    while (bp > 0 && body[bp - 1] == ',') bp--;
    body[bp++] = ']'; body[bp++] = '}'; body[bp] = 0;

    {
        char url[600];
        sd_join_url(url, sizeof url, g_server, "/api/v1/alerts");
        resp[0] = 0;
        rc = http_post_json(url, g_key, body, &status, resp, sizeof resp);
    }
    free(body);

    /* 2xx from something that is not our server (a hotel or office sign-in
     * page answers 200 to everything) must not empty the queue */
    if (rc == 0 && status >= 200 && status < 300 && !strstr(resp, "\"stored\"")) {
        sd_log("upload: %ld, but not our server's answer; %d alert(s) stay queued", status, count);
        free(data);
        note_pending(1);
        return -1;
    }
    if (rc == 0 && status >= 200 && status < 300) {
        int dropped = spool_drop_head(data, rest_off);
        free(data);
        if (!dropped) return -1;        /* sent, but still on the queue: do not send it again at once */
        note_auth(0);
        if (!more) note_pending(0);
        g_reject_run = 0;
        g_reject_hold = 0;
        if (g_batch == 1 && ++g_single_run >= BATCH) { g_batch = BATCH; g_single_run = 0; }
        return 1;
    }
    if (rc == 0 && status == 401) note_auth(1);
    /* the server will never take this (malformed / too large): retrying it
     * forever would block every later alert behind it. One bad line must not
     * take 199 good ones with it, so a refused batch is sent again one alert
     * at a time and only the alert refused on its own is dropped. */
    if (rc == 0 && (status == 400 || status == 413 || status == 422)) {
        int dropped;
        if (count > 1) {
            sd_log("upload: server %ld for a batch of %d; sending them one at a time", status, count);
            g_batch = 1;
            g_single_run = 0;
            free(data);
            return 1;
        }
        /* alert after alert refused, none accepted: the fault is probably not
         * in the alerts (a proxy, a server that changed). Keep them for a
         * while instead of emptying the queue one alert at a time; after that
         * the same number may go again, so a run of alerts that really are
         * bad cannot block the queue for good. */
        if (g_reject_run >= REJECT_RUN_MAX) {
            ULONGLONG now = GetTickCount64();
            if (!g_reject_hold) {
                g_reject_hold = now + REJECT_HOLD_MS;
                sd_log("upload: the server refuses every alert (%ld); keeping the rest queued for now", status);
            }
            if (now < g_reject_hold) {
                free(data);
                note_pending(1);
                return -1;
            }
            g_reject_hold = 0;
            g_reject_run = 0;
        }
        g_reject_run++;
        sd_log("upload: server %ld, dropped an alert it will not accept", status);
        dropped = spool_drop_head(data, rest_off);
        free(data);
        return dropped ? 1 : -1;
    }
    free(data);
    note_pending(1);
    if (status) sd_log("upload: server %ld, %d alert(s) stay queued", status, count);
    return -1;
}

static int flush_once(void) {
    int r;
    EnterCriticalSection(&g_flush_cs);
    r = flush_locked();
    LeaveCriticalSection(&g_flush_cs);
    return r;
}

/* nothing is waiting to be sent */
static int spool_empty(void) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    int empty;
    EnterCriticalSection(&g_cs);
    empty = !GetFileAttributesExA(g_spool_path, GetFileExInfoStandard, &d) || (d.nFileSizeLow == 0 && d.nFileSizeHigh == 0);
    LeaveCriticalSection(&g_cs);
    return empty;
}

/* The answer says whether the console still holds an important notice of this PC that nobody
 * has dealt with ("open_important", the same thing its list shows). The PC's own warning stays
 * up for as long (status_attention), so this is what takes it down again.
 *   "1" is taken as it is.
 *   "0" is true of what the server has, so it is taken only when nothing was waiting to be sent
 *       before the question and nothing is now: then it covers everything found here up to the
 *       question (less the moment between noting a detection and queueing it). Otherwise the
 *       last word stands, and so does the warning for what was found since.
 *   An older server does not say: the word is forgotten, and the 24 hours are back. */
static void note_open(const char* resp, long long asked_at, int was_empty) {
    char v[8], was[8], hi[32], oat[32], at[32];
    if (g_no_status) return;
    status_get("open", was, sizeof was);
    if (!sd_json_str(resp, "open_important", v, sizeof v)) {
        if (was[0]) status_setv("open", "", "open_at", "", NULL);
        return;
    }
    if (v[0] == '1') {
        if (strcmp(was, "1") != 0) status_setv("open", "1", NULL);
        return;
    }
    if (!was_empty || !spool_empty()) return;
    status_get("last_high_at", hi, sizeof hi);
    status_get("open_at", oat, sizeof oat);
    if (strcmp(was, "0") == 0 && _strtoi64(hi, NULL, 10) <= _strtoi64(oat, NULL, 10)) return;   /* nothing it would change */
    snprintf(at, sizeof at, "%lld", asked_at - 2);
    status_setv("open", "0", "open_at", at, NULL);
}

/* Whether the server calls the rules this PC has the newest ("rules_current"). The page says
 * "Up to date" only on that word; a server that does not say it takes the word back. */
static void note_rules(const char* resp) {
    char v[8], was[40];
    const char* now = sd_json_str(resp, "rules_current", v, sizeof v) && strcmp(v, "1") == 0 ? g_rules_version : "";
    if (g_no_status) return;
    status_get("rules_ok", was, sizeof was);
    if (strcmp(was, now) != 0) status_setv("rules_ok", now, NULL);
}

static void heartbeat(void) {
    char url[600], body[600];
    static char resp[32768];            /* one heartbeat at a time; the lists of devices and of scripts are in it */
    static char settled[SD_SETTLED_MAX];
    long long asked_at;
    int was_empty;
    char name[400], phone[200], notice[500], nat[32], at[32], sensor[16], esensor[40], erules[80];
    char hw[SD_DEVICE_ID_LEN + 1], os_id[SD_DEVICE_ID_LEN + 1];
    long status = 0;
    sd_join_url(url, sizeof url, g_server, "/api/v1/heartbeat");
    sd_json_escape(esensor, sizeof esensor, status_sensor(sensor, sizeof sensor));
    sd_json_escape(erules, sizeof erules, g_rules_version);
    /* which machine this is: a copy of this PC made after it was registered reports with the
     * same key, and this is how the server notices that there are two */
    sd_device_ids(hw, os_id);
    snprintf(body, sizeof body,
             "{\"version\":\"%s\",\"sensor\":\"%s\",\"isolated\":%s,\"rules\":\"%s\",\"update\":\"%s\","
             "\"hw\":\"%s\",\"os_id\":\"%s\",\"netpolicy\":1,\"settled\":3,\"gate\":1}",     /* netpolicy: "say what is to be done about unknown devices"; settled: "say what became of this PC's detections", with the times; gate: "scripts can be stopped before they run here" (gatekeep.c) */
             SD_VERSION, esensor, isolate_applied() ? "true" : "false", erules, update_error_word(), hw, os_id);
    resp[0] = 0;
    asked_at = sd_unix_now();
    was_empty = spool_empty();
    if (http_post_json(url, g_key, body, &status, resp, sizeof resp) != 0) return;
    if (status == 401) note_auth(1);
    if (status != 200 || !strstr(resp, "\"ok\"")) return;   /* not our server's answer */
    note_auth(0);
    note_rules(resp);
    note_open(resp, asked_at, was_empty);
    /* what became of this PC's detections at the console, for the PC's own list (recent.c) */
    {   /* (an answer that was cut short - it does not end as one - would be taken for a shorter list: what is kept stays) */
        size_t rl = strlen(resp);
        while (rl && (resp[rl - 1] == ' ' || resp[rl - 1] == '\r' || resp[rl - 1] == '\n')) rl--;
        if (rl && resp[rl - 1] == '}') sd_settled_keep(sd_json_str(resp, "settled", settled, sizeof settled) ? settled : NULL);
    }
    /* cache who to call, so the endpoint can show it while offline or isolated */
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    if (sd_json_str(resp, "contact_name", name, sizeof name) &&
        sd_json_str(resp, "contact_phone", phone, sizeof phone)) {
        /* a message from the contact is in the answer for as long as it is up: absent = taken down */
        if (!sd_json_str(resp, "notice", notice, sizeof notice)) notice[0] = 0;
        if (!notice[0] || !sd_json_str(resp, "notice_at", nat, sizeof nat) || _strtoi64(nat, NULL, 10) <= 0)
            notice[0] = 0, nat[0] = 0;
        /* one person's own PCs (a newer console says; an older one does not, and nothing changes) */
        char solo[8] = "", inv[8] = "";
        sd_json_str(resp, "solo", solo, sizeof solo);
        sd_json_str(resp, "ai_invite", inv, sizeof inv);
        status_setv("server_ok", at, "contact_name", name, "contact_phone", phone,
                    "notice", notice, "notice_at", nat,
                    "solo", strcmp(solo, "1") == 0 ? "1" : "", "ai_invite", strcmp(inv, "1") == 0 ? "1" : "", NULL);
    } else
        status_setv("server_ok", at, NULL);   /* older server: no contact fields */
    sd_modules_heartbeat(resp, g_server, g_key);   /* the parts hear the answer: a newer installer or newer rules, when the server offers them */
}

/* ---- used without registering ---- */
#define LOCAL_EVERY_MS (60 * 60 * 1000)     /* asked for updates this often... */
#define LOCAL_RETRY_MS (5 * 60 * 1000)      /* ...or sooner, when there was no answer or something was on offer */

/* Is there anything newer? The version and the rules are all that is told. Returns how long to
 * wait before asking again. */
static ULONGLONG local_heartbeat(void) {
    char url[600], body[200], erules[80], at[32], v[40];
    static char resp[4096];
    long status = 0;
    sd_join_url(url, sizeof url, g_server, "/api/v1/updates");
    sd_json_escape(erules, sizeof erules, g_rules_version);
    snprintf(body, sizeof body, "{\"version\":\"%s\",\"rules\":\"%s\"}", SD_VERSION, erules);
    resp[0] = 0;
    if (http_post_json(url, g_key, body, &status, resp, sizeof resp) != 0) return LOCAL_RETRY_MS;
    if (status != 200 || !sd_json_str(resp, "updates", v, sizeof v)) {      /* not our server's answer, or an older one */
        sd_log("updates: the server answered %ld; asking again later", status);
        return LOCAL_RETRY_MS;
    }
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    status_setv("server_ok", at, NULL);
    note_rules(resp);
    sd_modules_heartbeat(resp, g_server, g_key);
    return sd_json_str(resp, "upd_version", v, sizeof v) || sd_json_str(resp, "rules_version", v, sizeof v) ? LOCAL_RETRY_MS : LOCAL_EVERY_MS;
}

/* "All of it is dealt with", said by the person at this PC: there is nobody else to say it. The
 * lines of the history are marked as they would be by the console's word (recent.c), and the
 * warning goes down until something new is found. */
static int local_dealt(void) {
    SdRecent* rc = (SdRecent*)malloc(SD_RECENT_MAX * sizeof *rc);
    char* text = (char*)malloc(SD_SETTLED_MAX);
    char at[32], n8[16];
    long long now = sd_unix_now();
    int i, n = 0, len = 0, marked = 0;
    if (rc && text) {
        text[0] = 0;
        n = recent_load(rc, SD_RECENT_MAX);
        sd_settled_mark(rc, n);
        for (i = 0; i < n && len < SD_SETTLED_MAX - 48; i++) {
            if (!rc[i].ts[0] || rc[i].t > now) continue;
            if (!SD_RES_IS(rc[i].res)) { rc[i].res = 'u'; rc[i].got = rc[i].t; rc[i].judged = now; marked++; }
            len += snprintf(text + len, SD_SETTLED_MAX - len, "%s%c%016llx.%llx.%llx", len ? " " : "", rc[i].res,
                            sd_settled_key(rc[i].ts, rc[i].id), rc[i].got, rc[i].judged);
        }
        sd_settled_keep(text);
    }
    free(rc); free(text);
    snprintf(at, sizeof at, "%lld", now);
    snprintf(n8, sizeof n8, "%d", marked);
    status_setv("open", "0", "open_at", at, "dealt_at", at, "dealt", n8, NULL);
    sd_log("all dealt with: %d marked on this PC (asked for on its own page)", marked);
    return 1;
}

/* What the page is told about a PC like this, once at the start; and that it is over, when the PC
 * was registered since. What a console said before (a contact, a refusal) is no longer true. */
static void local_note(void) {
    char was[8], open[8], at[32];
    status_get("local", was, sizeof was);
    if (!g_local) {
        if (was[0]) status_setv("local", "", "solo", "", "open", "", "open_at", "", "purpose", "", NULL);
        return;
    }
    if (!was[0]) status_setv("purpose", "", "purpose_ask", "", "purpose_wish", "", "purpose_held", "", NULL);       /* (what a server held is not this PC's own answer) */
    if (!was[0]) DeleteFileA(g_spool_path);         /* queued for a server that is not to have it any more */
    status_setv("local", "1", "solo", "1", "ai_invite", "", "share", "", "contact_name", "", "contact_phone", "",
                "notice", "", "notice_at", "", "auth", "", "pending", "", NULL);
    status_get("open", open, sizeof open);
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    if (!open[0]) status_setv("open", "0", "open_at", at, NULL);     /* from here on a warning stays until it is dealt with */
}

/* ---- diagnostic information, sent when the person at the PC asks for it on the PC's own page ----
 * What goes: how this program is set up and doing (version, rules, sensor, server, status.json)
 * and the end of its own log. Nothing about what the person does with the PC, and not what
 * posture.c found: the page says that stays on the PC. */
#define DIAG_LOG_BYTES   14000
#define DIAG_REPORT_MAX  22000     /* the server takes 24000 characters */
#define DIAG_EVERY_MS    20000
static HANDLE g_diag_evt;

static int diag_put(char* out, int cap, int n, const char* fmt, ...) {
    va_list ap;
    int k;
    if (n >= cap - 1) return n;
    va_start(ap, fmt);
    k = vsnprintf(out + n, cap - n, fmt, ap);
    va_end(ap);
    if (k < 0 || k >= cap - n) return cap - 1;
    return n + k;
}

static int diag_file(char* out, int cap, int n, const char* title, const char* path, long maxbytes) {
    char* d = path && path[0] ? sd_file_tail(path, maxbytes) : NULL;
    const char* p = d;
    n = diag_put(out, cap, n, "--- %s ---\n", title);
    if (!d) return diag_put(out, cap, n, "(none)\n");
    if ((long)strlen(d) >= maxbytes) {          /* cut somewhere: start at a whole line */
        const char* nl = strchr(d, '\n');
        if (nl) p = nl + 1;
    }
    n = diag_put(out, cap, n, "%s%s", p, (*p && p[strlen(p) - 1] != '\n') ? "\n" : "");
    free(d);
    return n;
}

static int diag_report(char* out, int cap) {
    char sensor[16], when[40];
    SYSTEMTIME t;
    OSVERSIONINFOEXW os;
    typedef LONG (WINAPI *RtlGetVersion_t)(OSVERSIONINFOEXW*);
    RtlGetVersion_t get = (RtlGetVersion_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
    int n = 0;
    GetSystemTime(&t);
    snprintf(when, sizeof when, "%04d-%02d-%02dT%02d:%02d:%02dZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    memset(&os, 0, sizeof os); os.dwOSVersionInfoSize = sizeof os;
    if (get) get(&os);
    n = diag_put(out, cap, n, "sheepdog diagnostic information\ntime: %s\nversion: %s\nrules: %s\nsensor: %s\n"
                 "isolated: %s\nserver: %s\nlast update problem: %s\nwindows: %lu.%lu.%lu\nup for: %llu min\n",
                 when, SD_VERSION, g_rules_version[0] ? g_rules_version : "-", status_sensor(sensor, sizeof sensor),
                 isolate_applied() ? "yes" : "no", g_server, update_error_word()[0] ? update_error_word() : "-",
                 os.dwMajorVersion, os.dwMinorVersion, os.dwBuildNumber, GetTickCount64() / 60000ULL);
    n = diag_file(out, cap, n, "status.json", g_status_path, 3000);
    n = diag_file(out, cap, n, "sheepdog.log (the end)", sd_log_path(), DIAG_LOG_BYTES);
    return n;
}

/* as a JSON string: line breaks stay line breaks; bytes that are not UTF-8 (a path in the ANSI code
 * page in the log) become '?', because the server refuses a body that is not UTF-8 */
static int diag_escape(char* out, int cap, const char* in) {
    const unsigned char* p = (const unsigned char*)in;
    int o = 0;
    while (*p && o < cap - 8) {
        unsigned char c = *p;
        int more = c < 0x80 ? 0 : (c >= 0xC2 && c <= 0xDF) ? 1 : (c >= 0xE0 && c <= 0xEF) ? 2 : (c >= 0xF0 && c <= 0xF4) ? 3 : -1;
        int i, good = more >= 0;
        for (i = 1; good && i <= more; i++) if ((p[i] & 0xC0) != 0x80) good = 0;
        if (good && more == 2 && ((c == 0xE0 && p[1] < 0xA0) || (c == 0xED && p[1] > 0x9F))) good = 0;   /* overlong, surrogates */
        if (good && more == 3 && ((c == 0xF0 && p[1] < 0x90) || (c == 0xF4 && p[1] > 0x8F))) good = 0;
        if (!good)                       { out[o++] = '?'; p++; }
        else if (more)                   { for (i = 0; i <= more; i++) out[o++] = (char)p[i]; p += more + 1; }
        else if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = (char)c; p++; }
        else if (c == '\n')              { out[o++] = '\\'; out[o++] = 'n'; p++; }
        else if (c == '\r')              { p++; }
        else if (c < 0x20 || c == 0x7F)  { out[o++] = ' '; p++; }
        else                             { out[o++] = (char)c; p++; }
    }
    out[o] = 0;
    return o;
}

/* 1 = the server has it. The result is in status.json either way: the page is waiting for it. */
static int send_diag(void) {
    char url[600], at[32], resp[256];
    int cap = DIAG_REPORT_MAX * 2 + 64, n, ok = 0;
    long status = 0;
    char *rep, *body;
    if (g_local) return 0;                  /* the page does not offer it; the event can be signalled all the same */
    rep = (char*)malloc(DIAG_REPORT_MAX);
    body = (char*)malloc((size_t)cap);
    if (rep && body) {
        diag_report(rep, DIAG_REPORT_MAX);
        n = snprintf(body, cap, "{\"report\":\"");
        n += diag_escape(body + n, cap - n - 4, rep);
        memcpy(body + n, "\"}", 3);
        sd_join_url(url, sizeof url, g_server, "/api/v1/diag");
        resp[0] = 0;
        ok = http_post_json(url, g_key, body, &status, resp, sizeof resp) == 0 && status == 200 && strstr(resp, "\"ok\"") != NULL;
    }
    free(rep); free(body);
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    status_setv("diag_at", at, "diag", ok ? "ok" : "fail", NULL);
    if (ok) sd_log("diagnostic information: sent to the server (asked for on this PC's own page)");
    else    sd_log("diagnostic information: could not be sent (server %ld)", status);
    return ok;
}

static void diag_listen(void) {
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    if (g_diag_evt) return;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(SD_DIAG_EVENT_SDDL, SDDL_REVISION_1, &sd, NULL)) return;
    sa.lpSecurityDescriptor = sd;
    g_diag_evt = CreateEventA(&sa, FALSE, FALSE, SD_DIAG_EVENT_NAME);
    if (g_diag_evt && GetLastError() == ERROR_ALREADY_EXISTS) {
        /* made by someone else before us (any user can): not ours, and it may be left signalled */
        sd_log("upload: an object named %s existed already; diagnostic information cannot be asked for", SD_DIAG_EVENT_NAME);
        CloseHandle(g_diag_evt);
        g_diag_evt = NULL;
    }
    LocalFree(sd);
}

static int diag_asked(void) {
    return g_diag_evt && WaitForSingleObject(g_diag_evt, 0) == WAIT_OBJECT_0;
}

/* ---- "all of it is dealt with", asked on the PC's own page (one person's own PC) ----
 * The same way in as the diagnostic information: an event any signed-in user may signal and
 * nothing else. What a signal can cause: the server is asked to mark this PC's open notices as
 * dealt with, which it does only for an organization of one person. */
#define DEALT_EVERY_MS 20000
static HANDLE g_dealt_evt;
static void dealt_listen(void) {
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    if (g_dealt_evt) return;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(SD_DIAG_EVENT_SDDL, SDDL_REVISION_1, &sd, NULL)) return;
    sa.lpSecurityDescriptor = sd;
    g_dealt_evt = CreateEventA(&sa, FALSE, FALSE, SD_DEALT_EVENT_NAME);
    if (g_dealt_evt && GetLastError() == ERROR_ALREADY_EXISTS) {
        /* made by someone else before us: not ours, and it may be left signalled */
        sd_log("upload: an object named %s existed already; the page cannot ask for \"all dealt with\"", SD_DEALT_EVENT_NAME);
        CloseHandle(g_dealt_evt);
        g_dealt_evt = NULL;
    }
    LocalFree(sd);
}
static int dealt_asked(void) {
    return g_dealt_evt && WaitForSingleObject(g_dealt_evt, 0) == WAIT_OBJECT_0;
}
/* 1 = the server did it. The result is in status.json either way: the page is waiting for it. */
static int send_dealt(void) {
    char url[600], at[32], resp[256], n[16];
    long status = 0;
    int ok;
    if (g_local) return local_dealt();
    sd_join_url(url, sizeof url, g_server, "/api/v1/dealt");
    resp[0] = 0; n[0] = 0;
    ok = http_post_json(url, g_key, "{}", &status, resp, sizeof resp) == 0 && status == 200
         && sd_json_str(resp, "n", n, sizeof n) && n[0] >= '0' && n[0] <= '9';
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    status_setv("dealt_at", at, "dealt", ok ? n : "fail", NULL);
    if (ok) sd_log("all dealt with: the server marked %s (asked for on this PC's own page)", n);
    else    sd_log("all dealt with: the server did not do it (%ld)", status);
    return ok;
}

/* find `"key":"value"` or `"key":number` and copy the raw token to out. */
static int json_field(const char* p, const char* end, const char* key,
                      char* out, int outsz) {
    char pat[64];
    const char* q;
    int i = 0;
    snprintf(pat, sizeof pat, "\"%s\"", key);
    q = strstr(p, pat);
    if (!q || q >= end) return 0;
    q = strchr(q + strlen(pat), ':');
    if (!q || q >= end) return 0;
    q++;
    while (q < end && (*q == ' ' || *q == '\t')) q++;
    if (q < end && *q == '"') {
        q++;
        while (q < end && *q != '"' && i < outsz - 1) {
            if (*q == '\\' && q + 1 < end) q++;
            out[i++] = *q++;
        }
    } else {
        while (q < end && (*q >= '0' && *q <= '9') && i < outsz - 1) out[i++] = *q++;
    }
    out[i] = 0;
    return 1;
}

/* The } that ends the object beginning at p ('{'), NULL when it is cut off. A brace inside a
 * string does not count: the place of a file may well have one (C:\Temp\{1F2E...}\a.exe). */
static const char* json_obj_end(const char* p, const char* end) {
    int in = 0, depth = 0;
    for (; p < end; p++) {
        if (in) { if (*p == '\\' && p + 1 < end) p++; else if (*p == '"') in = 0; }
        else if (*p == '"') in = 1;
        else if (*p == '{') depth++;
        else if (*p == '}' && --depth == 0) return p;
    }
    return NULL;
}

/* A part's answer to a command, sent to the server as that command's data: the rows of a list,
 * the lines of the record that were found. Only ever an answer to a command, so nothing of
 * it leaves this PC unasked. 0 = sent, and *status is what the server said. */
int uploader_command_data(const char* id, const char* body, long* status) {
    char url[700];
    if (g_local) return -1;                 /* nobody can have asked */
    snprintf(url, sizeof url, "%s/api/v1/commands/%s/data", g_server, id);
    return http_request_json("POST", url, g_key, body, status, NULL, 0);
}

/* Ask the server for pending commands, have the part each belongs to carry it out (modules.c),
 * report the result. */
static void poll_commands(void) {
    char url[600];
    static char resp[32768];        /* one worker at a time; the server hands out at most ten commands at once */
    long status = 0;
    const char* p;
    const char* end;

    sd_join_url(url, sizeof url, g_server, "/api/v1/commands/pending");
    if (http_request_json("GET", url, g_key, NULL, &status, resp, sizeof resp) != 0) return;
    if (status != 200 || !resp[0] || resp[0] != '[') return;

    p = resp; end = resp + strlen(resp);
    while (p < end && (p = strchr(p, '{')) != NULL) {
        const char* obj_end = json_obj_end(p, end);
        char id[16] = {0}, kind[32] = {0}, args[1024] = {0};
        char patch[512];
        long ps = 0;
        char purl[700];
        const char* result = "ok";
        const char* state  = "done";

        if (!obj_end) break;
        json_field(p, obj_end, "id",   id,   sizeof id);
        json_field(p, obj_end, "kind", kind, sizeof kind);
        json_field(p, obj_end, "args", args, sizeof args);
        /* the id goes into the address the result is sent to: a number, or it is not a command */
        if (!id[0] || strspn(id, "0123456789") != strlen(id)) { p = obj_end + 1; continue; }

        /* the words looked for and the names of files stay out of the log (it can be sent as
         * diagnostics): only a kind that says its args may stand there has them written */
        const SdCommandKind* ck = sd_modules_command(kind);
        char detail[200] = {0};
        if (ck && ck->log_args) sd_log("remote command id=%s kind=%s args=%s", id, kind, args);
        else sd_log("remote command id=%s kind=%s", id, kind);

        /* the part that answers this kind does it, and says what came of it (modules.c) */
        if (!ck) { state = "failed"; result = "unknown kind"; }
        else {
            if (ck->run(id, args, detail, sizeof detail) != 0) state = "failed";
            result = detail[0] ? detail : "ok";
        }

        snprintf(patch, sizeof patch, "{\"state\":\"%s\",\"result\":\"%s\"}", state, result);
        snprintf(purl, sizeof purl, "%s/api/v1/commands/%s", g_server, id);
        http_request_json("PATCH", purl, g_key, patch, &ps, NULL, 0);

        p = obj_end + 1;
    }
}

static DWORD WINAPI up_thread(LPVOID arg) {
    ULONGLONG last_hb = 0;
    ULONGLONG last_cmd = 0;
    ULONGLONG last_diag = 0, last_dealt = 0, wait_hb = 0;
    int want_diag = 0, want_dealt = 0;
    LONG gen = (LONG)(LONG_PTR)arg;
#define UP_DONE() (g_stop || gen != g_gen)   /* stopped, or a newer worker took over */
    while (!UP_DONE()) {
        int r;
        ULONGLONG now, began = GetTickCount64();
        /* a long queue is sent in slices of a few seconds, so that the heartbeat and
         * above all the commands (isolate, kill) are never kept waiting behind it */
        do { r = flush_once(); } while (r == 1 && !UP_DONE() && GetTickCount64() - began < 4000);
        now = GetTickCount64();
        if (g_local) {
            if (!UP_DONE() && now - last_hb >= wait_hb) { wait_hb = local_heartbeat(); last_hb = now; }
        } else {
            if (!UP_DONE() && now - last_hb  > 60000) { heartbeat();      last_hb  = now; }
            if (!UP_DONE() && now - last_cmd > 10000) { poll_commands();  last_cmd = now; }
        }
        if (!UP_DONE() && (want_diag || diag_asked())) {
            want_diag = 0;
            if (!last_diag || now - last_diag >= DIAG_EVERY_MS) { send_diag(); last_diag = GetTickCount64(); if (!last_diag) last_diag = 1; }
        }
        /* asked only when everything found here has been sent (r != 1): what the server marks is what it has */
        if (!UP_DONE() && r != 1 && (want_dealt || dealt_asked())) {
            want_dealt = 0;
            if (!last_dealt || now - last_dealt >= DEALT_EVERY_MS) {
                if (send_dealt() && !g_local) last_hb = 0;        /* the next turn asks at once whether anything is still open */
                last_dealt = GetTickCount64(); if (!last_dealt) last_dealt = 1;
                continue;
            }
        }
        if (r == 1) continue;                                          /* more queued: no pause */
        { int k; for (k = 0; k < 25 && !UP_DONE() && !want_diag && !want_dealt; k++) { Sleep(200); want_diag = diag_asked(); want_dealt = dealt_asked(); } }  /* ~5s */
    }
#undef UP_DONE
    return 0;
}

int g_offline;   /* --offline: never talk to the server (rule tests) */

static DWORD WINAPI flush_all_thread(LPVOID arg) {
    int r, n = 0;
    (void)arg;
    do { r = flush_once(); } while (r == 1 && ++n < 200);
    return 0;
}

/* For the removal, after the service has stopped: the queue (g_spool_path) is
 * about to be deleted with its folder, so try once to send it. The caller is
 * held up for max_ms at most; a request still on its way after that is left
 * to finish or not, and can no longer touch the queue. (With a driver older
 * than 1.0.2.0 and the PC isolated, the server is out of reach here and the
 * queue is lost: the isolation is only lifted by the step after this one.) */
void uploader_flush_bounded(int max_ms) {
    HANDLE t;
    if (g_offline || g_uploader_on) return;
    if (GetFileAttributesA(g_spool_path) == INVALID_FILE_ATTRIBUTES) return;
    if (load_state() != 0 || g_local) return;
    locks_init();
    InterlockedExchange(&g_no_status, 1);
    t = CreateThread(NULL, 0, flush_all_thread, NULL, 0, NULL);
    if (!t) return;
    if (WaitForSingleObject(t, (DWORD)max_ms) != WAIT_OBJECT_0) {
        sd_log("upload: the server did not answer within %d s; what was still queued is not sent", max_ms / 1000);
        /* The thread is left behind. Take the queue's name away under its lock:
         * every access to the queue is inside g_cs, so from here on the thread
         * can neither read it nor write it back into the folder being deleted. */
        EnterCriticalSection(&g_cs);
        g_spool_path[0] = 0;
        LeaveCriticalSection(&g_cs);
    }
    CloseHandle(t);
}

int uploader_start(void) {
    if (g_offline) return -1;
    if (g_uploader_on) return 0;        /* already running */
    if (load_state() != 0) {
        g_uploader_on = 0;
        return -1;  /* not enrolled -> local-only */
    }
    locks_init();
    local_note();
    diag_listen();
    dealt_listen();
    g_stop = 0;
    g_thread = CreateThread(NULL, 0, up_thread, (LPVOID)(LONG_PTR)InterlockedIncrement(&g_gen), 0, NULL);
    if (!g_thread) { g_uploader_on = 0; return -1; }
    g_uploader_on = 1;
    sd_log("remote uploader active -> %s (spool %s)", g_server, g_spool_path);
    return 0;
}

void uploader_stop(void) {
    int r, guard = 0;
    if (!g_uploader_on) return;
    g_stop = 1;
    g_uploader_on = 0;      /* nothing more is queued from here on */
    if (g_thread) {
        if (WaitForSingleObject(g_thread, 8000) != WAIT_OBJECT_0)
            sd_log("upload: the worker is still waiting for the server; what is queued stays on disk for the next start");
        CloseHandle(g_thread);
        g_thread = NULL;
    }
    /* final drain (so `sheepdog test` delivers what it found before it exits) -
     * not for the service, which must stop promptly: its queue stays on disk for
     * the next start. And not while the worker is still inside a request. */
    if (!g_uploader_quick_stop && TryEnterCriticalSection(&g_flush_cs)) {
        do { r = flush_locked(); } while (r == 1 && ++guard < 10000);
        LeaveCriticalSection(&g_flush_cs);
    }
}

/* A detection as the server gets it: with what sheepdog did about the program (SD_ACT_*), which the
 * server cannot know otherwise. Nothing was done = nothing is said. */
int upload_alert_json(char* buf, int bufsz, const SdRule* r, const SdEvent* e, int act) {
    int len = sd_format_alert_json(buf, bufsz - 16, r, e);
    if (act != SD_ACT_NONE && len > 1 && buf[len - 1] == '}')
        len += snprintf(buf + len - 1, 16, ",\"act\":%d}", act) - 1;
    return len;
}

/* ---- as a part (modules.c): a detection is queued for the server ---- */
static void upload_on_alert(const SdRule* r, const SdEvent* e, int act) {
    char* j;
    if (!g_uploader_on || g_local) return;
    j = (char*)malloc(SD_ALERT_JSON_MAX);
    if (!j) return;
    upload_alert_json(j, SD_ALERT_JSON_MAX, r, e, act);
    uploader_enqueue_json(j);
    free(j);
}
const SdModule sd_mod_upload = { "upload", NULL, NULL, upload_on_alert };
