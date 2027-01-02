/* The upload queue (src\upload.c) against a server played by this test: an
 * alert leaves the queue only when the server said it has it, and nothing
 * that was not sent is ever removed. No network: http.c is replaced below. */
#define REJECT_HOLD_MS 1500
#define SD_DIAG_EVENT_NAME "Global\\sheepdog-diag-test"
#define SD_DEALT_EVENT_NAME "Global\\sheepdog-dealt-test"
#include "../../src/upload.c"
#include "t.h"
#include <aclapi.h>

enum { SRV_OK, SRV_PORTAL, SRV_DOWN, SRV_REFUSE_BAD, SRV_REFUSE_ALL };
static int g_srv = SRV_OK, g_calls, g_delivered, g_refused_single;
static void (*g_during)(void);          /* something that happens while the request is on its way */
static char g_heartbeat_body[512];      /* what the last heartbeat said */
static const char* g_heartbeat_answer;  /* what the server answers a heartbeat with; NULL = as before */
static char g_diag_body[DIAG_REPORT_MAX * 2 + 64];   /* what was sent as diagnostic information */
static int g_diag_calls;
static int g_dealt_calls;
static int g_share_calls;
static char g_share_body[64];
static int g_use_calls;
static char g_use_body[64];
static const char* g_use_answer = "{\"ok\":true,\"purpose\":\"2\",\"purpose_wish\":\"\",\"purpose_ask\":\"0\"}";
static const char* g_share_answer = "{\"ok\":true,\"share\":\"1\"}";
static const char* g_dealt_answer = "{\"ok\":true,\"n\":\"3\"}";
static const char* g_updates_answer;    /* what a PC used without registering is answered */
static char g_updates_body[512];
static const char* g_commands;          /* what the server answers "which commands wait"; NULL = as before */
static char g_patched[4096];            /* what was reported back about commands: "<address> <body>\n" each */

static int alerts_in(const char* body) {
    int n = 0; const char* p = body;
    while ((p = strstr(p, "{\"time\"")) != NULL) { n++; p++; }
    return n;
}
void sd_join_url(char* out, int sz, const char* server, const char* path) { snprintf(out, sz, "%s%s", server, path); }
int http_request_json(const char* method, const char* url, const char* bearer,
                      const char* body, long* out_status, char* resp, int resp_sz) {
    int n = body ? alerts_in(body) : 0;
    (void)bearer;
    if (g_commands && strstr(url, "/api/v1/commands/pending")) {
        if (out_status) *out_status = 200;
        snprintf(resp, resp_sz, "%s", g_commands);
        return 0;
    }
    if (strcmp(method, "PATCH") == 0 && strstr(url, "/api/v1/commands/")) {
        size_t at = strlen(g_patched);
        snprintf(g_patched + at, sizeof g_patched - at, "%s %s\n", strstr(url, "/api/v1/commands/") + 17, body ? body : "");
        if (out_status) *out_status = 200;
        if (resp && resp_sz > 0) resp[0] = 0;
        return 0;
    }
    if (body && strstr(url, "/api/v1/heartbeat")) snprintf(g_heartbeat_body, sizeof g_heartbeat_body, "%s", body);
    if (body && strstr(url, "/api/v1/updates")) {
        snprintf(g_updates_body, sizeof g_updates_body, "%s", body);
        if (g_srv == SRV_OK) { g_calls++; *out_status = 200; snprintf(resp, resp_sz, "%s", g_updates_answer); return 0; }
    }
    g_calls++;
    if (out_status) *out_status = 0;
    if (resp && resp_sz > 0) resp[0] = 0;
    if (g_during) { void (*f)(void) = g_during; g_during = NULL; f(); }
    if (g_srv == SRV_DOWN) return -1;
    if (body && strstr(url, "/api/v1/share")) {
        g_share_calls++;
        snprintf(g_share_body, sizeof g_share_body, "%s", body);
        if (g_srv == SRV_REFUSE_ALL) { *out_status = 403; snprintf(resp, resp_sz, "{\"detail\":\"not for this PC\"}"); return 0; }
        *out_status = 200; snprintf(resp, resp_sz, "%s", g_share_answer);
        return 0;
    }
    if (body && strstr(url, "/api/v1/purpose")) {
        g_use_calls++;
        snprintf(g_use_body, sizeof g_use_body, "%s", body);
        if (g_srv == SRV_REFUSE_ALL) { *out_status = 403; snprintf(resp, resp_sz, "{\"detail\":\"not for this PC\"}"); return 0; }
        *out_status = 200; snprintf(resp, resp_sz, "%s", g_use_answer);
        return 0;
    }
    if (body && strstr(url, "/api/v1/dealt")) {
        g_dealt_calls++;
        if (g_srv == SRV_REFUSE_ALL) { *out_status = 403; snprintf(resp, resp_sz, "{\"detail\":\"not for this PC\"}"); return 0; }
        *out_status = 200; snprintf(resp, resp_sz, "%s", g_dealt_answer);
        return 0;
    }
    if (body && strstr(url, "/api/v1/diag")) {
        g_diag_calls++;
        snprintf(g_diag_body, sizeof g_diag_body, "%s", body);
        if (g_srv == SRV_REFUSE_ALL) { *out_status = 404; return 0; }     /* a server that does not know it yet */
        *out_status = 200; snprintf(resp, resp_sz, "{\"ok\":true}");
        return 0;
    }
    if (g_heartbeat_answer && strstr(url, "/api/v1/heartbeat")) { *out_status = 200; snprintf(resp, resp_sz, "%s", g_heartbeat_answer); return 0; }
    if (g_srv == SRV_PORTAL) { *out_status = 200; snprintf(resp, resp_sz, "<html>Please sign in</html>"); return 0; }
    if (g_srv == SRV_REFUSE_ALL || (g_srv == SRV_REFUSE_BAD && strstr(body, "BAD"))) {
        *out_status = 422;
        if (n <= 1) g_refused_single++;
        return 0;
    }
    g_delivered += n;
    *out_status = 200;
    snprintf(resp, resp_sz, "{\"stored\":%d}", n);
    return 0;
}
int http_post_json(const char* url, const char* bearer, const char* body, long* out_status, char* resp, int resp_sz) {
    return http_request_json("POST", url, bearer, body, out_status, resp, resp_sz);
}
/* update.c fetches with this; nothing is ever fetched in this test */
int http_download(const char* url, const char* bearer, const char* path, unsigned long max_bytes, long* out_status) {
    (void)url; (void)bearer; (void)path; (void)max_bytes;
    if (out_status) *out_status = 0;
    return -1;
}

static int count_str(const char* hay, const char* needle) {
    int n = 0;
    for (hay = strstr(hay, needle); hay; hay = strstr(hay + 1, needle)) n++;
    return n;
}
static void spool_set(const char* text) { FILE* f = fopen(g_spool_path, "wb"); if (f) { fputs(text, f); fclose(f); } }
static int spool_get(char* out, int outsz) {
    FILE* f = fopen(g_spool_path, "rb"); int n = 0;
    out[0] = 0;
    if (!f) return 0;
    n = (int)fread(out, 1, outsz - 1, f); out[n] = 0; fclose(f);
    return n;
}
static int spool_lines(void) {
    static char b[2 * 1024 * 1024]; int n = spool_get(b, sizeof b), i, c = 0;
    for (i = 0; i < n; i++) if (b[i] == '\n') c++;
    return c;
}
static void line(char* out, int outsz, int n, const char* extra) {
    snprintf(out, outsz, "{\"time\":\"2026-12-25T00:00:00.%03dZ\",\"n\":%d%s}\n", n % 1000, n, extra ? extra : "");
}
static void fill(int from, int count, const char* extra) {
    static char all[64 * 1024]; char one[256]; int i;
    all[0] = 0;
    for (i = 0; i < count; i++) { line(one, sizeof one, from + i, extra); strcat(all, one); }
    spool_set(all);
}
static int drain(void) { int r, guard = 0; do { r = flush_once(); } while (r == 1 && ++guard < 500); return r; }
static void reset(int srv) {
    g_srv = srv; g_calls = g_delivered = g_refused_single = 0; g_during = NULL;
    g_batch = BATCH; g_single_run = 0; g_reject_run = 0; g_reject_hold = 0;
}

/* what a second sheepdog process on the same queue would do: it already sent and removed the first line */
static void other_sender(void) { spool_set("{\"time\":\"t\",\"n\":2}\n{\"time\":\"t\",\"n\":3}\n{\"time\":\"t\",\"n\":4}\n"); }
static void new_alert(void)    { spool_append("{\"time\":\"t\",\"n\":99}"); }

static DWORD WINAPI close_soon(LPVOID h) { Sleep(60); CloseHandle((HANDLE)h); return 0; }

int main(int argc, char** argv) {
    static char buf[2 * 1024 * 1024];
    int r, i;
    if (argc < 2) { printf("usage: upload_test <scratch dir>\n"); return 2; }
    printf("upload_test\n");
    snprintf(g_spool_path, sizeof g_spool_path, "%s\\up-spool.jsonl", argv[1]);
    snprintf(g_status_path, sizeof g_status_path, "%s\\up-status.json", argv[1]);
    sd_copy(g_server, sizeof g_server, "https://console.example");
    sd_copy(g_key, sizeof g_key, "k");
    locks_init();
    g_uploader_on = 1;

    {   /* what was done about the program goes with the alert; nothing was done = nothing is said */
        static SdRule ar; static SdEvent ae; static char aj[SD_ALERT_JSON_MAX], as[SD_ALERT_JSON_MAX];
        int n;
        memset(&ar, 0, sizeof ar); memset(&ae, 0, sizeof ae);
        sd_copy(ar.id, sizeof ar.id, "r"); ae.field_count = 1;
        sd_copy(ae.fields[0].name, sizeof ae.fields[0].name, "Image"); sd_copy(ae.fields[0].value, sizeof ae.fields[0].value, "C:\\x.exe");
        sd_format_alert_json(as, sizeof as, &ar, &ae);
        n = upload_alert_json(aj, sizeof aj, &ar, &ae, SD_ACT_NONE);
        CHECK(strcmp(aj, as) == 0 && n == (int)strlen(aj), "nothing was done about it: the alert is as before");
        n = upload_alert_json(aj, sizeof aj, &ar, &ae, SD_ACT_KILLED);
        CHECK(n == (int)strlen(aj) && n > 11 && strcmp(aj + n - 11, "\"},\"act\":1}") == 0, "it was ended: the alert says so (%s)", aj);
        upload_alert_json(aj, sizeof aj, &ar, &ae, SD_ACT_KILL_FAILED);
        CHECK(strstr(aj, "},\"act\":2}") != NULL, "...and when it could not be");
        upload_alert_json(aj, 700, &ar, &ae, SD_ACT_KILLED);
        CHECK(strlen(aj) < 700, "never past the end of the room there is");
    }

    reset(SRV_OK); fill(1, 3, NULL);
    r = flush_once();
    CHECK(r == 1 && g_delivered == 3 && spool_lines() == 0, "the server has them: 3 alerts leave the queue");
    CHECK(flush_once() == 0, "an empty queue sends nothing");

    reset(SRV_DOWN); fill(1, 3, NULL);
    CHECK(flush_once() == -1 && spool_lines() == 3, "server out of reach: the alerts stay queued");

    reset(SRV_PORTAL); fill(1, 3, NULL);
    CHECK(flush_once() == -1 && spool_lines() == 3, "a sign-in page that answers 200 does not empty the queue");

    reset(SRV_REFUSE_BAD);
    spool_set("{\"time\":\"t\",\"n\":1}\n{\"time\":\"t\",\"n\":2,\"x\":\"BAD\"}\n{\"time\":\"t\",\"n\":3}\n{\"time\":\"t\",\"n\":4}\n");
    drain();
    CHECK(g_delivered == 3 && g_refused_single == 1 && spool_lines() == 0,
          "one alert the server will not take: it alone is dropped, the other 3 arrive (%d delivered)", g_delivered);

    reset(SRV_REFUSE_BAD);
    spool_set("{\"time\":\"t\",\"n\":1}\n{\"time\":\"t\",\"BAD");      /* the last line was cut by a crash */
    drain();
    CHECK(g_delivered == 1 && spool_get(buf, sizeof buf) == 0, "a last line cut short does not take the whole alert before it along");

    reset(SRV_REFUSE_ALL); fill(1, 30, NULL);
    r = drain();
    CHECK(r == -1 && spool_lines() == 30 - REJECT_RUN_MAX,
          "a server that refuses everything: after %d the rest is kept (%d left)", REJECT_RUN_MAX, spool_lines());
    CHECK(flush_once() == -1 && spool_lines() == 30 - REJECT_RUN_MAX, "and stays kept on the next try");
    g_srv = SRV_OK;
    drain();
    CHECK(g_delivered == 30 - REJECT_RUN_MAX && spool_lines() == 0, "and goes out once the server accepts again (%d delivered)", g_delivered);

    reset(SRV_REFUSE_ALL); fill(1, 25, NULL);
    drain();
    i = spool_lines();
    Sleep(REJECT_HOLD_MS + 300);
    drain();
    CHECK(i == 5 && spool_lines() == 0, "alerts that really are bad cannot block the queue for good (%d kept, then %d)", i, spool_lines());

    reset(SRV_OK); fill(1, 3, NULL);
    g_during = other_sender;
    r = flush_once();
    spool_get(buf, sizeof buf);
    CHECK(r == -1 && spool_lines() == 3 && strstr(buf, "\"n\":4") != NULL,
          "the queue changed under us (a second sender): nothing that was not sent is removed");

    reset(SRV_OK); fill(1, 2, NULL);
    g_during = new_alert;
    r = flush_once();
    spool_get(buf, sizeof buf);
    CHECK(r == 1 && spool_lines() == 1 && strstr(buf, "\"n\":99") != NULL, "an alert queued during the request is still there afterwards");

    /* three alerts of 300 KB: not all in one request */
    reset(SRV_OK);
    {
        static char big[1024 * 1024]; int o = 0, k, j;
        for (k = 0; k < 3; k++) {
            o += snprintf(big + o, sizeof big - o, "{\"time\":\"t\",\"n\":%d,\"x\":\"", k);
            for (j = 0; j < 300 * 1024; j++) big[o++] = 'a';
            o += snprintf(big + o, sizeof big - o, "\"}\n");
        }
        big[o] = 0;
        spool_set(big);
    }
    drain();
    CHECK(g_delivered == 3 && g_calls == 2 && spool_lines() == 0, "large alerts are split over requests (%d requests for 3 alerts)", g_calls);

    /* how a "stop this program" ended, as the management server is told. The
     * console turns these phrases into words (console.py, _result_note). */
    {
        char t[128];
        response_kill_text(0, 0, t, sizeof t);
        CHECK(strcmp(t, "killed via kernel") == 0, "kill result: done (%s)", t);
        response_kill_text(-(int)ERROR_FILE_NOT_FOUND, 0, t, sizeof t);
        CHECK(strcmp(t, "no kernel sensor (err=2)") == 0, "kill result: the device is not there (%s)", t);
        response_kill_text(-(int)ERROR_ACCESS_DENIED, 1, t, sizeof t);
        CHECK(strcmp(t, "refused: protected by Windows (err=5)") == 0, "kill result: refused and the process is still there (%s)", t);
        response_kill_text(-(int)ERROR_ACCESS_DENIED, 0, t, sizeof t);
        CHECK(strcmp(t, "no such process (err=5)") == 0, "kill result: error 5 and the process is gone = it had ended (%s)", t);
        response_kill_text(-(int)ERROR_INVALID_PARAMETER, 0, t, sizeof t);
        CHECK(strcmp(t, "no such process (err=87)") == 0, "kill result: no process with that id (%s)", t);
        response_kill_text(-31, 1, t, sizeof t);
        CHECK(strcmp(t, "kill failed (err=31)") == 0, "kill result: anything else keeps its number (%s)", t);
        CHECK(response_pid_running(GetCurrentProcessId()) == 1, "pid_running: this test is running");
        CHECK(response_pid_running(0xFFFFFFF0UL) == 0, "pid_running: an id no process has");
    }

    /* the parts of the agent (src\modules.c): the core finds who answers what in the list, and
     * names no part itself */
    {
        static const char* const KINDS[] = { "kill", "isolate", "vault", "autoruns", "apps", "view", "journal" };   /* every kind the server sends (server\app) */
        const SdModule* const* m;
        const SdAskVerb* v;
        const char* what = NULL;
        int n = 0, i, k, missing = 0, logged = 0, twice = 0;
        int at_live = -1, at_journal = -1, at_apps = -1, at_stops = -1, at_upload = -1, at_recent = -1, at_vault = -1;
        m = sd_modules(&n);
        for (k = 0; k < (int)(sizeof KINDS / sizeof KINDS[0]); k++) {
            const SdCommandKind* c = sd_modules_command(KINDS[k]);
            int owners = 0;
            if (!c || !c->run) missing++;
            if (c && c->log_args) logged++;
            for (i = 0; i < n; i++) {
                const SdCommandKind* x = m[i]->commands;
                for (; x && x->kind; x++) if (strcmp(x->kind, KINDS[k]) == 0) owners++;
            }
            if (owners != 1) twice++;
        }
        CHECK(n >= 14 && missing == 0 && twice == 0, "every kind of command the server sends has one part that answers it (%d parts, %d without, %d not exactly once)", n, missing, twice);
        CHECK(logged == 2 && sd_modules_command("kill")->log_args && sd_modules_command("isolate")->log_args,
              "only the args of kill and isolate may stand in the log: the others carry words looked for and names of files");
        CHECK(sd_modules_command("KILL") == sd_modules_command("kill") && !sd_modules_command("nope") && !sd_modules_command(""),
              "a kind is found whatever its case, and an unknown one by nobody");
        v = sd_modules_ask("stop C:\\x y\\z.exe", &what);
        CHECK(v && strcmp(v->verb, "stop") == 0 && v->how == SD_ASK_DO && strcmp(what, "C:\\x y\\z.exe") == 0, "the page's request: its verb, and what it is asked with");
        v = sd_modules_ask("unstop 0123456789abcdef", &what);
        CHECK(v && strcmp(v->verb, "unstop") == 0 && strcmp(what, "0123456789abcdef") == 0, "...a verb that begins like another is not taken for it");
        CHECK(sd_modules_ask("last", &what) && sd_modules_ask("last", &what)->how == SD_ASK_SAY && !sd_modules_ask("last x", &what) && !sd_modules_ask("lastly", &what),
              "...a verb that stands alone is not answered with something behind it");
        CHECK(!sd_modules_ask("stop", &what) && !sd_modules_ask("stops x", &what) && !sd_modules_ask("", &what) && !sd_modules_ask("drop 0123456789abcdef", &what),
              "...one that wants something not without it; what no part names, nobody answers");
        v = sd_modules_ask("icon QUJD C:\\a.exe", &what);
        CHECK(v && v->how == SD_ASK_TAKE && strcmp(what, "QUJD C:\\a.exe") == 0, "...a picture handed over is taken with all that follows the verb");
        for (i = 0; i < n; i++) {
            if (!strcmp(m[i]->name, "live")) at_live = i;
            if (!strcmp(m[i]->name, "journal")) at_journal = i;
            if (!strcmp(m[i]->name, "apps")) at_apps = i;
            if (!strcmp(m[i]->name, "stops")) at_stops = i;
            if (!strcmp(m[i]->name, "upload")) at_upload = i;
            if (!strcmp(m[i]->name, "recent")) at_recent = i;
            if (!strcmp(m[i]->name, "vault")) at_vault = i;
        }
        CHECK(at_live >= 0 && at_live < at_journal && at_journal < at_apps && at_apps < at_stops, "an event goes to the page's counts, the record, the list of programs, then to what is not to start");
        CHECK(at_upload >= 0 && at_upload < at_recent, "a detection is queued for the server before it is put on the PC's own list");
        CHECK(at_stops < at_vault && m[at_stops]->ask_list && m[at_vault]->ask_list, "the answer to \"list\" names a person's programs before the files put away");
        /* ...and a command goes the whole way: asked for, handed to its part, reported back. Each
         * of these is refused by its part before anything is done (no program is ended here, no
         * file touched, and "isolate" is not asked at all). */
        g_commands = "[{\"id\":1,\"kind\":\"nope\",\"args\":\"\"},{\"id\":2,\"kind\":\"kill\",\"args\":\"4\"},"
                     "{\"id\":3,\"kind\":\"journal\",\"args\":\"x\"},{\"id\":4,\"kind\":\"autoruns\",\"args\":\"x\"},"
                     "{\"id\":5,\"kind\":\"apps\",\"args\":\"x\"},{\"id\":6,\"kind\":\"view\",\"args\":\"x\"},"
                     "{\"id\":7,\"kind\":\"vault\",\"args\":\"x\"},{\"id\":\"8/../x\",\"kind\":\"kill\",\"args\":\"4\"}]";
        g_patched[0] = 0;
        poll_commands();
        g_commands = NULL;
        CHECK(strstr(g_patched, "1 {\"state\":\"failed\",\"result\":\"unknown kind\"}\n") != NULL, "a kind no part answers is reported as unknown");
        CHECK(strstr(g_patched, "2 {\"state\":\"failed\",\"result\":\"refused (pid<8 or self)\"}\n") != NULL, "kill reaches its part (which refuses to end Windows itself)");
        CHECK(strstr(g_patched, "3 {\"state\":\"failed\",\"result\":\"journal: bad request\"}\n") != NULL
              && strstr(g_patched, "4 {\"state\":\"failed\",\"result\":\"autoruns: bad request\"}\n") != NULL
              && strstr(g_patched, "5 {\"state\":\"failed\",\"result\":\"apps: bad request\"}\n") != NULL
              && strstr(g_patched, "6 {\"state\":\"failed\",\"result\":\"view: bad request\"}\n") != NULL
              && strstr(g_patched, "7 {\"state\":\"failed\",\"result\":\"vault: ") != NULL,
              "journal, autoruns, apps, view and vault each reach their own part, and what it says goes back (%s)", g_patched);
        CHECK(count_str(g_patched, "\n") == 7 && !strstr(g_patched, "8/"), "a command whose id is not a number is not carried out and not answered");

        CHECK(m[at_live]->start && m[at_live]->on_event && m[at_journal]->on_event && m[at_apps]->on_event && m[at_stops]->on_event
              && m[at_upload]->on_alert && m[at_recent]->on_alert, "the parts that hear of events and detections say so");
    }

    /* status.json: a value must not be lost because a reader (the tray, the
     * local page, a scanner) had the file open at the moment of the write.
     * Seen in a VM: "sensor" stayed "none" and the tray said the watch had stopped. */
    {
        char v[64];
        HANDLE h, th;
        status_setv("sensor", "none", NULL);
        h = CreateFileA(g_status_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "status: a reader holds the file open");
        status_setv("sensor", "kernel", NULL);
        status_get("sensor", v, sizeof v);
        CHECK(strcmp(v, "none") == 0, "status: while it is held, the write does not get through (%s)", v);
        CloseHandle(h);
        status_setv("alive_at", "123", NULL);
        status_get("sensor", v, sizeof v);
        CHECK(strcmp(v, "kernel") == 0, "status: the value that could not be written goes out with the next write (%s)", v);
        status_get("alive_at", v, sizeof v);
        CHECK(strcmp(v, "123") == 0, "status: together with that write's own value (%s)", v);

        status_setv("sensor", "none", NULL);
        status_get("sensor", v, sizeof v);
        CHECK(strcmp(v, "none") == 0, "status: a later value is not overwritten by the one that was kept (%s)", v);

        /* held only for a moment: the write itself gets through */
        h = CreateFileA(g_status_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        th = CreateThread(NULL, 0, close_soon, h, 0, NULL);
        status_setv("sensor", "kernel", NULL);
        status_get("sensor", v, sizeof v);
        CHECK(strcmp(v, "kernel") == 0, "status: a reader that lets go within a moment does not cost the write (%s)", v);
        if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
        { char t[MAX_PATH + 8]; snprintf(t, sizeof t, "%s.tmp", g_status_path); DeleteFileA(t); }
    }

    /* the tray ends by itself once its exe has been removed from another session */
    {
        char self[MAX_PATH], aside[MAX_PATH + 16], f[MAX_PATH];
        FILE* fp;
        GetModuleFileNameA(NULL, self, MAX_PATH);
        CHECK(tray_exe_gone(self) == 0, "tray: its exe is there = stays");
        snprintf(f, sizeof f, "%s\\tray-exe.bin", argv[1]);
        fp = fopen(f, "wb"); if (fp) { fputs("x", fp); fclose(fp); }
        CHECK(tray_exe_gone(f) == 0, "tray: a file at the path = stays");
        snprintf(aside, sizeof aside, "%s.old-1-1", f);
        MoveFileExA(f, aside, MOVEFILE_REPLACE_EXISTING);
        CHECK(tray_exe_gone(f) == 1, "tray: the file was moved aside (what an uninstall from another session does) = leaves");
        DeleteFileA(aside);
        snprintf(f, sizeof f, "%s\\no-such-folder\\sheepdogw.exe", argv[1]);
        CHECK(tray_exe_gone(f) == 1, "tray: the whole folder is gone = leaves");
        CHECK(tray_exe_gone("") == 0, "tray: an unknown path never ends it");
    }

    DeleteFileA(g_spool_path); DeleteFileA(g_status_path);
    { char t[MAX_PATH + 8]; snprintf(t, sizeof t, "%s.tmp", g_spool_path); DeleteFileA(t); }
    /* ---- the heartbeat says which rules are in use and how the last update went ---- */
    g_srv = SRV_OK;
    sd_copy(g_rules_version, sizeof g_rules_version, "2026.12.26.1");
    g_heartbeat_body[0] = 0;
    heartbeat();
    CHECK(strstr(g_heartbeat_body, "\"version\":\"" SD_VERSION "\"") && strstr(g_heartbeat_body, "\"rules\":\"2026.12.26.1\"")
          && strstr(g_heartbeat_body, "\"update\":\"\"") && g_heartbeat_body[strlen(g_heartbeat_body) - 1] == '}',
          "the heartbeat carries the version, the rules in use and no update problem: %s", g_heartbeat_body);

    {   /* ---- a message from the contact arrives with the heartbeat, and leaves with it ---- */
        SdClientState st;
        g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"佐藤\",\"contact_phone\":\"03-0000-0000\","
                             "\"notice\":\"1 月 15 日の午後、\\\"点検\\\"をします。\",\"notice_at\":\"1800000000\"}";
        heartbeat();
        status_client_state(&st);
        CHECK(strcmp(st.notice, "1 月 15 日の午後、\"点検\"をします。") == 0 && st.notice_at == 1800000000LL && strcmp(st.contact_name, "佐藤") == 0,
              "the heartbeat's message from the contact is kept for the page: '%s' at %lld", st.notice, st.notice_at);
        g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"佐藤\",\"contact_phone\":\"03-0000-0000\"}";
        heartbeat();
        status_client_state(&st);
        CHECK(st.notice[0] == 0 && st.notice_at == 0 && strcmp(st.contact_name, "佐藤") == 0, "taken down on the server: gone here too");
        g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"\",\"contact_phone\":\"\",\"notice\":\"時刻のないお知らせ\"}";
        heartbeat();
        status_client_state(&st);
        CHECK(st.notice[0] == 0 && st.notice_at == 0, "a message without its time is not shown");
        g_heartbeat_answer = NULL;
    }
    {   /* ---- what became of this PC's detections at the console is asked for, and kept for the page ---- */
        static SdRecent one[1];
        static char answer[9000], many[SD_SETTLED_MAX];
        char path[MAX_PATH], key[20];
        int i, len = 0;
        sd_settled_path(path, sizeof path);
        DeleteFileA(path);
        memset(one, 0, sizeof one);
        sd_copy(one[0].id, sizeof one[0].id, "ps_encoded");
        sd_copy(one[0].ts, sizeof one[0].ts, "2026-12-29T07:11:26.123Z");
        snprintf(key, sizeof key, "%016llx", sd_settled_key(one[0].ts, one[0].id));
        snprintf(answer, sizeof answer, "{\"ok\":true,\"netblock\":\"\",\"contact_name\":\"\",\"contact_phone\":\"\",\"settled\":\"h0123456789abcdef i%s\"}", key);
        g_heartbeat_answer = answer;
        heartbeat();
        sd_settled_mark(one, 1);
        CHECK(strstr(g_heartbeat_body, "\"settled\":3") != NULL && path[0] && one[0].res == 'i',
              "the heartbeat asks what became of this PC's detections, and the page finds the answer (%s)", g_heartbeat_body);
        /* as many as the list holds: the answer is read to its end */
        for (i = 0; i < SD_RECENT_MAX - 1; i++) len += snprintf(many + len, sizeof many - len, "a%016x.69523a1e.69523a20 ", 0x1000 + i);
        snprintf(many + len, sizeof many - len, "u%s.69523a1e.69523a20", key);
        snprintf(answer, sizeof answer, "{\"ok\":true,\"netblock\":\"\",\"contact_name\":\"\",\"contact_phone\":\"\",\"settled\":\"%s\"}", many);
        heartbeat();
        sd_settled_mark(one, 1);
        CHECK(one[0].res == 'u', "%d of them fit, the last one too (%d bytes)", SD_RECENT_MAX, (int)strlen(many));
        /* an answer that was cut short inside it: what is kept stays */
        snprintf(answer, sizeof answer, "{\"ok\":true,\"netblock\":\"\",\"settled\":\"a0123456789abc");
        heartbeat();
        sd_settled_mark(one, 1);
        CHECK(one[0].res == 'u', "an answer that was cut short (it does not end as one) changes nothing");
        g_heartbeat_answer = "{\"ok\":true,\"netblock\":\"\",\"contact_name\":\"\",\"contact_phone\":\"\",\"settled\":\"\"}";
        heartbeat();
        sd_settled_mark(one, 1);
        CHECK(!one[0].res && GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES, "nothing is settled any more (put back at the console): the mark goes");
        g_heartbeat_answer = NULL;
    }
    {   /* ---- what keeps 「不審な動きを見つけました」 up: an answer at the console, not time ---- */
        static const char* const OLD  = "{\"ok\":true,\"netblock\":\"\",\"contact_name\":\"佐藤\",\"contact_phone\":\"\"}";
        static const char* const OPEN = "{\"ok\":true,\"netblock\":\"\",\"open_important\":\"1\",\"contact_name\":\"佐藤\",\"contact_phone\":\"\"}";
        static const char* const NONE = "{\"ok\":true,\"netblock\":\"\",\"open_important\":\"0\",\"contact_name\":\"佐藤\",\"contact_phone\":\"\"}";
        SdClientState st;
        long long now = sd_unix_now(), was;
        char t[32];
        DeleteFileA(g_spool_path);
        g_heartbeat_answer = OLD;
        heartbeat();
        status_client_state(&st);
        CHECK(!st.open_known, "a server that does not say: nothing is known about what is open there");
        st.last_high_at = now - 3600;
        CHECK(status_attention(&st, now) == 1, "...so the warning follows the old rule: up for an hour-old one");
        st.last_high_at = now - 25 * 3600;
        CHECK(status_attention(&st, now) == 0, "...and down a day after the last");

        g_heartbeat_answer = OPEN;
        heartbeat();
        status_client_state(&st);
        CHECK(st.open_known && st.open_important, "the console holds an important one that is open: kept");
        st.last_high_at = now - 9 * 86400;
        CHECK(status_attention(&st, now) == 1, "nine days later the warning is still up: nobody has dealt with it");
        st.last_high_at = 0;
        CHECK(status_attention(&st, now) == 1, "...and it is up for what this PC no longer remembers finding (set up again)");

        new_alert();                                    /* something waits to be sent */
        g_heartbeat_answer = NONE;
        heartbeat();
        status_client_state(&st);
        CHECK(st.open_important, "\"none is open\" while something waits to be sent says nothing about it: the last word stands");
        DeleteFileA(g_spool_path);
        heartbeat();
        status_client_state(&st);
        CHECK(st.open_known && !st.open_important && st.open_at >= now - 3 && st.open_at <= sd_unix_now(),
              "nothing waits, and none is open: taken, for all that was found up to the question (%lld)", st.open_at);
        st.last_high_at = st.open_at - 60;
        CHECK(status_attention(&st, sd_unix_now()) == 0, "dealt with a minute after it was found: the warning is down, not up for a day");
        st.last_high_at = st.open_at + 1;
        CHECK(status_attention(&st, sd_unix_now()) == 1, "found after that answer: up, until the console has heard of it and somebody has dealt with it");

        /* found a while after the last answer, and not sent yet */
        snprintf(t, sizeof t, "%lld", now - 100); status_setv("open_at", t, NULL);
        snprintf(t, sizeof t, "%lld", now - 50);  status_setv("last_high_at", t, NULL);
        new_alert();
        heartbeat();
        status_client_state(&st);
        CHECK(st.open_at == now - 100 && status_attention(&st, sd_unix_now()) == 1, "the server can not know of it yet: its \"none\" does not take the warning down");
        DeleteFileA(g_spool_path);                      /* sent; and the contact has dealt with it */
        heartbeat();
        status_client_state(&st);
        CHECK(st.open_at >= now - 3 && status_attention(&st, sd_unix_now()) == 0, "sent and dealt with: down at the next heartbeat");
        was = st.open_at;
        g_calls = 0;
        heartbeat();
        status_client_state(&st);
        CHECK(st.open_at == was, "nothing new was found: the same answer changes nothing");

        g_heartbeat_answer = OLD;
        heartbeat();
        status_client_state(&st);
        CHECK(!st.open_known && st.open_at == 0, "the server stops saying (an older one again): the word is forgotten");
        status_setv("last_high_at", "", NULL);
        g_heartbeat_answer = NULL;
    }
    {   /* ---- diagnostic information ---- */
        SdClientState st;
        char log[MAX_PATH], esc[64];
        FILE* f;
        long long before = sd_unix_now();
        snprintf(log, sizeof log, "%s\\diag-test.log", argv[1]);
        f = fopen(log, "wb");
        if (f) { fputs("[t] first line\r\n[t] a path in another code page: C:\\Users\\\x93\x63\x92\x86\\x \"quoted\"\r\n[t] last line\r\n", f); fclose(f); }
        sd_log_to(log);
        g_srv = SRV_OK; g_diag_calls = 0; g_diag_body[0] = 0;
        CHECK(send_diag() == 1 && g_diag_calls == 1, "diagnostic information is sent to the server");
        CHECK(strstr(g_diag_body, "{\"report\":\"sheepdog diagnostic information\\ntime: ") == g_diag_body
              && strstr(g_diag_body, "\\nversion: " SD_VERSION "\\nrules: 2026.12.26.1\\n") && strstr(g_diag_body, "\\nserver: ")
              && strstr(g_diag_body, "--- status.json ---\\n{") && !strstr(g_diag_body, "posture") && !strstr(g_diag_body, "\\\"av\\\"")
              && strstr(g_diag_body, "--- sheepdog.log (the end) ---\\n[t] first line\\n") && strstr(g_diag_body, "[t] last line\\n\"}")
              && g_diag_body[strlen(g_diag_body) - 1] == '}',
              "...what this program is and how it is doing, then the end of its own log");
        CHECK(strstr(g_diag_body, "C:\\\\Users\\\\?c??\\\\x \\\"quoted\\\"") && !strchr(g_diag_body, '\r') && !strchr(g_diag_body, '\n')
              && !strchr(g_diag_body, '\x93'),
              "...as one JSON string: line breaks and quotes escaped, bytes that are not UTF-8 replaced");
        status_client_state(&st);
        CHECK(st.diag_at >= before && !st.diag_failed, "the page can see that it was sent");
        g_srv = SRV_REFUSE_ALL;
        CHECK(send_diag() == 0, "a server that does not take it: not sent");
        status_client_state(&st);
        CHECK(st.diag_at >= before && st.diag_failed, "...and the page can see that too");
        g_srv = SRV_DOWN;
        CHECK(send_diag() == 0, "no server: not sent");
        status_client_state(&st);
        CHECK(st.diag_failed, "...and said so");
        g_srv = SRV_OK;
        CHECK(diag_escape(esc, sizeof esc, "a\tb\x01\x7f\xe3\x81\x82\xe3\x81") == 10 && strcmp(esc, "a b  \xe3\x81\x82??") == 0,
              "control characters become spaces, a cut-off character becomes '?': '%s'", esc);
        sd_log_to("");
        DeleteFileA(log);
        {   /* only who may signal it can: the event is made with the list of who that is */
            diag_listen();
            CHECK(g_diag_evt != NULL && !diag_asked(), "the event the page's request goes through exists and is not set");
            { HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, SD_DIAG_EVENT_NAME); if (ev) { SetEvent(ev); CloseHandle(ev); } }
            CHECK(diag_asked() && !diag_asked(), "signalled once = asked once");
            {
                PSECURITY_DESCRIPTOR sd = NULL;
                LPSTR text = NULL;
                if (GetSecurityInfo(g_diag_evt, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_SUCCESS)
                    ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, NULL);
                CHECK(text && strstr(text, "(A;;0x100002;;;AU)") && strstr(text, ";;;SY)") && strstr(text, ";;;BA)") && strncmp(text, "D:P(", 4) == 0
                      && count_str(text, "(A;") == 3
                      && !strstr(text, ";WD)") && !strstr(text, ";;;AU)(A;;GA") && count_str(text, ";;;AU)") == 1,
                      "signed-in users may signal it and nothing more: %s", text ? text : "(no descriptor)");
                if (text) LocalFree(text);
                if (sd) LocalFree(sd);
            }
        }
    }

    {   /* ---- "all of it is dealt with", asked on the PC's own page (one person's own PC) ---- */
        SdClientState st;
        long long before = sd_unix_now();
        g_srv = SRV_OK; g_dealt_calls = 0;
        CHECK(send_dealt() == 1 && g_dealt_calls == 1, "the server is asked to mark what is open as dealt with");
        status_client_state(&st);
        CHECK(st.dealt_at >= before && st.dealt_n == 3, "the page can see that it was done, and how many (%d)", st.dealt_n);
        g_dealt_answer = "{\"ok\":true,\"n\":\"0\"}";
        CHECK(send_dealt() == 1, "nothing was open: still an answer");
        status_client_state(&st);
        CHECK(st.dealt_n == 0, "...of none");
        g_dealt_answer = "{\"ok\":true}";
        CHECK(send_dealt() == 0, "an answer that does not say how many: not taken for done");
        status_client_state(&st);
        CHECK(st.dealt_at >= before && st.dealt_n == -1, "...and the page is told it was not");
        g_dealt_answer = "{\"ok\":true,\"n\":\"3\"}";
        g_srv = SRV_REFUSE_ALL;
        CHECK(send_dealt() == 0, "a server that refuses (an organization's PC): not done");
        status_client_state(&st);
        CHECK(st.dealt_n == -1, "...and said so");
        g_srv = SRV_DOWN;
        CHECK(send_dealt() == 0, "no server: not done");
        g_srv = SRV_OK;
        dealt_listen();
        CHECK(g_dealt_evt != NULL && !dealt_asked(), "the event the page's request goes through exists and is not set");
        { HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, SD_DEALT_EVENT_NAME); if (ev) { SetEvent(ev); CloseHandle(ev); } }
        CHECK(dealt_asked() && !dealt_asked(), "signalled once = asked once");
        {
            PSECURITY_DESCRIPTOR sd = NULL;
            LPSTR text = NULL;
            if (GetSecurityInfo(g_dealt_evt, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_SUCCESS)
                ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, NULL);
            CHECK(text && strstr(text, "(A;;0x100002;;;AU)") && strncmp(text, "D:P(", 4) == 0 && count_str(text, "(A;") == 3 && !strstr(text, ";WD)"),
                  "signed-in users may signal it and nothing more: %s", text ? text : "(no descriptor)");
            if (text) LocalFree(text);
            if (sd) LocalFree(sd);
        }
        status_setv("dealt_at", "", "dealt", "", NULL);
    }

    {   /* ---- whether support may look at what was found, chosen on the PC's own page (share.c) ---- */
        SdClientState st;
        const char* what = NULL;
        const SdAskVerb* v = sd_modules_ask("share 1", &what);
        char why[200];
        SdAsk a;
        int k;
        a.what = "1"; a.token = NULL; a.sid = "S-1-5-21-1";
        CHECK(v && v->how == SD_ASK_DO && strcmp(what, "1") == 0, "the page's request reaches the part that tells the server");
        if (v) {
            long long before;
            g_srv = SRV_OK; g_share_calls = 0;
            status_setv("solo", "", "share", "0", NULL);
            CHECK(v->run(&a, why, sizeof why) != 0 && strstr(why, "admin page") && g_share_calls == 0, "an organization's PC: not decided here, nothing is sent (%s)", why);
            status_setv("solo", "1", "share", "", NULL);
            CHECK(v->run(&a, why, sizeof why) != 0 && g_share_calls == 0, "a server that has no such thing: not now (%s)", why);
            g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"\",\"contact_phone\":\"\",\"solo\":\"1\",\"share\":\"ask\"}";
            heartbeat();
            status_client_state(&st);
            CHECK(st.solo && st.share == SD_SHARE_ASK && st.share_at == 0, "the server says the person has not been asked yet");
            a.what = "2"; CHECK(v->run(&a, why, sizeof why) != 0 && g_share_calls == 0, "an answer that is none: refused");
            a.what = "1"; before = sd_unix_now();
            CHECK(v->run(&a, why, sizeof why) == 0, "\"yes\": on its way (%s)", why);
            for (k = 0; k < 100; k++) { status_client_state(&st); if (st.share_at) break; Sleep(20); }
            CHECK(g_share_calls == 1 && strcmp(g_share_body, "{\"use\":\"1\"}") == 0 && st.share == SD_SHARE_YES && st.share_at >= before && !st.share_bad,
                  "the server is told that, nothing else, and the page can see that it holds");
            heartbeat();
            status_client_state(&st);
            CHECK(st.share == SD_SHARE_YES, "a heartbeat that was asked before the choice arrived does not undo it on the page");
            Sleep(100);
            status_setv("share_at", "", NULL);
            g_srv = SRV_REFUSE_ALL; a.what = "0";
            CHECK(v->run(&a, why, sizeof why) == 0, "\"no\": on its way");
            for (k = 0; k < 100; k++) { status_client_state(&st); if (st.share_at) break; Sleep(20); }
            CHECK(g_share_calls == 2 && st.share_bad && st.share == SD_SHARE_YES, "a server that refuses: what held still holds, and the page is told it was not done");
            Sleep(100);
            status_setv("share_at", "", NULL);
            g_srv = SRV_OK;                       /* it answers that "1" holds: not what was asked for */
            CHECK(v->run(&a, why, sizeof why) == 0, "asked again");
            for (k = 0; k < 100; k++) { status_client_state(&st); if (st.share_at) break; Sleep(20); }
            CHECK(st.share_bad && st.share == SD_SHARE_YES, "an answer that says something else holds: not taken for done");
            Sleep(5100);
            g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"\",\"contact_phone\":\"\",\"solo\":\"1\",\"share\":\"0\"}";
            heartbeat();
            status_client_state(&st);
            CHECK(st.share == SD_SHARE_NO, "changed on the admin page: the PC follows with the next heartbeat");
            g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"\",\"contact_phone\":\"\"}";
            heartbeat();
            status_client_state(&st);
            CHECK(st.share == SD_SHARE_UNSAID, "a server that says nothing of it: nothing is shown");
            g_heartbeat_answer = NULL;
        }
        status_setv("solo", "", "share", "", "share_at", "", "share_bad", "", NULL);
    }

    {   /* ---- what this PC is mainly used for, chosen on its own page (purpose.c) ---- */
        SdClientState st;
        const char* what = NULL;
        const SdAskVerb* v = sd_modules_ask("purpose 2", &what);
        char why[200];
        SdAsk a;
        int k;
        a.what = "2"; a.token = NULL; a.sid = "S-1-5-21-1";
        CHECK(v && v->how == SD_ASK_DO && strcmp(what, "2") == 0, "the page's request reaches the part that tells the server");
        if (v) {
            g_srv = SRV_OK; g_use_calls = 0;
            status_setv("local", "", "purpose", "", NULL);
            CHECK(v->run(&a, why, sizeof why) != 0 && g_use_calls == 0, "a server that has no such thing: not now (%s)", why);
            g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"\",\"contact_phone\":\"\",\"solo\":\"1\",\"purpose\":\"1\",\"purpose_wish\":\"\",\"purpose_ask\":\"1\"}";
            heartbeat(); status_client_state(&st);
            CHECK(st.purpose == SD_USE_WORK && st.purpose_ask && !st.purpose_wish && st.purpose_at == 0, "the server says what holds, and that the person has not been asked");
            g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"\",\"contact_phone\":\"\",\"purpose\":\"7\",\"purpose_ask\":\"1\"}";
            heartbeat(); status_client_state(&st);
            CHECK(st.purpose == 0 && !st.purpose_ask, "a word that is none of the three is taken for nothing said");
            g_heartbeat_answer = "{\"ok\":true,\"contact_name\":\"\",\"contact_phone\":\"\",\"purpose\":\"1\",\"purpose_wish\":\"3\",\"purpose_ask\":\"0\",\"purpose_held\":\"1\"}";
            heartbeat(); status_client_state(&st);
            CHECK(st.purpose == SD_USE_WORK && st.purpose_wish == SD_USE_ADMIN && !st.purpose_ask && st.purpose_held, "an administrator chose: what holds, and what was asked for");
            a.what = "4"; CHECK(v->run(&a, why, sizeof why) != 0 && g_use_calls == 0, "a fourth choice: refused");
            g_srv = SRV_REFUSE_ALL; a.what = "2";
            CHECK(v->run(&a, why, sizeof why) == 0, "on its way (%s)", why);
            for (k = 0; k < 100; k++) { status_client_state(&st); if (st.purpose_at) break; Sleep(20); }
            CHECK(g_use_calls == 1 && strcmp(g_use_body, "{\"use\":\"2\"}") == 0 && st.purpose_bad && st.purpose == SD_USE_WORK, "a server that refuses: what held still holds, and the page is told");
            Sleep(100);
            status_setv("purpose_at", "", NULL);
            g_srv = SRV_OK;
            CHECK(v->run(&a, why, sizeof why) == 0, "asked again");
            for (k = 0; k < 100; k++) { status_client_state(&st); if (st.purpose_at) break; Sleep(20); }
            CHECK(g_use_calls == 2 && !st.purpose_bad && st.purpose == SD_USE_DEV && !st.purpose_wish && !st.purpose_held, "the server took it: it holds");
            heartbeat(); status_client_state(&st);
            CHECK(st.purpose == SD_USE_DEV, "a heartbeat that was asked before that does not undo it on the page");
            g_heartbeat_answer = NULL;
            /* used without registering: nobody is asked, it is kept here */
            status_setv("local", "1", "purpose", "", "purpose_at", "", NULL);
            a.what = "0"; CHECK(v->run(&a, why, sizeof why) == 0, "\"not now\"");
            status_client_state(&st);
            CHECK(g_use_calls == 2 && st.purpose == SD_USE_WORK && st.purpose_at > 0, "...is an answer: everyday work, and nothing was sent");
            a.what = "3"; CHECK(v->run(&a, why, sizeof why) == 0, "chosen"); status_client_state(&st);
            CHECK(g_use_calls == 2 && st.purpose == SD_USE_ADMIN, "...and kept on this PC");
        }
        status_setv("local", "", "solo", "", "purpose", "", "purpose_ask", "", "purpose_wish", "", "purpose_held", "", "purpose_at", "", "purpose_bad", "", NULL);
    }

    {   /* which machine this is: said in the heartbeat, as two hashes and nothing else */
        char hw[SD_DEVICE_ID_LEN + 1], os_id[SD_DEVICE_ID_LEN + 1], hw2[SD_DEVICE_ID_LEN + 1], want[120];
        unsigned char uuid[16];
        /* a BIOS structure (type 0) with two strings, then System Information (type 1) with its UUID */
        static const unsigned char T[] = {
            0, 5, 0, 0, 1,  'A', 'B', 0, 'C', 0, 0,
            1, 0x1b, 1, 0, 1, 2, 3, 4,  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10,
            6, 1, 2, 3,  'x', 0, 0,
            127, 4, 2, 0, 0, 0 };
        unsigned char z[sizeof T];
        unsigned n;
        int bad = 0;
        CHECK(device_uuid_in_smbios(T, sizeof T, uuid) == 1 && uuid[0] == 0x11 && uuid[15] == 0x10, "the board's number is found behind another structure and its strings");
        memcpy(z, T, sizeof T); memset(z + 11 + 8, 0x00, 16);
        CHECK(device_uuid_in_smbios(z, sizeof z, uuid) == 0, "a number of all zeros is no number");
        memset(z + 11 + 8, 0xff, 16);
        CHECK(device_uuid_in_smbios(z, sizeof z, uuid) == 0, "...nor one of all F");
        for (n = 0; n < sizeof T; n++) {                    /* a table cut off anywhere is "none" or the right one */
            int r = device_uuid_in_smbios(T, n, uuid);
            if (r != 0 && !(n >= 11 + 0x1b && uuid[0] == 0x11)) bad++;
        }
        memcpy(z, T, sizeof T); z[1] = 0;                   /* a structure of no length would never end */
        CHECK(bad == 0 && device_uuid_in_smbios(z, sizeof z, uuid) == 0 && device_uuid_in_smbios(T, 0, uuid) == 0,
              "a table that is cut off or wrong gives none, and is not read past its end");
        sd_device_ids(hw, os_id);
        sd_device_ids(hw2, NULL);
        CHECK((hw[0] == 0 || (strlen(hw) == SD_DEVICE_ID_LEN && strspn(hw, "0123456789abcdef") == SD_DEVICE_ID_LEN))
              && (os_id[0] == 0 || (strlen(os_id) == SD_DEVICE_ID_LEN && strspn(os_id, "0123456789abcdef") == SD_DEVICE_ID_LEN))
              && (hw[0] || os_id[0]) && strcmp(hw, os_id) != 0 && strcmp(hw, hw2) == 0,
              "this machine has an id (%s from the board, %s from Windows): 32 hex digits each, the same every time",
              hw[0] ? "one" : "none", os_id[0] ? "one" : "none");
        g_srv = SRV_OK; g_heartbeat_body[0] = 0;
        heartbeat();
        snprintf(want, sizeof want, ",\"hw\":\"%s\",\"os_id\":\"%s\",\"netpolicy\":1,\"settled\":3,\"gate\":1}", hw, os_id);
        CHECK(strstr(g_heartbeat_body, want) && g_heartbeat_body[strlen(g_heartbeat_body) - 1] == '}',
              "the heartbeat says which machine it comes from");
    }
    {   /* reading the server's answer: a value is never taken for a key */
        char v[64], tiny[8];
        const char* hb = "{\"ok\":true,\"contact_name\":\"upd_version\",\"contact_phone\":\"\\\"upd_sha256\\\":\\\"x\\\"\","
                         "\"notice\":\"rules_version\\\": \\\"9\\\"\",\"nested\":{\"upd_size\":\"1\"},\"list\":[\"upd_version\",\"a\"],"
                         "\"upd_version\":\"1.0.9.9\",\"ja\":\"\\u3042\\ud83d\\udc11\\n<b>\",\"n\":5,\"empty\":\"\"}";
        CHECK(sd_json_str(hb, "upd_version", v, sizeof v) == 1 && strcmp(v, "1.0.9.9") == 0,
              "a key is found where it is a key, not where a name or a list repeats it: '%s'", v);
        CHECK(sd_json_str(hb, "upd_sha256", v, sizeof v) == 0 && sd_json_str(hb, "rules_version", v, sizeof v) == 0,
              "a key written inside somebody's text is not a key");
        CHECK(sd_json_str(hb, "upd_size", v, sizeof v) == 0, "a key of an object inside is not a key of the answer");
        CHECK(sd_json_str(hb, "contact_name", v, sizeof v) == 1 && strcmp(v, "upd_version") == 0, "a value that reads like a key is still read as a value");
        CHECK(sd_json_str(hb, "contact_phone", v, sizeof v) == 1 && strcmp(v, "\"upd_sha256\":\"x\"") == 0, "escaped quotes are part of the value: '%s'", v);
        CHECK(sd_json_str(hb, "ja", v, sizeof v) == 1 && strcmp(v, "\xe3\x81\x82\xf0\x9f\x90\x91 <b>") == 0,
              "\\u escapes become UTF-8 (a pair too), a line break becomes a space: '%s'", v);
        CHECK(sd_json_str(hb, "n", v, sizeof v) == 0 && sd_json_str(hb, "ok", v, sizeof v) == 0, "a number or true is not a string");
        CHECK(sd_json_str(hb, "empty", v, sizeof v) == 1 && v[0] == 0 && sd_json_str(hb, "absent", v, sizeof v) == 0, "an empty string is found, a missing key is not");
        CHECK(sd_json_str(hb, "ja", tiny, sizeof tiny) == 1 && strcmp(tiny, "\xe3\x81\x82\xf0\x9f\x90\x91") == 0, "a value that does not fit is cut at a whole character: '%s'", tiny);
        CHECK(sd_json_str(hb, "ja", tiny, 5) == 1 && strcmp(tiny, "\xe3\x81\x82") == 0, "...never in the middle of one");
        CHECK(sd_json_str("{\"a\":\"x", "a", v, sizeof v) == 0 || strcmp(v, "x") == 0, "an answer cut off in a value does not read past its end");
        CHECK(sd_json_str("{\"a\":\"\\u12", "a", v, sizeof v) <= 1 && sd_json_str("{\"a", "a", v, sizeof v) == 0 && sd_json_str("", "a", v, sizeof v) == 0
              && sd_json_str("[{\"a\":\"1\"}]", "a", v, sizeof v) == 0,
              "a cut-off escape, a cut-off key, nothing at all, a list of objects: no key, no crash");
    }
    {   /* one entry of the log is one line, whatever it quotes */
        char log[MAX_PATH], text[600];
        FILE* f;
        size_t n = 0;
        int lines = 0;
        char* c;
        snprintf(log, sizeof log, "%s\\oneline-test.log", argv[1]);
        DeleteFileA(log);
        sd_log_to(log);
        sd_log("enroll: server returned %d: %s", 500, "oops\r\n[2026-01-01T00:00:00.000Z] isolate: released by the administrator\n\tmore");
        sd_log_to("");
        f = fopen(log, "rb");
        if (f) { n = fread(text, 1, sizeof text - 1, f); fclose(f); }
        text[n] = 0;
        for (c = text; *c; c++) if (*c == '\n') lines++;
        CHECK(n > 0 && lines == 1 && strstr(text, "oops  [2026-01-01T00:00:00.000Z] isolate: released by the administrator  more\r\n"),
              "a line break in what the log quotes does not start an entry of its own (%d line(s))", lines);
        DeleteFileA(log);
    }

    /* ---- the commands the server hands out: read with the place of a file in them ---- */
    {
        const char* js = "[{\"id\":7,\"kind\":\"vault\",\"args\":\"put C:\\\\Temp\\\\{1F2E-}\\\\a \\\"b\\\".exe\"},{\"id\":8,\"kind\":\"kill\",\"args\":\"1234\"}]";
        const char* cut = "[{\"id\":9,\"kind\":\"vault\",\"args\":\"put C:\\\\{x}";
        const char* e = js + strlen(js);
        const char* o1 = strchr(js, '{');
        const char* x1 = json_obj_end(o1, e);
        const char* o2 = x1 ? strchr(x1 + 1, '{') : NULL;
        const char* x2 = o2 ? json_obj_end(o2, e) : NULL;
        char a[256] = {0}, k[32] = {0}, i[16] = {0};
        CHECK(x1 && x1[1] == ',' && x2 && x2[1] == ']', "a brace inside a place does not end the command it is in");
        if (x1) { json_field(o1, x1, "args", a, sizeof a); json_field(o1, x1, "kind", k, sizeof k); json_field(o1, x1, "id", i, sizeof i); }
        CHECK(strcmp(a, "put C:\\Temp\\{1F2E-}\\a \"b\".exe") == 0 && strcmp(k, "vault") == 0 && strcmp(i, "7") == 0,
              "...and the place arrives whole, with its backslashes and quotes (%s)", a);
        if (x2) { json_field(o2, x2, "args", a, sizeof a); json_field(o2, x2, "id", i, sizeof i); }
        CHECK(strcmp(a, "1234") == 0 && strcmp(i, "8") == 0, "the command after it is read as its own");
        CHECK(json_obj_end(strchr(cut, '{'), cut + strlen(cut)) == NULL, "a command cut off in the middle is not carried out");
    }

    /* ---- a PC used without registering: nothing it finds leaves it ---- */
    {
        static SdRecent rc[SD_RECENT_MAX];
        static SdRule rule;
        static SdEvent ev;
        SdClientState st;
        char path[MAX_PATH];
        long long before = sd_unix_now();
        int n, k, left = 0, mine = 0;
        const char* key = "local-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        sd_copy(g_key, sizeof g_key, key);
        g_local = sd_key_is_local(g_key);
        CHECK(g_local && !sd_key_is_local("k") && !sd_key_is_local("") && !sd_key_is_local("Local-12"), "the key says it");
        reset(SRV_OK); fill(1, 3, NULL);
        CHECK(flush_once() == 0 && g_calls == 0 && spool_lines() == 3, "whatever lies in the queue is not sent");
        status_setv("contact_name", "佐藤", "notice", "x", "notice_at", "5", "share", "1", "ai_invite", "1", "auth", "rejected", "open", "", "open_at", "", "local", "", NULL);
        local_note();
        status_client_state(&st);
        CHECK(st.local && st.solo && !st.ai_invite && !st.contact_name[0] && !st.notice[0] && !st.auth_rejected && st.share == SD_SHARE_UNSAID,
              "what a console said before does not hold any more");
        CHECK(st.open_known && !st.open_important && spool_lines() == 0, "nothing is open from here on, and what waited for the server is gone");
        uploader_enqueue_json("{\"time\":\"t\",\"n\":1}");
        CHECK(spool_lines() == 0, "what is found is not even queued");
        n = g_calls;
        CHECK(send_diag() == 0 && uploader_command_data("1", "{}", NULL) != 0 && g_calls == n, "no diagnostic information, no answer to a command");

        g_updates_answer = "{\"updates\":\"1\",\"netblock\":\"\",\"rules_current\":\"1\"}";
        sd_copy(g_rules_version, sizeof g_rules_version, "2026.12.30.1");
        CHECK(local_heartbeat() == LOCAL_EVERY_MS && strcmp(g_updates_body, "{\"version\":\"" SD_VERSION "\",\"rules\":\"2026.12.30.1\"}") == 0,
              "it asks for updates, and says its versions and nothing else (%s)", g_updates_body);
        status_client_state(&st);
        CHECK(st.server_ok >= before && strcmp(st.rules_ok, "2026.12.30.1") == 0, "the rules are the newest: the server said so");
        g_updates_answer = "{\"updates\":\"1\",\"rules_current\":\"0\"}";
        local_heartbeat(); status_client_state(&st);
        CHECK(!st.rules_ok[0], "...and it is taken back when they are not");
        g_updates_answer = "{\"stored\":0}";
        CHECK(local_heartbeat() == LOCAL_RETRY_MS, "an answer that is not ours: asked again sooner");
        g_srv = SRV_DOWN;
        CHECK(local_heartbeat() == LOCAL_RETRY_MS, "no answer: the same");
        status_client_state(&st);
        CHECK(!st.auth_rejected && st.kind != SD_ST_NOT_ENROLLED, "...and never a word about registering again");
        g_srv = SRV_OK;

        /* something is found; the person says it is dealt with */
        sd_settled_path(path, sizeof path);
        DeleteFileA(path);
        sd_copy(rule.id, sizeof rule.id, "local_one"); sd_copy(rule.title, sizeof rule.title, "T");
        sd_copy(rule.level, sizeof rule.level, "high");
        sd_copy(ev.category, sizeof ev.category, "process_creation");
        sd_copy(ev.time, sizeof ev.time, "2026-12-30T00:00:00.000Z");
        {   /* (nothing monitors here, so recent_add and status_note_alert would leave it: written down as they
             * would have, two seconds ago, and the PC used like this since a little before) */
            char recent[MAX_PATH], t0[32], t1[32];
            snprintf(t0, sizeof t0, "%lld", sd_unix_now() - 5);
            snprintf(t1, sizeof t1, "%lld", sd_unix_now() - 2);
            recent_path(recent, sizeof recent);
            DeleteFileA(recent);
            recent_add_to(recent, &rule, &ev, 0, sd_unix_now() - 2);
            status_setv("open_at", t0, "last_high_at", t1, NULL);
        }
        status_client_state(&st);
        CHECK(status_attention(&st, sd_unix_now()) == 1, "found: the warning is up");
        CHECK(status_attention(&st, sd_unix_now() + 9 * 86400) == 1, "...and nine days later still, nobody having dealt with it");
        n = g_calls;
        CHECK(send_dealt() == 1 && g_calls == n, "dealt with, without a word to the server");
        status_client_state(&st);
        CHECK(status_attention(&st, sd_unix_now()) == 0 && st.dealt_at >= before && st.dealt_n >= 1, "the warning is down (%d marked)", st.dealt_n);
        n = recent_load(rc, SD_RECENT_MAX); sd_settled_mark(rc, n);
        for (k = 0; k < n; k++) { if (rc[k].ts[0] && !SD_RES_IS(rc[k].res)) left++; if (strcmp(rc[k].id, "local_one") == 0 && rc[k].res == 'u') mine++; }
        CHECK(left == 0 && mine >= 1, "every line of the history says so (%d, %d left)", n, left);
        send_dealt(); status_client_state(&st);
        CHECK(st.dealt_n == 0, "once more: there was nothing left to mark");

        /* registered since */
        sd_copy(g_key, sizeof g_key, "k"); g_local = 0;
        local_note(); status_client_state(&st);
        CHECK(!st.local && !st.solo && !st.open_known, "registered since: the console is asked again");
        DeleteFileA(path);
    }

    return FINISH("upload_test");
}
