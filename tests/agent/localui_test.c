/* The local page's side of things in C (src/localui.c), the counts and the log it shows
 * (src/live.c) and the detections it lists (src/recent.c): the counting by kind and by
 * minute, the log of checked events, the file of detections, and the answers the tray gives
 * the page - the state as JSON whatever the names in it are, the signature that tells the
 * page to ask again, which requests are answered at all, and the page's own files as the exe
 * carries them. What the page says in each state is checked without a build, in
 * ui/test/view.test.js (node --test).
 * With a folder as the first argument it also writes the answers for a few states there
 * (state-*.json), to try against the page's script. */
static int g_diag_signals, g_diag_can = 1;      /* the monitoring process, as this test plays it */
static int test_diag_signal(void) { if (g_diag_can) g_diag_signals++; return g_diag_can; }
#define SD_DIAG_SIGNAL test_diag_signal
static int g_dealt_signals;
static int test_dealt_signal(void) { g_dealt_signals++; return 1; }
#define SD_DEALT_SIGNAL test_dealt_signal
/* Windows' part of the pictures, as this test plays it: which file was asked for, and what comes back */
static int g_icon_asks, g_icon_none;
static char g_icon_asked[512];
static unsigned char* test_file_icon(const char* path, int* len);
#define SD_FILE_ICON test_file_icon
/* ...and the monitoring process, asked over the pipe (src/ask.c): what was asked, what it says */
static char g_asked[600];
static const char* g_ask_says = 0;          /* 0 = nobody answers */
static int test_ask(const char* request, char* out, int cap);
#define SD_ASK test_ask
/* ...and the setup window, which this test never opens: how often it was asked for, with which address */
static int g_setup_opens, g_setup_can = 1;
static char g_setup_server[512];
static int test_setup_open(const char* server);
#define SD_SETUP_OPEN test_setup_open
/* ...and the programs that are running (src/apps.c), as this test plays them: no list unless one is set */
static int test_apps_read(void* out);
#define SD_APPS_READ test_apps_read
#include "../../src/localui.c"
static const SdApps* g_test_apps;
static int test_apps_read(void* out) {
    if (!g_test_apps) return 0;
    memcpy(out, g_test_apps, sizeof(SdApps));
    return 1;
}
static int test_setup_open(const char* server) {
    if (!g_setup_can) return 0;
    g_setup_opens++;
    sd_copy(g_setup_server, sizeof g_setup_server, server ? server : "");
    return 1;
}
#include "t.h"
#include <ctype.h>

static int count_of(const char* hay, const char* needle) {
    int n = 0;
    size_t l = strlen(needle);
    for (hay = strstr(hay, needle); hay; hay = strstr(hay + l, needle)) n++;
    return n;
}
static int has(const char* hay, const char* needle) { return strstr(hay, needle) != NULL; }
static int test_ask(const char* request, char* out, int cap) {
    sd_copy(g_asked, sizeof g_asked, request);
    if (!g_ask_says || (int)strlen(g_ask_says) >= cap) return -1;
    strcpy(out, g_ask_says);
    return (int)strlen(out);
}
static const unsigned char TEST_ICO[] = { 0, 0, 1, 0, 1, 0, 32, 32, 0, 0, 1, 0, 32, 0, 'p', 'i', 'c', 0, 0xff, '<', 's', '>' };
static unsigned char* test_file_icon(const char* path, int* len) {
    unsigned char* p;
    g_icon_asks++;
    sd_copy(g_icon_asked, sizeof g_icon_asked, path);
    *len = 0;
    if (g_icon_none || (p = (unsigned char*)malloc(sizeof TEST_ICO)) == NULL) return NULL;
    memcpy(p, TEST_ICO, sizeof TEST_ICO);
    *len = (int)sizeof TEST_ICO;
    return p;
}

/* ---- is it JSON? (a reader that accepts exactly what a browser's would) ---- */
static const char* js_ws(const char* p) { while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') p++; return p; }
static const char* js_value(const char* p, int depth);
static const char* js_string(const char* p) {
    if (*p != '"') return NULL;
    for (p++; *p && *p != '"'; p++) {
        if ((unsigned char)*p < 0x20) return NULL;                 /* a bare control character */
        if (*p == '\\') {
            p++;
            if (*p == 'u') {
                int i;
                for (i = 1; i <= 4; i++) if (!isxdigit((unsigned char)p[i])) return NULL;
                p += 4;
            } else if (!*p || !strchr("\"\\/bfnrt", *p)) return NULL;
        }
    }
    return *p == '"' ? p + 1 : NULL;
}
static const char* js_value(const char* p, int depth) {
    if (!p || depth > 16) return NULL;
    p = js_ws(p);
    if (*p == '"') return js_string(p);
    if (*p == '{' || *p == '[') {
        char close = *p == '{' ? '}' : ']';
        int obj = *p == '{';
        p = js_ws(p + 1);
        if (*p == close) return p + 1;
        for (;;) {
            if (obj) {
                p = js_string(js_ws(p));
                if (!p) return NULL;
                p = js_ws(p);
                if (*p++ != ':') return NULL;
            }
            p = js_value(p, depth + 1);
            if (!p) return NULL;
            p = js_ws(p);
            if (*p == close) return p + 1;
            if (*p++ != ',') return NULL;
        }
    }
    if (strncmp(p, "null", 4) == 0) return p + 4;
    if (strncmp(p, "true", 4) == 0) return p + 4;
    if (strncmp(p, "false", 5) == 0) return p + 5;
    if (*p == '-' || isdigit((unsigned char)*p)) {
        if (*p == '-') p++;
        if (!isdigit((unsigned char)*p)) return NULL;
        while (isdigit((unsigned char)*p)) p++;
        return p;
    }
    return NULL;
}
static int json_ok(const char* s) {
    const char* e = js_value(s, 0);
    return e && *js_ws(e) == 0;
}
/* every byte is part of a well-formed UTF-8 character */
static int utf8_ok(const char* s) {
    const unsigned char* p = (const unsigned char*)s;
    while (*p) {
        int n = utf8_more(p);
        if (n < 0) return 0;
        p += n + 1;
    }
    return 1;
}
/* nothing a browser could take for markup, wherever the answer ends up */
static int no_markup(const char* s) { return !strchr(s, '<') && !strchr(s, '>') && !strchr(s, '&'); }

#define OUT_MAX SD_STATE_JSON_MAX
static char g_out[OUT_MAX];
static const SdRecent* g_rc;        /* the detections the next answer is made with */
static int g_nrc;
static const char* g_rules_ver = NULL;
static const SdPosture* g_po = NULL;
static int g_full;                  /* the last answer did not fit */
static PageIn in_of(const SdClientState* st, const SdLive* lv, long long now) {
    PageIn in;
    in.st = st; in.lv = lv; in.rc = g_rc; in.nrc = g_nrc; in.now = now; in.host = "PC-TANAKA";
    in.rules_at = 1798000000LL;
    in.rules_ver = g_rules_ver;
    in.po = g_po;
    return in;
}
static const char* state_for(const SdClientState* st, const SdLive* lv, long long now) {
    Buf b;
    PageIn in = in_of(st, lv, now);
    b.b = g_out; b.cap = sizeof g_out; b.len = 0; b.full = 0; g_out[0] = 0;
    build_state_json(&b, &in);
    g_full = b.full;
    return g_out;
}
static const char* live_for(const SdClientState* st, const SdLive* lv, long long now) {
    static char out[SD_LIVE_JSON_MAX];
    Buf b;
    PageIn in = in_of(st, lv, now);
    b.b = out; b.cap = sizeof out; b.len = 0; b.full = 0; out[0] = 0;
    build_live_json(&b, &in);
    g_full = b.full;
    return out;
}
static const char* sig_for(const SdClientState* st, const SdLive* lv, long long now) {
    static char sig[4][24];
    static int k;
    PageIn in = in_of(st, lv, now);
    k = (k + 1) % 4;
    state_sig(&in, sig[k], sizeof sig[k]);
    return sig[k];
}
static const char* esc(const char* s, int cap) {       /* bjson into a buffer of that size */
    static char out[4][256];
    static int k;
    Buf b;
    k = (k + 1) % 4;
    b.b = out[k]; b.cap = cap > 256 ? 256 : cap; b.len = 0; b.full = 0; out[k][0] = 0;
    bjson(&b, s);
    g_full = b.full;
    return out[k];
}
static void ev_set(SdEvent* e, const char* name, const char* value) {
    SdField* f = &e->fields[e->field_count++];
    sd_copy(f->name, sizeof f->name, name);
    sd_copy(f->value, sizeof f->value, value);
}
static SdEvent ev_of(const char* category) {
    static SdEvent e;
    memset(&e, 0, sizeof e);
    sd_copy(e.category, sizeof e.category, category);
    return e;
}
static SdRule rule_of(const char* id, const char* level, const char* title, const char* ja) {
    static SdRule r;
    memset(&r, 0, sizeof r);
    sd_copy(r.id, sizeof r.id, id); sd_copy(r.level, sizeof r.level, level);
    sd_copy(r.title, sizeof r.title, title); sd_copy(r.ja, sizeof r.ja, ja);
    return r;
}
/* ---- a real request to the page, over the loopback ---- */
/* Sends `req` to 127.0.0.1:port (slowly = a byte every 400 ms, never finishing) and reads the
 * answer. Returns the bytes read, -1 = could not connect; *ms = how long it took. */
static int http_ask(int port, const char* req, int slowly, char* out, int cap, int* ms) {
    SOCKET c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    DWORD tmo = 15000;
    ULONGLONG t = GetTickCount64();
    int len = 0, n;
    out[0] = 0;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((u_short)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (c == INVALID_SOCKET || connect(c, (struct sockaddr*)&a, sizeof a) != 0) { if (c != INVALID_SOCKET) closesocket(c); return -1; }
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof tmo);
    if (slowly) {
        u_long nb = 1;
        size_t i;
        ioctlsocket(c, FIONBIO, &nb);
        for (i = 0; i < 40; i++) {                         /* 16 seconds of it, unless the other side hangs up */
            char one = req[i % strlen(req)];
            if (one == '\r' || one == '\n') one = 'x';     /* the headers never end */
            if (send(c, &one, 1, 0) < 0 && WSAGetLastError() != WSAEWOULDBLOCK) break;
            n = recv(c, out + len, cap - 1 - len, 0);
            if (n > 0) len += n;
            if (n == 0) break;                             /* hung up */
            Sleep(400);
        }
    } else {
        send(c, req, (int)strlen(req), 0);
        while (len < cap - 1 && (n = recv(c, out + len, cap - 1 - len, 0)) > 0) len += n;
    }
    out[len] = 0;
    closesocket(c);
    if (ms) *ms = (int)(GetTickCount64() - t);
    return len;
}
static const char* body_of(const char* answer) { const char* b = strstr(answer, "\r\n\r\n"); return b ? b + 4 : ""; }

/* an answer as a file, to try against the page's script */
static void save(const char* dir, const char* name, const char* json) {
    char path[MAX_PATH];
    FILE* f;
    snprintf(path, sizeof path, "%s\\%s", dir, name);
    f = fopen(path, "wb");
    if (!f) return;
    fwrite(json, 1, strlen(json), f);
    fclose(f);
}

static SdClientState state_of(SdClientKind kind, long long now) {
    SdClientState st;
    memset(&st, 0, sizeof st);
    st.kind = kind;
    sd_copy(st.server, sizeof st.server, "https://sheepdog.example.test");
    sd_copy(st.sensor, sizeof st.sensor, "kernel");
    sd_copy(st.contact_name, sizeof st.contact_name, "佐藤");
    sd_copy(st.contact_phone, sizeof st.contact_phone, "03-0000-0000");
    st.server_ok = now - 40;
    if (kind == SD_ST_ATTENTION) st.last_high_at = now - 600;
    return st;
}

/* one detection as recent.jsonl gives it back (filled in place: a test with many of them has no room for copies) */
static void rec_set(SdRecent* r, long long t, const char* level, const char* id, const char* image, const char* parent) {
    memset(r, 0, sizeof *r);
    r->t = t;
    sd_copy(r->level, sizeof r->level, level);
    sd_copy(r->id, sizeof r->id, id);
    sd_copy(r->category, sizeof r->category, "process_creation");
    sd_copy(r->ja, sizeof r->ja, "Word や Excel などが、命令を実行するアプリを起動しました");
    sd_copy(r->image, sizeof r->image, image);
    sd_copy(r->parent, sizeof r->parent, parent);
}
/* a new one at the front of a list that is newest first */
static void rec_push(SdRecent* q, int* n, long long t, const char* level, const char* id, const char* image, const char* parent) {
    memmove(q + 1, q, sizeof(SdRecent) * (size_t)*n);
    rec_set(q, t, level, id, image, parent);
    (*n)++;
}

/* The two below are functions of their own, not blocks of main(): main()'s locals are near
 * what the stack holds (the builders it calls are laid into it, each with its buffers). */
/* ---- which detections the icon by the clock speaks about (recent.c) ---- */
__declspec(noinline) /* the icon's menu, and notifications off for a while (traymenu.c): apart from main(), whose
 * stack is near its end */
static void traymenu_checks(void) {
    const long long now = 1800000000LL;
    wchar_t w[96], hm[16];
    HBITMAP pic;
    CHECK(sd_quiet_left(0, now) == 0 && sd_quiet_left(now, now) == 0 && sd_quiet_left(now - 5, now) == 0,
          "notifications are on: never asked, or the time is over");
    CHECK(sd_quiet_left(now + 600, now) == 600 && sd_quiet_left(now + SD_QUIET_S, now) == SD_QUIET_S,
          "notifications are off for what is left of the four hours");
    CHECK(sd_quiet_left(now + 90LL * 24 * 3600, now) == SD_QUIET_S,
          "a time far ahead (the clock was set back, or something else wrote it): four hours at the most, never off for good");
    sd_traymenu_status(SD_ST_OK, 0, w, 96);
    CHECK(wcscmp(w, L"守られています") == 0, "the menu's first line: protected");
    sd_traymenu_status(SD_ST_ATTENTION, 0, w, 96);
    CHECK(wcscmp(w, L"不審な動きを見つけました") == 0, "the menu's first line: something was found");
    sd_traymenu_status(SD_ST_NOT_ENROLLED, 1, w, 96);
    CHECK(wcscmp(w, L"登録が無効になっています") == 0, "the menu's first line: removed at the console");
    sd_traymenu_status(SD_ST_STOPPED, 0, w, 8);
    CHECK(wcslen(w) == 7, "a short buffer: cut, and closed");
    sd_traymenu_quiet(0, w, 96);
    CHECK(wcscmp(w, L"通知を 4 時間止める") == 0, "the item that turns notifications off says for how long");
    sd_traymenu_hhmm(now + 600, hm, 16);
    sd_traymenu_quiet(now + 600, w, 96);
    CHECK(hm[0] && wcsstr(w, L"通知を再開する") == w && wcsstr(w, hm) != NULL && wcsstr(w, L"まで止めています") != NULL,
          "while they are off: the item turns them on again, and says until when");
    sd_lang_set(SD_LANG_EN);
    sd_traymenu_status(SD_ST_OK, 0, w, 96);
    CHECK(wcscmp(w, L"This PC is protected") == 0, "the menu's first line in English: the page's headline");
    sd_traymenu_status(SD_ST_NOT_ENROLLED, 0, w, 96);
    CHECK(wcscmp(w, L"Not registered yet") == 0, "...not registered");
    sd_traymenu_quiet(0, w, 96);
    CHECK(wcscmp(w, L"Turn off notifications for 4 hours") == 0, "...the item that turns notifications off");
    sd_traymenu_quiet(now + 600, w, 96);
    CHECK(wcsstr(w, L"Resume notifications (off until ") == w && wcsstr(w, hm) != NULL, "...and the one that turns them on again");
    sd_lang_set(SD_LANG_KO);
    sd_traymenu_status(SD_ST_ISOLATED, 0, w, 96);
    CHECK(wcscmp(w, L"네트워크에서 분리되어 있습니다") == 0, "the menu's first line in Korean");
    sd_traymenu_quiet(0, w, 96);
    CHECK(wcscmp(w, L"4시간 동안 알림 끄기") == 0, "...the item that turns notifications off");
    sd_traymenu_quiet(now + 600, w, 96);
    CHECK(wcsstr(w, L"알림 다시 켜기") == w && wcsstr(w, hm) != NULL, "...and the one that turns them on again");
    sd_lang_set(SD_LANG_JA);
    pic = sd_trayicon_bitmap(16, 0);
    {
        BITMAP bm;
        int ok = pic && GetObjectW(pic, sizeof bm, &bm) == sizeof bm && bm.bmWidth == 16 && bm.bmBitsPixel == 32 && bm.bmBits;
        const DWORD* px = ok ? (const DWORD*)bm.bmBits : NULL;
        int i, solid = 0, clear = 0, premul = 1;
        for (i = 0; px && i < 256; i++) {
            DWORD a = px[i] >> 24;
            if (a == 255) solid++;
            if (a == 0) clear++;
            if (((px[i] >> 16) & 255) > a || ((px[i] >> 8) & 255) > a || (px[i] & 255) > a) premul = 0;
        }
        CHECK(ok && solid > 60 && clear > 20 && premul, "the shield as a menu's picture: 16x16, see-through around it, colours times alpha (%d solid, %d clear)", solid, clear);
        if (pic) DeleteObject(pic);
    }
    CHECK(sd_trayicon_bitmap(4, 0) == NULL && sd_trayicon_bitmap(100000, 0) == NULL, "no picture of a size nobody shows");
}

/* what the PC is mainly used for, and what is said by the clock (purpose.c, recent.c) */
__declspec(noinline) static void purpose_checks(void) {
        static SdPopup p;
        static SdRecent q[40];
        static const struct { const char* image; const char* signer; const char* cmd; const char* p1; const char* s1; const char* p2; const char* s2; const char* want; } T[] = {
            { "C:\\W\\powershell.exe", "Microsoft Windows", "powershell -enc AAAA", "C:\\P\\Code.exe", "Microsoft Corporation", NULL, NULL, "da" },
            { "C:\\W\\powershell.exe", "Microsoft Windows", "powershell -enc AAAA", "C:\\W\\cmd.exe", "Microsoft Windows", "C:\\P\\claude.exe", "Anthropic, PBC", "da" },
            { "C:\\P\\node.exe", "OpenJS Foundation", "node a.js", "C:\\P\\Cursor.exe", "Anysphere, Inc.", NULL, NULL, "d" },
            { "C:\\W\\net.exe", "Microsoft Windows", "net user", "C:\\W\\explorer.exe", "Microsoft Windows", NULL, NULL, "a" },
            { "C:\\W\\powershell.exe", "Microsoft Windows", "powershell -enc AAAA", "C:\\x\\Code.exe", "Somebody Else Ltd", NULL, NULL, "a" },
            { "C:\\W\\powershell.exe", "", "powershell -enc AAAA", "C:\\x\\Code.exe", "", NULL, NULL, "" },
            { "C:\\W\\powershell.exe", "Microsoft Windows", "powershell Set-MpPreference -x 1", "C:\\P\\Code.exe", "Microsoft Corporation", NULL, NULL, "" },
            { "C:\\W\\net.exe", "Microsoft Windows", "net use \\\\pc2\\C$", "C:\\P\\Code.exe", "Microsoft Corporation", NULL, NULL, "" },
        };
        SdPopupSay say;
        SdEvent e;
        char by[4];
        long long T0 = 1800000000LL;
        int i, qn = 0;
        printf("localui: what the PC is mainly used for\n");
        for (i = 0; i < (int)(sizeof T / sizeof T[0]); i++) {
            e = ev_of("process_creation");
            ev_set(&e, "Image", T[i].image); ev_set(&e, "Signer", T[i].signer); ev_set(&e, "CommandLine", T[i].cmd);
            ev_set(&e, "ParentImage", T[i].p1); ev_set(&e, "ParentSigner", T[i].s1);
            if (T[i].p2) { ev_set(&e, "ParentImage2", T[i].p2); ev_set(&e, "ParentSigner2", T[i].s2); }
            purpose_mark(&e, by);
            CHECK(strcmp(by, T[i].want) == 0, "whose doing it is, case %d: \"%s\"", i, by);
        }
        for (i = 0; i < 2; i++) {               /* the same detection, its starter known and then only claimed */
            e = ev_of("process_creation");
            ev_set(&e, "Image", "C:\\W\\net.exe"); ev_set(&e, "Signer", "Microsoft Windows"); ev_set(&e, "CommandLine", "net user");
            ev_set(&e, "ParentImage", "C:\\P\\Code.exe"); ev_set(&e, "ParentSigner", "Microsoft Corporation");
            if (i) ev_set(&e, "ParentSpoofed", "true");
            purpose_mark(&e, by);
            if (!i) CHECK(strcmp(by, "da") == 0, "a tool started by a development app: both (\"%s\")", by);
        }
        CHECK(strcmp(by, "a") == 0, "a starter that was only claimed does not count");
        sd_popup_init(&p); sd_popup_pick(&p, q, 0, T0, &say);
        p.use = SD_USE_DEV;
        rec_push(q, &qn, T0 + 10, "medium", "r1", "C:\\a.exe", "C:\\Code.exe"); strcpy(q[0].by, "d");
        CHECK(sd_popup_pick(&p, q, qn, T0 + 11, &say) == 0, "development: nothing is said about what a development app started");
        rec_push(q, &qn, T0 + 50, "high", "r1", "C:\\a.exe", "C:\\Code.exe"); strcpy(q[0].by, "d");
        CHECK(sd_popup_pick(&p, q, qn, T0 + 51, &say) == 1 && say.important, "...an important one is said all the same");
        rec_push(q, &qn, T0 + 90, "medium", "r2", "C:\\a.exe", "C:\\b.exe");
        CHECK(sd_popup_pick(&p, q, qn, T0 + 91, &say) == 1, "...and so is what something else started");
        p.use = SD_USE_ADMIN;
        rec_push(q, &qn, T0 + 130, "medium", "r3", "C:\\net.exe", "C:\\x.exe"); strcpy(q[0].by, "a");
        CHECK(sd_popup_pick(&p, q, qn, T0 + 131, &say) == 1, "administration: a tool is said once");
        rec_push(q, &qn, T0 + 170, "medium", "r3", "C:\\cmd.exe", "C:\\y.exe"); strcpy(q[0].by, "a");
        CHECK(sd_popup_pick(&p, q, qn, T0 + 171, &say) == 0, "...the same rule by another tool is not said again");
        rec_push(q, &qn, T0 + 210, "medium", "r3", "C:\\z.exe", "C:\\y.exe");
        CHECK(sd_popup_pick(&p, q, qn, T0 + 211, &say) == 1, "...by something that is no tool of an administrator, it is");
}

__declspec(noinline) static void popup_checks(void) {
        static SdPopup pp, pq;
        static SdRecent q[40];
        static unsigned char pk[SD_POPUP_SEEN * 16 + 64];
        SdPopupSay say;
        char title[200], text[1100];
        const char* WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE";
        const char* PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        const char* CODE = "C:\\Users\\tanaka\\AppData\\Local\\Programs\\Code\\Code.exe";
        long long T0 = 1800000000LL;
        int qn = 0, len, k;

        sd_popup_init(&pp);
        CHECK(sd_popup_pick(&pp, q, 0, T0, &say) == 0, "no detections: nothing to say");
        sd_popup_init(&pp);
        rec_push(q, &qn, T0 - 100, "high", "office_child_shell", PS, WORD);
        CHECK(sd_popup_pick(&pp, q, qn, T0, &say) == 0 && sd_popup_pick(&pp, q, qn, T0 + 5, &say) == 0,
              "what was already there when the tray started is not said");

        rec_push(q, &qn, T0 + 10, "medium", "ps_encoded", PS, CODE);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 12, &say) == 1 && !say.important && say.more == 0 && strcmp(say.r.id, "ps_encoded") == 0,
              "a new one of the middle kind is said");
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 17, &say) == 0, "...once");
        rec_push(q, &qn, T0 + 70, "medium", "ps_encoded", "c:\\windows\\system32\\windowspowershell\\v1.0\\POWERSHELL.EXE", CODE);
        sd_copy(q[0].target, sizeof q[0].target, "C:\\some\\other\\file.txt");
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 72, &say) == 0,
              "the same rule by the same program started by the same program is not said again, whatever the capitals and the file");
        rec_push(q, &qn, T0 + 80, "medium", "ps_encoded", PS, WORD);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 82, &say) == 1 && strcmp(say.r.parent, WORD) == 0, "started by another program: that is a new thing");
        rec_push(q, &qn, T0 + 85, "medium", "ps_download_exec", PS, WORD);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 86, &say) == -1, "right after a notification the next one waits");
        rec_push(q, &qn, T0 + 90, "critical", "lsass_dump_comsvcs", "C:\\Windows\\System32\\rundll32.exe", PS);
        rec_push(q, &qn, T0 + 91, "high", "defender_disable", PS, WORD);
        rec_push(q, &qn, T0 + 92, "low", "proc_whoami", "C:\\Windows\\System32\\whoami.exe", PS);
        rec_push(q, &qn, T0 + 93, "high", SD_STOP_ORG_RULE_ID, "C:\\x\\game.exe", "");
        rec_push(q, &qn, T0 + 93, "high", SD_STOP_RULE_ID, "C:\\x\\game2.exe", "");
        rec_push(q, &qn, T0 + 94, "medium", "net_new_device", "", "");
        sd_copy(q[0].category, sizeof q[0].category, "network_device");
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 82 + SD_POPUP_GAP, &say) == 1 && say.important && strcmp(say.r.id, "lsass_dump_comsvcs") == 0 && say.more == 2,
              "what came meanwhile is said together: the gravest one, and how many others (not the low ones, not what has a notification of its own): %s +%d",
              say.r.id, say.more);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 200, &say) == 0, "...and that is all of them");

        /* two in the same second, the second written after the first was looked at */
        rec_push(q, &qn, T0 + 300, "medium", "certutil_decode", "C:\\Windows\\System32\\certutil.exe", CODE);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 300, &say) == 1, "one in this very second is said");
        rec_push(q, &qn, T0 + 300, "medium", "bitsadmin_transfer", "C:\\Windows\\System32\\bitsadmin.exe", CODE);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 300 + SD_POPUP_GAP, &say) == 1 && strcmp(say.r.id, "bitsadmin_transfer") == 0,
              "another of the same second, written a moment later, is not passed over");

        /* how long a thing stays quiet */
        rec_push(q, &qn, T0 + 3600, "critical", "lsass_dump_comsvcs", "C:\\Windows\\System32\\rundll32.exe", PS);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 3601, &say) == 0, "an important one is not said twice within the day");
        rec_push(q, &qn, T0 + 3600 + SD_POPUP_KEEP_HIGH + 5, "critical", "lsass_dump_comsvcs", "C:\\Windows\\System32\\rundll32.exe", PS);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 3600 + SD_POPUP_KEEP_HIGH + 6, &say) == 1 && say.important, "...and is said again a day after it last happened");
        rec_push(q, &qn, T0 + 20 * 86400, "medium", "ps_encoded", PS, CODE);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 20 * 86400 + 1, &say) == 0, "one of the middle kind stays quiet for weeks");
        rec_push(q, &qn, T0 + 45 * 86400, "medium", "ps_encoded", PS, CODE);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 45 * 86400 + 1, &say) == 0, "...and each time it happens the quiet time starts over");
        rec_push(q, &qn, T0 + 45 * 86400 + SD_POPUP_KEEP + 60, "medium", "ps_encoded", PS, CODE);
        CHECK(sd_popup_pick(&pp, q, qn, T0 + 45 * 86400 + SD_POPUP_KEEP + 61, &say) == 1, "after a month without it, it is news again");

        /* the test detection: the person pressed the button and waits for it, every time */
        {
            long long t = T0 + 90 * 86400;
            rec_push(q, &qn, t, "low", SD_TEST_RULE_ID, "C:\\Windows\\System32\\cmd.exe", "C:\\Program Files\\sheepdog\\sheepdogw.exe");
            CHECK(sd_popup_pick(&pp, q, qn, t + 1, &say) == 1 && strcmp(say.r.id, SD_TEST_RULE_ID) == 0, "the test detection is said, low as it is");
            sd_popup_text(&say, "佐藤", 1, title, sizeof title, text, sizeof text);
            CHECK(strcmp(title, "テスト検知を記録しました") == 0 && has(text, "見守りは働いています"), "...in its own words");
            rec_push(q, &qn, t + 60, "low", SD_TEST_RULE_ID, "C:\\Windows\\System32\\cmd.exe", "C:\\Program Files\\sheepdog\\sheepdogw.exe");
            CHECK(sd_popup_pick(&pp, q, qn, t + 61, &say) == 1, "...and again when the button is pressed again");
        }

        /* a list that is older than what was seen (the clock was set back): taken as it stands, nothing said */
        {
            static SdRecent old[2];
            rec_set(&old[0], T0 - 86400, "high", "defender_disable", PS, WORD);
            CHECK(sd_popup_pick(&pp, old, 1, T0 - 86000, &say) == 0, "a list from before what was seen says nothing");
            old[1] = old[0];
            rec_set(&old[0], T0 - 85000, "high", "office_child_shell", PS, WORD);
            CHECK(sd_popup_pick(&pp, old, 2, T0 - 84990, &say) == 1, "...and what comes after it is said as usual");
        }

        /* the words */
        rec_set(&say.r, T0, "high", "office_child_shell", PS, WORD); say.more = 0; say.important = 1;
        sd_popup_text(&say, "佐藤", 1, title, sizeof title, text, sizeof text);
        CHECK(strcmp(title, "不審な動きを見つけました") == 0
              && strcmp(text, "Word や Excel などが、命令を実行するアプリを起動しました (powershell.exe)。担当の佐藤さんに記録を送りました。作業は続けられます。") == 0,
              "an important one: what was found, by which program, and that the contact has it");
        CHECK(!has(text, "C:\\") && !has(text, "WINWORD"), "no folder and no other program in the notification");
        sd_popup_text(&say, "", 0, title, sizeof title, text, sizeof text);
        CHECK(has(text, "記録がまだ届いていません。担当者に知らせてください。"), "the records are not reaching the console: said, with no name when none is known");
        /* one person's own PC: nobody to tell - the console is where they look themselves */
        sd_popup_text(&say, SD_CONTACT_SOLO, 1, title, sizeof title, text, sizeof text);
        CHECK(has(text, "管理画面に記録を送りました。作業は続けられます。") && !has(text, "担当"), "alone: the record went to the console, no contact is named");
        sd_popup_text(&say, SD_CONTACT_SOLO, 0, title, sizeof title, text, sizeof text);
        CHECK(has(text, "記録がまだ管理画面に届いていません。") && !has(text, "担当") && !has(text, "知らせてください"), "alone and not connected: said, and nobody to tell");
        say.important = 0;
        sd_popup_text(&say, SD_CONTACT_SOLO, 1, title, sizeof title, text, sizeof text);
        CHECK(has(text, "心当たりがなければ、sheepdog の「検出の履歴」で確かめてください。") && !has(text, "担当"), "alone, a lesser one: where to look");
        say.important = 1;
        say.important = 0; say.more = 3; say.r.act = SD_ACT_KILLED;
        sd_copy(say.r.level, sizeof say.r.level, "medium");
        sd_popup_text(&say, "佐藤", 1, title, sizeof title, text, sizeof text);
        CHECK(strcmp(title, "確かめたい動きがありました") == 0
              && has(text, "(powershell.exe)。このアプリは止めました。ほかに 3 件あります。記録しました。心当たりがなければ、担当の佐藤さんに知らせてください。"),
              "one of the middle kind: calmer words; that the program was ended; how many more there are");
        say.important = 1;
        sd_popup_text(&say, SD_CONTACT_LOCAL, 0, title, sizeof title, text, sizeof text);
        CHECK(has(text, "このパソコンに記録しました。sheepdog の「検出の履歴」で確かめてください。") && !has(text, "管理画面") && !has(text, "担当"),
              "used without registering: it is on this PC (%s)", text);
        say.important = 0;
        say.r.ja[0] = 0; say.r.image[0] = 0; say.more = 0; say.r.act = 0;
        sd_popup_text(&say, "佐藤", 1, title, sizeof title, text, sizeof text);
        CHECK(has(text, "検出の定義データに当てはまる動きがありました。記録しました。") && !has(text, "()"), "a rule without words of its own, and no program: still a sentence");
        memset(say.r.ja, 0, sizeof say.r.ja);
        for (k = 0; k + 3 < (int)sizeof say.r.ja - 1; k += 3) memcpy(say.r.ja + k, "\xe3\x81\x82", 3);     /* the hiragana "a" (U+3042), as often as fits */
        memset(say.r.image, 0, sizeof say.r.image);
        strcpy(say.r.image, "C:\\x\\");
        for (k = 5; k + 3 < (int)sizeof say.r.image - 5; k += 3) memcpy(say.r.image + k, "\xe3\x81\x84", 3);
        {
            char longname[400];
            wchar_t w[1100];
            memset(longname, 0, sizeof longname);
            for (k = 0; k + 3 < 300; k += 3) memcpy(longname + k, "\xe4\xbd\x90", 3);                      /* a kanji, U+4F50 */
            sd_popup_text(&say, longname, 1, title, sizeof title, text, sizeof text);
            len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, w, 1100);
            CHECK(len > 0 && len <= 256 && has(text, "に知らせてください。"), "the longest names there can be: whole characters, and the last sentence is still there (%d characters)", len - 1);
        }

        /* the same in English and in Korean: the person's language, whatever the rule's sentence is in */
        sd_lang_set(SD_LANG_EN);
        rec_set(&say.r, T0, "high", "office_child_shell", PS, WORD); say.more = 0; say.important = 1;
        sd_popup_text(&say, "Sato", 1, title, sizeof title, text, sizeof text);
        CHECK(strcmp(title, "Suspicious activity was found") == 0
              && strcmp(text, "Word, Excel or a similar app started an app that runs commands (powershell.exe). "
                              "The record was sent to Sato, your administrator. You can keep working.") == 0,
              "English: what was found, by which app, and that the contact has it (%s)", text);
        sd_popup_text(&say, "", 0, title, sizeof title, text, sizeof text);
        CHECK(has(text, "(powershell.exe). The record has not arrived yet. Please tell your administrator."), "...not reaching the console, nobody named");
        sd_popup_text(&say, SD_CONTACT_SOLO, 1, title, sizeof title, text, sizeof text);
        CHECK(has(text, "The record was sent to the admin page. You can keep working.") && !has(text, "administrator"), "...alone: no administrator is named");
        say.important = 0; say.more = 3; say.r.act = SD_ACT_KILLED;
        sd_popup_text(&say, "Sato", 1, title, sizeof title, text, sizeof text);
        CHECK(strcmp(title, "There was activity to check") == 0
              && has(text, "(powershell.exe). This app was stopped. There are 3 more. Recorded. If you do not recognize it, tell Sato, your administrator."),
              "...a lesser one, stopped, with more behind it: the sentences stand apart (%s)", text);
        say.r.ja[0] = 0; say.r.image[0] = 0; say.more = 0; say.r.act = 0;
        sd_copy(say.r.title, sizeof say.r.title, "Office application started a shell");
        sd_popup_text(&say, "", 1, title, sizeof title, text, sizeof text);
        CHECK(strncmp(text, "Office application started a shell. Recorded.", 45) == 0, "...a rule with a title only: its title (%s)", text);
        say.r.title[0] = 0;
        sd_popup_text(&say, "", 1, title, sizeof title, text, sizeof text);
        CHECK(strncmp(text, "There was activity that matches the detection definitions. Recorded.", 68) == 0 && !has(text, "()"), "...and one with no words at all: still a sentence");
        rec_set(&say.r, T0, "low", SD_TEST_RULE_ID, PS, WORD);
        sd_popup_text(&say, "Sato", 1, title, sizeof title, text, sizeof text);
        CHECK(strcmp(title, "The test detection was recorded") == 0 && has(text, "Monitoring is working."), "...the test detection");
        {
            /* a sentence and names as long as they come: 255 characters at the most, and the last sentence whole */
            char longname[200];
            wchar_t w[1100];
            rec_set(&say.r, T0, "high", "office_child_shell", PS, WORD); say.more = 12; say.important = 1; say.r.act = SD_ACT_KILLED;
            memset(say.r.ja, 0, sizeof say.r.ja);
            memset(say.r.title, 'T', sizeof say.r.title - 1);
            memset(say.r.image, 0, sizeof say.r.image);
            strcpy(say.r.image, "C:\\x\\");
            memset(say.r.image + 5, 'i', 200);
            memset(longname, 0, sizeof longname);
            memset(longname, 'n', 150);
            sd_popup_text(&say, longname, 1, title, sizeof title, text, sizeof text);
            len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, w, 1100);
            CHECK(len > 200 && len <= 256 && has(text, "\xE2\x80\xA6 (iiii") && has(text, "This app was stopped. There are 12 more. The record was sent to nnnn")
                  && strcmp(text + strlen(text) - 43, ", your administrator. You can keep working.") == 0,
                  "English, everything long: what was found is cut, the rest is whole (%d characters)", len - 1);
            sd_lang_set(SD_LANG_KO);
            memset(say.r.title, 0, sizeof say.r.title);
            for (k = 0; k + 3 < (int)sizeof say.r.title - 1; k += 3) memcpy(say.r.title + k, "\xea\xb0\x80", 3);      /* 가, as often as fits */
            sd_popup_text(&say, longname, 1, title, sizeof title, text, sizeof text);
            len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, w, 1100);
            CHECK(len > 200 && len <= 256 && has(text, " (iiii") && has(text, "\xeb\x8b\x98\xec\x97\x90\xea\xb2\x8c \xea\xb8\xb0\xeb\xa1\x9d\xec\x9d\x84 \xeb\xb3\xb4\xeb\x83\x88\xec\x8a\xb5\xeb\x8b\x88\xeb\x8b\xa4."),
                  "Korean, everything long: whole characters, 255 at the most, the last sentence is there (%d characters)", len - 1);
        }
        rec_set(&say.r, T0, "high", "office_child_shell", PS, WORD); say.more = 0; say.important = 1;
        sd_popup_text(&say, "\xea\xb9\x80\xeb\xaf\xbc\xec\x88\x98", 1, title, sizeof title, text, sizeof text);       /* 김민수 */
        CHECK(strcmp(title, "의심스러운 동작을 발견했습니다") == 0
              && strcmp(text, "Word나 Excel 등이 명령을 실행하는 앱을 실행했습니다 (powershell.exe). 담당자 김민수 님에게 기록을 보냈습니다. 작업은 계속하셔도 됩니다.") == 0,
              "Korean: what was found, by which app, and that the contact has it (%s)", text);
        sd_popup_text(&say, SD_CONTACT_SOLO, 0, title, sizeof title, text, sizeof text);
        CHECK(has(text, "기록이 아직 관리 화면에 전달되지 않았습니다.") && !has(text, "담당자"), "...alone and not connected: nobody to tell");
        sd_lang_set(SD_LANG_JA);

        /* kept across sign-ins: numbers only, and nothing that would keep a thing quiet for ever */
        len = sd_popup_pack(&pp, T0 + 91 * 86400, pk, sizeof pk);
        CHECK(len > 0 && len % 16 == 0 && len <= SD_POPUP_SEEN * 16, "what was said is kept as 16 bytes each (%d bytes)", len);
        {
            int leak = 0;
            for (k = 0; k + 4 < len; k++) if (memcmp(pk + k, "powe", 4) == 0 || memcmp(pk + k, "C:\\", 3) == 0) leak = 1;
            CHECK(!leak, "no name and no place is in it");
        }
        sd_popup_init(&pq);
        sd_popup_unpack(&pq, pk, len, T0 + 91 * 86400);
        qn = 0;
        rec_push(q, &qn, T0 + 91 * 86400, "medium", "ps_encoded", PS, CODE);
        sd_popup_pick(&pq, q, qn, T0 + 91 * 86400, &say);
        rec_push(q, &qn, T0 + 91 * 86400 + 30, "medium", "ps_encoded", PS, CODE);
        rec_push(q, &qn, T0 + 91 * 86400 + 31, "medium", "ps_encoded", PS, "C:\\never\\seen.exe");
        CHECK(sd_popup_pick(&pq, q, qn, T0 + 91 * 86400 + 32, &say) == 1 && say.more == 0 && has(say.r.parent, "never"),
              "after a new sign-in, what was said before is still known; a new thing is still said");
        memset(pk, 0xff, sizeof pk);
        sd_popup_init(&pq);
        sd_popup_unpack(&pq, pk, (int)sizeof pk, T0);
        for (k = 0, len = 0; k < SD_POPUP_SEEN; k++) if (pq.seen[k].key) len++;
        CHECK(len == 0, "times that cannot be (later than now) are not taken");
        sd_popup_unpack(&pq, pk, 7, T0);
        sd_popup_unpack(&pq, NULL, 0, T0);
        CHECK(pq.seen[0].key == 0, "a value cut short, or none: nothing known, no harm");
        /* more things than there is room for: the oldest make room */
        sd_popup_init(&pp);
        qn = 0;
        rec_push(q, &qn, T0, "medium", "x", "C:\\a.exe", "");
        sd_popup_pick(&pp, q, qn, T0, &say);
        for (k = 0; k < SD_POPUP_SEEN + 20; k++) {
            char image[64];
            snprintf(image, sizeof image, "C:\\tools\\t%d.exe", k);
            qn = 1;
            rec_push(q, &qn, T0 + 100 + k * 30, "medium", "exec_from_odd_folder", image, "");
            if (sd_popup_pick(&pp, q, qn, T0 + 100 + k * 30, &say) != 1) break;
            q[1] = q[0];
        }
        CHECK(k == SD_POPUP_SEEN + 20, "more different things than are remembered: each is still said once (%d)", k);
}

/* ---- the pictures of the log's lines: by the program's name, among the ones that are running ---- */
__declspec(noinline) static void feed_pic_checks(long long now) {
        static SdApps ap;
        static SdLive fl;
        SdClientState ok = state_of(SD_ST_OK, now);
        const char* CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
        const char* js;
        char want[200], req[64];
        int len = 0;
        const unsigned char* ico;
        memset(&ap, 0, sizeof ap);
        memset(&fl, 0, sizeof fl);
        fl.magic = 0x3256494cu; fl.size = sizeof fl; fl.started_at = now - 600;
        sd_live_feed(&fl, SD_LG_PROCESS, 0, "gone.exe", "explorer.exe", now - 9);
        sd_live_feed(&fl, SD_LG_PROCESS, 0, "secret.exe", "", now - 8);
        sd_live_feed(&fl, SD_LG_FILE, 0, "tool.exe", "", now - 7);
        sd_live_feed(&fl, SD_LG_PROCESS, 1, "Chrome.EXE", "explorer.exe", now - 6);
        sd_live_feed(&fl, SD_LG_OTHER, 0, "", "", now - 5);

        g_test_apps = NULL; g_feed_pic_at = 0; feed_pics_load();
        js = live_for(&ok, &fl, now);
        CHECK(json_ok(js) && count_of(js, "\"who\":") == 5 && !has(js, "\"ic\":"), "no list of running programs: the log has its lines, without pictures");

        ap.n = 4;
        sd_copy(ap.app[0].path, SD_APP_PATHSZ, CHROME);
        sd_copy(ap.app[1].path, SD_APP_PATHSZ, "C:\\Program Files\\Tool\\tool.exe");
        sd_copy(ap.app[2].path, SD_APP_PATHSZ, "D:\\portable\\TOOL.EXE");
        sd_copy(ap.app[3].path, SD_APP_PATHSZ, "C:\\Users\\zz-somebody-else\\AppData\\Local\\secret.exe");
        g_test_apps = &ap;
        feed_pics_load();
        CHECK(!has(live_for(&ok, &fl, now), "\"ic\":"), "the running programs are not read again for every asking");
        g_feed_pic_at = 0; feed_pics_load();
        js = live_for(&ok, &fl, now);
        snprintf(want, sizeof want, "\"who\":\"Chrome.EXE\",\"what\":\"explorer.exe\",\"ic\":\"%016llx\"}", icon_key(CHROME));
        CHECK(json_ok(js) && has(js, want), "a line whose program is running gets the key of its picture, whatever the capitals");
        CHECK(count_of(js, "\"ic\":") == 1, "none for a name two different programs have, for another person's program, or for one that is gone (%d)", count_of(js, "\"ic\":"));
        snprintf(req, sizeof req, "GET /api/icon/%016llx ", icon_key(CHROME));
        g_icon_none = 0; g_icon_asked[0] = 0;
        ico = icon_answer(req, &len);
        CHECK(ico != NULL && len == (int)sizeof TEST_ICO && strcmp(g_icon_asked, CHROME) == 0, "...and the picture asked for by that key is that program's");
        {
            static char vj[SD_LIVE_JSON_MAX];
            Buf b;
            PageIn in = in_of(&ok, &fl, now);
            b.b = vj; b.cap = sizeof vj; b.len = 0; b.full = 0; vj[0] = 0;
            g_feed_pic_n = 0;               /* as in the monitoring process, where the table is never filled */
            build_view_json(&b, &in);
            CHECK(json_ok(vj) && has(vj, "Chrome.EXE") && !has(vj, "\"ic\":"), "what the console is told has the lines and no keys of pictures");
        }
        /* a program that has ended keeps the picture it had; a table that is full starts over */
        g_feed_pic_at = 0; feed_pics_load();
        CHECK(has(live_for(&ok, &fl, now), want), "the page's own answer has the pictures again");
        ap.n = 1;
        sd_copy(ap.app[0].path, SD_APP_PATHSZ, "C:\\Windows\\System32\\gone.exe");
        g_feed_pic_at = 0; feed_pics_load();
        js = live_for(&ok, &fl, now);
        CHECK(has(js, want) && count_of(js, "\"ic\":") == 2, "a program that has ended keeps its picture, and a new one gets its own (%d)", count_of(js, "\"ic\":"));
        {
            unsigned k;
            ap.n = SD_APPS_MAX;
            for (k = 0; k < SD_APPS_MAX; k++) snprintf(ap.app[k].path, SD_APP_PATHSZ, "C:\\Program Files\\Many\\m%u.exe", k);
            g_feed_pic_at = 0; feed_pics_load();
            CHECK(g_feed_pic_n == SD_APPS_MAX && !has(live_for(&ok, &fl, now), "\"ic\":"), "more programs than the table holds: it starts over with the ones that are running");
        }
        g_feed_pic_n = 0;
        g_test_apps = NULL; g_feed_pic_at = 0; feed_pics_load();
}

/* what became of the detections at the console (recent.c: sd_settled_*) */
static void settled_checks(void) {
    static SdRecent rc[4];
    static char text[256];
    char tmp[MAX_PATH], rpath[MAX_PATH], spath[MAX_PATH], a[20], b[20], c[20];
    SdRule r;
    SdEvent e;
    int n;
    printf("localui: what became of the detections\n");
    GetTempPathA(sizeof tmp, tmp);
    snprintf(rpath, sizeof rpath, "%ssheepdog-localui-%lu-settled.jsonl", tmp, GetCurrentProcessId());
    snprintf(spath, sizeof spath, "%ssheepdog-localui-%lu-settled.txt", tmp, GetCurrentProcessId());
    DeleteFileA(rpath); DeleteFileA(spath);
    CHECK(sd_settled_key("a", "bc") != sd_settled_key("ab", "c"), "a line's number is made of its time and its rule, each apart");
    snprintf(a, sizeof a, "%016llx", sd_settled_key("2026-12-29T07:11:26.123Z", "ps_encoded"));
    CHECK(strcmp(a, "5eee273a5f825c2a") == 0, "...and is the number the console makes of it (%s)", a);
    r = rule_of("ps_encoded", "medium", "PowerShell: encoded command", "中身を隠した命令が実行されました");
    e = ev_of("process_creation");
    ev_set(&e, "Image", "C:\\Program Files\\PowerShell\\7\\pwsh.exe");
    sd_copy(e.time, sizeof e.time, "2026-12-29T07:11:26.123Z");
    recent_add_to(rpath, &r, &e, SD_ACT_NONE, 1000);
    sd_copy(e.time, sizeof e.time, "2026-12-29T07:12:00.000Z");
    recent_add_to(rpath, &r, &e, SD_ACT_NONE, 1034);
    e.time[0] = 0;                                          /* (as an older version wrote it) */
    recent_add_to(rpath, &r, &e, SD_ACT_NONE, 1100);
    r.priv = 1;                                             /* for the console only */
    recent_add_to(rpath, &r, &e, SD_ACT_NONE, 1200);
    r.priv = 0;
    n = recent_load_from(rpath, rc, 4);
    CHECK(n == 3 && rc[0].t == 1100, "what a private rule found is not in the list the page and the notifications are made of");
    CHECK(n == 3 && rc[0].ts[0] == 0 && strcmp(rc[1].ts, "2026-12-29T07:12:00.000Z") == 0 && strcmp(rc[2].ts, "2026-12-29T07:11:26.123Z") == 0,
          "a line of the list keeps the event's own time");
    sd_settled_mark_from(spath, rc, n);
    CHECK(!rc[0].res && !rc[1].res && !rc[2].res, "the console has said nothing: no line is marked");
    snprintf(b, sizeof b, "%016llx", sd_settled_key(rc[1].ts, rc[1].id));
    snprintf(c, sizeof c, "%016llx", sd_settled_key("", "ps_encoded"));
    snprintf(text, sizeof text, "i%s h0123456789abcdef a%s u%s", a, b, c);
    sd_settled_keep_to(spath, text);
    sd_settled_mark_from(spath, rc, n);
    CHECK(rc[2].res == 'i' && rc[1].res == 'a', "what the console says of a line is on it, with how it came about");
    CHECK(!rc[0].res, "a line without a time is no line of the console's");
    snprintf(text, sizeof text, "x%sa%s %s", a, b, a);     /* not whole entries: run together, or without a letter */
    sd_settled_keep_to(spath, text);
    sd_settled_mark_from(spath, rc, n);
    CHECK(!rc[2].res && !rc[1].res, "only a whole entry counts");
    snprintf(text, sizeof text, "o%s.69523a1e.69523a20 w%s.69523a3c.0", a, b);
    sd_settled_keep_to(spath, text);
    sd_settled_mark_from(spath, rc, n);
    CHECK(rc[2].res == 'o' && rc[2].got == 0x69523a1eLL && rc[2].judged == 0x69523a20LL && rc[1].res == 'w' && rc[1].got == 0x69523a3cLL && rc[1].judged == 0,
          "...with when it arrived at the console and when it was judged (0 = not yet)");
    CHECK(!rc[0].res && !rc[0].got, "...and nothing on a line without a time");
    snprintf(text, sizeof text, "o%s.69523a1e w%s.zz.0 i%s.69523a1e.0123456789", a, b, a);
    sd_settled_keep_to(spath, text);
    sd_settled_mark_from(spath, rc, n);
    CHECK(!rc[2].res && !rc[2].got && !rc[1].res, "an entry with half its times, or with something else there, does not count");
    sd_settled_keep_to(spath, NULL);
    sd_settled_mark_from(spath, rc, n);
    CHECK(GetFileAttributesA(spath) == INVALID_FILE_ATTRIBUTES && !rc[1].res && !rc[2].res, "nothing settled any more: the marks are gone");
    DeleteFileA(rpath);
}

int main(int argc, char** argv) {
    long long real = sd_unix_now();
    long long now = real - real % 60 + 30;                /* mid-minute: "4 seconds ago" is in this minute */
    long long t0 = 1800000000LL - 1800000000LL % 60;      /* the start of a minute */
    static SdLive l, lv;
    static SdRecent rc[SD_RECENT_MAX + 2];
    static char buf[64 * 1024];
    SdClientState st;
    const SdLiveItem* it;
    const char* p;
    char name[64], rpath[MAX_PATH];
    int i, n;

    printf("localui_test\n");
    sd_lang_set(SD_LANG_JA);        /* the words are checked in Japanese (whatever this PC's Windows shows); the other two where they say so */

    /* --- the language (lang.c) --- */
    {
        char said[300];
        const wchar_t* same = L"a sentence nobody wrote down";
        CHECK(sd_lang_from_os(0x0411) == SD_LANG_JA && sd_lang_from_os(0x0412) == SD_LANG_KO && sd_lang_from_os(0x0409) == SD_LANG_EN
              && sd_lang_from_os(0x0809) == SD_LANG_EN && sd_lang_from_os(0x0804) == SD_LANG_EN && sd_lang_from_os(0x0407) == SD_LANG_EN,
              "the language of Windows: Japanese, Korean, and English for every other one");
        CHECK(sd_lang_of("en") == SD_LANG_EN && sd_lang_of("ja") == SD_LANG_JA && sd_lang_of("ko") == SD_LANG_KO
              && sd_lang_of("") == -1 && sd_lang_of("auto") == -1 && sd_lang_of("jax") == -1 && sd_lang_of(NULL) == -1
              && strcmp(sd_lang_code(SD_LANG_KO), "ko") == 0 && sd_lang_code(-1)[0] == 0 && sd_lang_code(7)[0] == 0,
              "the three codes the page knows, and nothing else");
        CHECK(sd_lang_choose("zh") == -1 && sd_lang_choose("") == -1 && sd_lang_choose(NULL) == -1 && sd_lang() == SD_LANG_JA,
              "a choice that is not one of them changes nothing");
        CHECK(sd_tw(same) == same && strcmp(sd_t("nobody wrote this down"), "nobody wrote this down") == 0, "a sentence without a wording is said as it is written");
        CHECK(wcscmp(sd_tw(L"Close"), L"閉じる") == 0 && strcmp(sd_t("This app was stopped."), "このアプリは止めました。") == 0, "Japanese");
        sd_lang_set(SD_LANG_KO);
        CHECK(wcscmp(sd_tw(L"Close"), L"닫기") == 0 && strcmp(sd_t("This app was stopped."), "이 앱을 중지했습니다.") == 0, "Korean");
        sd_rule_said("Word や Excel などが、命令を実行するアプリを起動しました", "Office app started a shell", 0, said, sizeof said);
        CHECK(strcmp(said, "Word나 Excel 등이 명령을 실행하는 앱을 실행했습니다") == 0, "what a rule found, in Korean (%s)", said);
        sd_lang_set(SD_LANG_EN);
        CHECK(wcscmp(sd_tw(L"Close"), L"Close") == 0 && strcmp(sd_t("This app was stopped."), "This app was stopped.") == 0, "English");
        sd_rule_said("Word や Excel などが、命令を実行するアプリを起動しました", "Office app started a shell", 0, said, sizeof said);
        CHECK(strcmp(said, "Word, Excel or a similar app started an app that runs commands") == 0, "what a rule found, in English (%s)", said);
        sd_rule_said("あとから届いた決まりの文", "A rule that came later", 0, said, sizeof said);
        CHECK(strcmp(said, "A rule that came later") == 0, "a rule this version has no wording for: its title, which is English");
        sd_rule_said("あとから届いた決まりの文", "", 0, said, sizeof said);
        CHECK(said[0] == 0, "...and nothing when it has no title either (the one who asks has a sentence for that)");
        sd_lang_set(SD_LANG_JA);
        sd_rule_said("あとから届いた決まりの文", "A rule that came later", 0, said, sizeof said);
        CHECK(strcmp(said, "あとから届いた決まりの文") == 0, "in Japanese the rule's own sentence is what is said");
        CHECK(sd_lang_words(1) > 60 && sd_lang_words(0) > 15, "the tables are there (%d, %d)", sd_lang_words(1), sd_lang_words(0));
    }

    /* --- the kinds --- */
    CHECK(sd_live_group("process_creation") == SD_LG_PROCESS && sd_live_group("process_access") == SD_LG_TAMPER
          && sd_live_group("create_remote_thread") == SD_LG_TAMPER && sd_live_group("registry_event") == SD_LG_SETTING
          && sd_live_group("file_event") == SD_LG_FILE && sd_live_group("driver_load") == SD_LG_LOAD
          && sd_live_group("image_load") == SD_LG_LOAD && sd_live_group("network_connection") == SD_LG_NET,
          "each kind of event is counted under its own heading");
    CHECK(sd_live_group("edr_selfprotect") == SD_LG_OTHER && sd_live_group("") == SD_LG_OTHER && sd_live_group(NULL) == SD_LG_OTHER,
          "a kind the page has no heading for goes under the last one");

    /* --- counting by minute --- */
    memset(&l, 0, sizeof l);
    for (i = 0; i < 5; i++) sd_live_note(&l, SD_LG_PROCESS, t0 + i);
    sd_live_note(&l, SD_LG_FILE, t0 + 59);
    CHECK(l.seen == 6 && l.group[SD_LG_PROCESS] == 5 && l.group[SD_LG_FILE] == 1 && l.last_event_at == t0 + 59,
          "six events: the total, the kinds and the time of the newest");
    CHECK(sd_live_minute(&l, t0 + 59, 0) == 6 && sd_live_minute(&l, t0 + 59, 1) == 0, "all six are in this minute");
    sd_live_note(&l, SD_LG_PROCESS, t0 + 60);
    sd_live_note(&l, SD_LG_PROCESS, t0 + 61);
    CHECK(sd_live_minute(&l, t0 + 61, 0) == 2 && sd_live_minute(&l, t0 + 61, 1) == 6, "the next minute starts its own count");
    CHECK(sd_live_minute(&l, t0 + 60 * 10, 0) == 0 && sd_live_minute(&l, t0 + 60 * 10, 9) == 2 && sd_live_minute(&l, t0 + 60 * 10, 10) == 6,
          "ten quiet minutes later the page reads them ten minutes back, and nothing now");
    CHECK(sd_live_minute(&l, t0 + 60 * 40, 29) == 0 && sd_live_minute(&l, t0 + 60 * 40, 0) == 0,
          "after forty quiet minutes nothing of it shows (the slots are not read as newer minutes)");
    sd_live_note(&l, SD_LG_PROCESS, t0 + 60 * 29);
    CHECK(sd_live_minute(&l, t0 + 60 * 29, 0) == 1 && sd_live_minute(&l, t0 + 60 * 29, 28) == 2 && sd_live_minute(&l, t0 + 60 * 29, 29) == 6,
          "an event 29 minutes on: the first minute is still the oldest bar");
    sd_live_note(&l, SD_LG_PROCESS, t0 + 60 * 30);
    CHECK(sd_live_minute(&l, t0 + 60 * 30, 0) == 1 && sd_live_minute(&l, t0 + 60 * 30, 29) == 2 && sd_live_minute(&l, t0 + 60 * 30, 1) == 1,
          "one minute more: its slot is reused, and starts from nothing");
    sd_live_note(&l, SD_LG_PROCESS, t0 + 60 * 200);
    for (i = 1; i < SD_LIVE_MINUTES && sd_live_minute(&l, t0 + 60 * 200, i) == 0; i++) {}
    CHECK(i == SD_LIVE_MINUTES && sd_live_minute(&l, t0 + 60 * 200, 0) == 1 && l.seen == 11,
          "after a long gap every older bar is empty; the total keeps counting");
    sd_live_note(&l, SD_LG_PROCESS, t0 + 60 * 100);       /* the clock was set back */
    for (i = 1; i < SD_LIVE_MINUTES && sd_live_minute(&l, t0 + 60 * 100, i) == 0; i++) {}
    CHECK(i == SD_LIVE_MINUTES && sd_live_minute(&l, t0 + 60 * 100, 0) == 1, "a clock set back starts the bars over");
    sd_live_note(&l, 99, t0 + 60 * 100);
    sd_live_note(&l, -1, t0 + 60 * 100);
    CHECK(l.group[SD_LG_OTHER] == 2, "a kind out of range is counted under the last heading, not written out of bounds");
    CHECK(sd_live_minute(&l, t0, -1) == 0 && sd_live_minute(&l, t0, SD_LIVE_MINUTES) == 0, "a minute outside the bars reads as nothing");
    /* --- the log of checked events --- */
    sd_base_name("C:\\Windows\\System32\\cmd.exe", name, sizeof name);            CHECK(strcmp(name, "cmd.exe") == 0, "a path is shown by its file name");
    sd_base_name("\\Device\\HarddiskVolume3\\a/b\\x.dll", name, sizeof name);     CHECK(strcmp(name, "x.dll") == 0, "...whichever way it is written");
    sd_base_name("powershell.exe", name, sizeof name);                           CHECK(strcmp(name, "powershell.exe") == 0, "a bare name stays");
    sd_base_name(NULL, name, sizeof name);                                       CHECK(name[0] == 0, "no path, no name");
    sd_base_name("C:\\x\\\xe8\xab\x8b\xe6\xb1\x82\xe6\x9b\xb8.exe", name, 8);
    CHECK(strcmp(name, "\xe8\xab\x8b\xe6\xb1\x82") == 0, "a long name is cut between characters, not inside one");
    sd_base_name("C:\\x\\a\x01\xff" "b.exe", name, sizeof name);                  CHECK(strcmp(name, "a b.exe") == 0, "bytes that are not text do not reach the page");

    memset(&l, 0, sizeof l);
    CHECK(sd_live_item(&l, 0) == NULL, "an empty log has no newest line");
    sd_live_feed(&l, SD_LG_PROCESS, 0, "cmd.exe", "explorer.exe", t0);
    sd_live_feed(&l, SD_LG_PROCESS, 0, "cmd.exe", "explorer.exe", t0 + 5);
    sd_live_feed(&l, SD_LG_PROCESS, 0, "cmd.exe", "explorer.exe", t0 + 9);
    it = sd_live_item(&l, 0);
    CHECK(l.feed_n == 1 && it && it->count == 3 && it->t == t0 + 9 && sd_live_item(&l, 1) == NULL,
          "the same thing three times in a row is one line with a count");
    sd_live_feed(&l, SD_LG_PROCESS, 1, "cmd.exe", "explorer.exe", t0 + 10);
    sd_live_feed(&l, SD_LG_SETTING, 0, "cmd.exe", "", t0 + 11);
    sd_live_feed(&l, SD_LG_SETTING, 0, "cmd.exe", "", t0 + 80);
    CHECK(l.feed_n == 4 && sd_live_item(&l, 2)->hit == 1 && sd_live_item(&l, 0)->count == 1 && sd_live_item(&l, 3)->count == 3,
          "a match, another kind, or a minute later starts a new line");
    sd_live_feed(&l, SD_LG_NET, 0, "a.exe", "", t0 + 81);
    sd_live_feed(&l, SD_LG_NET, 0, "b.exe", "", t0 + 82);
    sd_live_feed(&l, SD_LG_NET, 0, "c.exe", "", t0 + 83);
    sd_live_feed(&l, SD_LG_NET, 0, "a.exe", "", t0 + 84);
    CHECK(l.feed_n == 7 && strcmp(sd_live_item(&l, 0)->who, "a.exe") == 0 && sd_live_item(&l, 0)->count == 2 && sd_live_item(&l, 0)->t == t0 + 84
          && strcmp(sd_live_item(&l, 1)->who, "c.exe") == 0 && strcmp(sd_live_item(&l, 2)->who, "b.exe") == 0
          && sd_live_item(&l, 3)->group == SD_LG_SETTING && sd_live_item(&l, 3)->t == t0 + 80,
          "the same thing again with others in between: its line gets the count and moves to the top, the rest keep their order");
    sd_live_feed(&l, SD_LG_NET, 0, "b.exe", "", t0 + 70);     /* the clock was set back */
    CHECK(l.feed_n == 8 && sd_live_item(&l, 0)->count == 1, "a clock set back does not merge into a line from its future");
    for (i = 0; i < SD_LIVE_FEED + 5; i++) {
        snprintf(name, sizeof name, "p%d.exe", i);
        sd_live_feed(&l, SD_LG_PROCESS, 0, name, "", t0 + 100 + i);
    }
    snprintf(name, sizeof name, "p%d.exe", SD_LIVE_FEED + 4);
    CHECK(strcmp(sd_live_item(&l, 0)->who, name) == 0 && strcmp(sd_live_item(&l, SD_LIVE_FEED - 1)->who, "p5.exe") == 0
          && sd_live_item(&l, SD_LIVE_FEED) == NULL && sd_live_item(&l, -1) == NULL,
          "the log keeps the newest sixty, newest first");
    sd_live_feed(&l, 99, 0, NULL, NULL, t0 + 500);
    CHECK(sd_live_item(&l, 0)->group == SD_LG_OTHER && sd_live_item(&l, 0)->who[0] == 0, "a kind out of range and no names: still a line, under the last heading");

    /* --- the detections --- */
    {
        char tmp[MAX_PATH];
        SdRule r;
        SdEvent e;
        FILE* f;
        GetTempPathA(sizeof tmp, tmp);
        snprintf(rpath, sizeof rpath, "%ssheepdog-localui-%lu-recent.jsonl", tmp, GetCurrentProcessId());
        DeleteFileA(rpath);
        CHECK(recent_load_from(rpath, rc, SD_RECENT_MAX) == 0, "no file: no detections");

        r = rule_of("sd-office-spawns-shell", "high", "Office application starts a script host", "文書を開いたら、命令を実行するアプリが動きました");
        e = ev_of("process_creation");
        ev_set(&e, "Image", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        ev_set(&e, "ParentImage", "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE");
        ev_set(&e, "CommandLine", "powershell -enc SECRET-PASSWORD-123");
        recent_add_to(rpath, &r, &e, SD_ACT_KILLED, now - 7200);

        r = rule_of("sd-startup-file", "medium", "File written to a Startup folder", "起動時に自動で動く場所に、ファイルが置かれました");
        e = ev_of("file_event");
        ev_set(&e, "Image", "\\??\\C:\\Users\\tanaka\\Downloads\\setup \"new\".exe");
        ev_set(&e, "TargetFilename", "C:\\Users\\tanaka\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\upd.lnk");
        recent_add_to(rpath, &r, &e, SD_ACT_NONE, now - 600);

        r = rule_of("sd-lsass-access", "critical", "LSASS memory read", "パスワードを覚えている場所が、ほかのアプリに読まれました");
        e = ev_of("process_access");
        ev_set(&e, "SourceImage", "C:\\Users\\tanaka\\AppData\\Local\\Temp\\d.exe");
        ev_set(&e, "TargetImage", "C:\\Windows\\System32\\lsass.exe");
        recent_add_to(rpath, &r, &e, SD_ACT_KILL_FAILED, now - 30);

        n = recent_load_from(rpath, rc, SD_RECENT_MAX);
        CHECK(n == 3 && strcmp(rc[0].id, "sd-lsass-access") == 0 && rc[0].t == now - 30 && rc[0].act == SD_ACT_KILL_FAILED
              && strcmp(rc[0].image, "C:\\Users\\tanaka\\AppData\\Local\\Temp\\d.exe") == 0 && strcmp(rc[0].target, "C:\\Windows\\System32\\lsass.exe") == 0
              && strcmp(rc[0].category, "process_access") == 0 && strcmp(rc[0].level, "critical") == 0,
              "three detections come back newest first, with the program and what it was about");
        {
            SdRule r2 = rule_of("sd-reg", "high", "Run key", "起動時に動くアプリが登録されました");
            SdEvent e2 = ev_of("registry_event");
            SdRecent one[SD_RECENT_MAX];
            char p2[MAX_PATH + 8];
            snprintf(p2, sizeof p2, "%s.2", rpath);
            ev_set(&e2, "Image", "C:\\Windows\\System32\\reg.exe");
            ev_set(&e2, "TargetObject", "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Run");
            ev_set(&e2, "Details", "updater");
            recent_add_to(p2, &r2, &e2, SD_ACT_NONE, now);
            e2 = ev_of("registry_event");
            ev_set(&e2, "Image", "C:\\Windows\\System32\\reg.exe");
            ev_set(&e2, "TargetObject", "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon");
            recent_add_to(p2, &r2, &e2, SD_ACT_NONE, now + 1);
            i = recent_load_from(p2, one, SD_RECENT_MAX);
            CHECK(i == 2 && strcmp(one[1].target, "HKU\\S-1-5-21-1-2-3-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Run : updater") == 0
                  && strcmp(one[0].target, "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon") == 0,
                  "a registry key is named the way people write it (%s)", one[1].target);
            DeleteFileA(p2);
        }
        CHECK(strcmp(rc[1].image, "C:\\Users\\tanaka\\Downloads\\setup \"new\".exe") == 0 && has(rc[1].target, "\\Startup\\upd.lnk")
              && strcmp(rc[1].ja, "起動時に自動で動く場所に、ファイルが置かれました") == 0,
              "a kernel-style path and quotes in a name survive the round trip (%s)", rc[1].image);
        CHECK(strcmp(rc[2].parent, "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE") == 0 && rc[2].act == SD_ACT_KILLED,
              "what started the program, and that it was ended");
        f = fopen(rpath, "rb");
        buf[f ? fread(buf, 1, sizeof buf - 1, f) : 0] = 0;
        if (f) fclose(f);
        CHECK(!has(buf, "SECRET-PASSWORD") && !has(buf, "-enc"), "the command line is not in the file every user can read");

        f = fopen(rpath, "ab");
        if (f) { fputs("not a line of ours\n{\"t\":\"0\",\"id\":\"x\"}\n{\"t\":\"17", f); fclose(f); }
        CHECK(recent_load_from(rpath, rc, SD_RECENT_MAX) == 3, "lines that are not whole detections are left out");

        r = rule_of("sd-fill", "low", "Fill", "たくさん");
        e = ev_of("registry_event");
        ev_set(&e, "Image", "C:\\Windows\\regedit.exe");
        ev_set(&e, "TargetObject", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
        ev_set(&e, "Details", "Updater");
        for (i = 0; i < SD_RECENT_MAX + 10; i++) recent_add_to(rpath, &r, &e, SD_ACT_NONE, now - 20 + i % 10);
        n = recent_load_from(rpath, rc, SD_RECENT_MAX + 2);
        CHECK(n == SD_RECENT_MAX && strcmp(rc[SD_RECENT_MAX - 1].id, "sd-fill") == 0
              && strcmp(rc[0].target, "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run : Updater") == 0,
              "the file keeps the newest thirty (%d), and a registry value is named with its key", n);
        {
            WIN32_FILE_ATTRIBUTE_DATA fa;
            char t2[MAX_PATH + 8];
            snprintf(t2, sizeof t2, "%s.tmp", rpath);
            CHECK(GetFileAttributesExA(rpath, GetFileExInfoStandard, &fa) && fa.nFileSizeLow < SD_RECENT_MAX * 4096
                  && GetFileAttributesA(t2) == INVALID_FILE_ATTRIBUTES, "...in a file that stays small, with no temporary file left");
        }

        /* the three for the pages below */
        DeleteFileA(rpath);
        r = rule_of("sd-office-spawns-shell", "high", "Office application starts a script host", "文書を開いたら、命令を実行するアプリが動きました");
        e = ev_of("process_creation");
        ev_set(&e, "Image", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        ev_set(&e, "ParentImage", "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE");
        recent_add_to(rpath, &r, &e, SD_ACT_KILLED, now - 3 * 86400);
        r = rule_of("sd-startup-file", "medium", "File written to a Startup folder", "起動時に自動で動く場所に、ファイルが置かれました");
        e = ev_of("file_event");
        ev_set(&e, "Image", "C:\\Users\\tanaka\\Downloads\\<setup>.exe");
        ev_set(&e, "TargetFilename", "C:\\Users\\tanaka\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\upd.lnk");
        recent_add_to(rpath, &r, &e, SD_ACT_NONE, now - 7200);
        r = rule_of("sd-lsass-access", "critical", "LSASS memory read", "パスワードを覚えている場所が、ほかのアプリに読まれました");
        e = ev_of("process_access");
        ev_set(&e, "SourceImage", "C:\\Users\\tanaka\\AppData\\Local\\Temp\\d.exe");
        ev_set(&e, "TargetImage", "C:\\Windows\\System32\\lsass.exe");
        recent_add_to(rpath, &r, &e, SD_ACT_NONE, now - 600);
        n = recent_load_from(rpath, rc, SD_RECENT_MAX);
        DeleteFileA(rpath);
    }
    {
        char d[400];
        sd_dos_path("\\??\\C:\\a\\b.exe", d, sizeof d);          CHECK(strcmp(d, "C:\\a\\b.exe") == 0, "\\??\\C:\\... is shown as C:\\...");
        sd_dos_path("C:\\a\\b.exe", d, sizeof d);                 CHECK(strcmp(d, "C:\\a\\b.exe") == 0, "a path already in that form stays");
        sd_dos_path("\\Device\\NoSuchThing9\\a.exe", d, sizeof d); CHECK(strcmp(d, "\\Device\\NoSuchThing9\\a.exe") == 0, "a device with no drive letter is shown as it is");
        sd_dos_path("HKLM\\SOFTWARE\\x", d, sizeof d);            CHECK(strcmp(d, "HKLM\\SOFTWARE\\x") == 0, "a registry key is not a path to rewrite");
        sd_dos_path(NULL, d, sizeof d);                            CHECK(d[0] == 0, "nothing in, nothing out");
        {
            char dev[300], in[400], want[64];
            if (QueryDosDeviceA("C:", dev, sizeof dev)) {
                snprintf(in, sizeof in, "%s\\Windows\\notepad.exe", dev);
                sd_dos_path(in, d, sizeof d);
                snprintf(want, sizeof want, "C:\\Windows\\notepad.exe");
                CHECK(strcmp(d, want) == 0, "the kernel's name of drive C: is shown as C: (%s)", d);
            } else SKIP("this PC has no drive C: to name");
        }
    }

    /* --- a string as JSON --- */
    CHECK(strcmp(esc("cmd.exe", 256), "\"cmd.exe\"") == 0 && strcmp(esc("", 256), "\"\"") == 0 && strcmp(esc(NULL, 256), "\"\"") == 0,
          "a plain name is itself in quotes; nothing is an empty string");
    CHECK(strcmp(esc("a\"b\\c", 256), "\"a\\\"b\\\\c\"") == 0, "quotes and backslashes are escaped");
    CHECK(strcmp(esc("a\x01" "b\nc\x7f", 256), "\"a\\u0001b\\u000ac\\u007f\"") == 0, "control characters are written as \\u00XX");
    CHECK(strcmp(esc("<b>&</b>", 256), "\"\\u003cb\\u003e\\u0026\\u003c/b\\u003e\"") == 0, "< > & never leave as themselves");
    CHECK(strcmp(esc("\xe4\xbd\x90\xe8\x97\xa4", 256), "\"\xe4\xbd\x90\xe8\x97\xa4\"") == 0 && strcmp(esc("\xf0\x9f\x90\x91", 256), "\"\xf0\x9f\x90\x91\"") == 0,
          "Japanese and other characters pass as they are");
    CHECK(strcmp(esc("a\xff" "b", 256), "\"a\\ufffdb\"") == 0 && strcmp(esc("\x93\x63\x92\x86", 256), "\"\\ufffdc\\ufffd\\ufffd\"") == 0,
          "bytes that are not UTF-8 (a name in the PC's own code page) become U+FFFD, one each");
    CHECK(strcmp(esc("\xc0\xaf", 256), "\"\\ufffd\\ufffd\"") == 0 && strcmp(esc("\xe0\x80\xaf", 256), "\"\\ufffd\\ufffd\\ufffd\"") == 0
          && strcmp(esc("\xed\xa0\x80", 256), "\"\\ufffd\\ufffd\\ufffd\"") == 0 && strcmp(esc("\xf4\x90\x80\x80", 256), "\"\\ufffd\\ufffd\\ufffd\\ufffd\"") == 0,
          "overlong forms, surrogates and characters past the last one are not passed on");
    CHECK(strcmp(esc("a\xe3\x81", 256), "\"a\\ufffd\\ufffd\"") == 0 && strcmp(esc("\xe3", 256), "\"\\ufffd\"") == 0,
          "a character cut off at the end of the string is not read past the end");
    p = esc("\xe4\xbd\x90\xe8\x97\xa4\xe4\xbd\x90\xe8\x97\xa4", 10);
    CHECK(g_full && utf8_ok(p) && strlen(p) < 10, "a buffer that is too small: said so, and no character is cut in half (%s)", p);
    p = esc("abc", 256);
    CHECK(!g_full, "...and not said when it fits");

    /* --- the answers --- */
    memset(&lv, 0, sizeof lv);
    lv.rules = 55; lv.started_at = now - 3 * 3600;
    for (i = 0; i < 1234; i++) sd_live_note(&lv, SD_LG_PROCESS, now - 120);
    for (i = 0; i < 40; i++)   sd_live_note(&lv, SD_LG_SETTING, now - 60);
    for (i = 0; i < 7; i++)    sd_live_note(&lv, SD_LG_TAMPER, now - 4);
    sd_live_feed(&lv, SD_LG_PROCESS, 0, "chrome.exe", "explorer.exe", now - 120);
    sd_live_feed(&lv, SD_LG_SETTING, 0, "svchost.exe", "", now - 60);
    sd_live_feed(&lv, SD_LG_TAMPER, 1, "d.exe", "lsass.exe", now - 6);
    for (i = 0; i < 4; i++) sd_live_feed(&lv, SD_LG_FILE, 0, "<b>.exe", "", now - 4);

    st = state_of(SD_ST_OK, now);
    g_rc = NULL; g_nrc = 0;
    p = state_for(&st, &lv, now);
    snprintf(buf, sizeof buf, "{\"sig\":\"%s\",\"now\":%lld,\"v\":\"" SD_VERSION "\",\"kind\":\"ok\",\"host\":\"PC-TANAKA\","
             "\"server\":\"https://sheepdog.example.test\",\"local\":0,\"rules_now\":0,\"server_ok\":%lld,\"auth_rejected\":0,\"delivering\":", sig_for(&st, &lv, now), now, now - 40);
    CHECK(json_ok(p) && !g_full && strncmp(p, buf, strlen(buf)) == 0, "the state is JSON, and starts with the signature, the time, the version and the kind");
    CHECK(has(p, "\"sensor\":\"kernel\",\"contact_name\":\"\xe4\xbd\x90\xe8\x97\xa4\",\"contact_phone\":\"03-0000-0000\",\"notice\":\"\",\"notice_at\":0,")
          && utf8_ok(p), "the contact as it is, in UTF-8");
    CHECK(has(p, ",\"held\":0,\"solo\":0,\"ai_invite\":0,"), "an organisation's PC: not one person's own, nothing to offer");
    CHECK(has(p, ",\"lang\":\""), "the language picked on the page goes with the state (\"\" = none: the language of Windows)");
    {
        /* one person's own PC: the page hears it, and an open page is drawn again when it changes */
        SdClientState so = st;
        char was[24];
        sd_copy(was, sizeof was, sig_for(&st, &lv, now));
        so.solo = 1; so.ai_invite = 1;
        CHECK(has(state_for(&so, &lv, now), ",\"solo\":1,\"ai_invite\":1,") && strcmp(was, sig_for(&so, &lv, now)) != 0,
              "alone: said to the page, with another signature");
        /* whether support may look at what was found: what the server says, and when it was last chosen here */
        CHECK(has(state_for(&st, &lv, now), ",\"share\":\"\",\"share_at\":0,\"share_bad\":0,"), "a server that does not say whether support may look: the page is told nothing");
        so.share = SD_SHARE_ASK; sd_copy(was, sizeof was, sig_for(&so, &lv, now));
        CHECK(has(state_for(&so, &lv, now), ",\"share\":\"ask\","), "...not answered yet: \"ask\"");
        so.share = SD_SHARE_YES; so.share_at = now - 2;
        snprintf(buf, sizeof buf, ",\"share\":\"1\",\"share_at\":%lld,\"share_bad\":0,", now - 2);
        CHECK(has(state_for(&so, &lv, now), buf) && strcmp(was, sig_for(&so, &lv, now)) != 0, "...yes, with another signature");
        sd_copy(was, sizeof was, sig_for(&so, &lv, now)); so.share_bad = 1;
        CHECK(has(state_for(&so, &lv, now), ",\"share_bad\":1,") && strcmp(was, sig_for(&so, &lv, now)) != 0, "...or that the server did not take it");
        so.share = SD_SHARE_NO; CHECK(has(state_for(&so, &lv, now), ",\"share\":\"0\","), "...no");
        /* what this PC is mainly used for (purpose.c) */
        so.share_bad = 0; so.kind = SD_ST_OK; so.auth_rejected = 0; sd_copy(so.server, sizeof so.server, "https://s.example");
        CHECK(has(state_for(&st, &lv, now), ",\"purpose\":\"\",\"purpose_ask\":0,\"purpose_wish\":\"\",\"purpose_at\":0,\"purpose_bad\":0,\"purpose_held\":0,\"dev_app\":\""), "a server that does not say what the PC is used for: the page is told nothing");
        sd_copy(was, sizeof was, sig_for(&so, &lv, now)); so.purpose = SD_USE_WORK; so.purpose_ask = 1;
        CHECK(has(state_for(&so, &lv, now), ",\"purpose\":\"1\",\"purpose_ask\":1,") && strcmp(was, sig_for(&so, &lv, now)) != 0 && purpose_to_ask(&so), "alone and not asked yet: the page is to ask");
        so.kind = SD_ST_ISOLATED; CHECK(!purpose_to_ask(&so), "...not while the PC is cut off");
        so.kind = SD_ST_OK; so.solo = 0; CHECK(purpose_to_ask(&so), "an organization's PC: its person is asked too");
        sd_copy(was, sizeof was, sig_for(&so, &lv, now)); so.purpose_held = 1;
        CHECK(!purpose_to_ask(&so) && has(state_for(&so, &lv, now), ",\"purpose_held\":1,") && strcmp(was, sig_for(&so, &lv, now)) != 0, "...unless an administrator has chosen");
        so.purpose_wish = SD_USE_DEV; so.purpose_ask = 0;
        CHECK(!purpose_to_ask(&so) && has(state_for(&so, &lv, now), ",\"purpose\":\"1\",\"purpose_ask\":0,\"purpose_wish\":\"2\","), "then it shows what was wished for");
        so.solo = so.local = 1; so.purpose = 0; so.purpose_wish = 0; so.purpose_held = 0; CHECK(purpose_to_ask(&so), "used without registering, and nothing chosen: asked");
        so.purpose = SD_USE_DEV; CHECK(!purpose_to_ask(&so), "...chosen: not any more");
        so.local = 0; so.purpose = 0;
        /* when the page opens by itself after an installation (tray.c) */
        so.share = SD_SHARE_ASK; so.kind = SD_ST_OK; so.auth_rejected = 0; sd_copy(so.server, sizeof so.server, "https://s.example");
        CHECK(share_to_ask(&so), "one person's own PC, not asked yet: there is something to ask");
        so.share = SD_SHARE_NO;  CHECK(!share_to_ask(&so), "answered: nothing");
        so.share = SD_SHARE_ASK; so.solo = 0;              CHECK(!share_to_ask(&so), "an organization's PC: nothing");
        so.solo = 1; so.kind = SD_ST_ISOLATED;             CHECK(!share_to_ask(&so), "cut off from the network: not now");
        so.kind = SD_ST_OK; so.server[0] = 0;              CHECK(!share_to_ask(&so), "no server: nothing");
        p = state_for(&st, &lv, now);
    }
    snprintf(buf, sizeof buf, ",\"limits\":{\"feed\":%d,\"recent\":%d,\"check_stale\":%d},\"posture\":null,\"recent\":[],\"live\":{\"seen\":1281,\"rules\":55,"
             "\"started_at\":%lld,\"last_at\":%lld,\"g\":[1234,7,40,0,0,0,0],\"m\":[", SD_LIVE_FEED, SD_RECENT_MAX, SD_CHECK_STALE, now - 3 * 3600, now - 4);
    CHECK(has(p, buf), "how many lines are kept, no answer about the PC's own protection yet, no detections, and the counts by kind");
    {
        const char* m = strstr(p, "\"m\":[");
        const char* e = m ? strchr(m, ']') : NULL;
        int commas = 0;
        for (; m && e && m < e; m++) commas += *m == ',';
        CHECK(e && commas == SD_LIVE_MINUTES - 1 && has(p, ",0,1234,40,7],\"f\":["), "thirty minutes, oldest first: the newest is the last");
    }
    snprintf(buf, sizeof buf, "\"f\":[{\"t\":%lld,\"g\":3,\"h\":0,\"n\":4,\"who\":\"\\u003cb\\u003e.exe\",\"what\":\"\"},"
             "{\"t\":%lld,\"g\":1,\"h\":1,\"n\":1,\"who\":\"d.exe\",\"what\":\"lsass.exe\"},"
             "{\"t\":%lld,\"g\":2,\"h\":0,\"n\":1,\"who\":\"svchost.exe\",\"what\":\"\"},"
             "{\"t\":%lld,\"g\":0,\"h\":0,\"n\":1,\"who\":\"chrome.exe\",\"what\":\"explorer.exe\"}]}}", now - 4, now - 6, now - 60, now - 120);
    CHECK(has(p, buf) && strcmp(p + strlen(p) - 3, "]}}") == 0,
          "the log, newest first: when, the kind, a match, a repeat, the two names - and the answer ends there");
    CHECK(no_markup(p), "no < > & anywhere in it");
    if (argc > 1) save(argv[1], "state-ok.json", p);

    p = live_for(&st, &lv, now);
    snprintf(buf, sizeof buf, "{\"sig\":\"%s\",\"now\":%lld,\"server_ok\":%lld,\"check_at\":%lld,\"live\":{\"seen\":1281,", sig_for(&st, &lv, now), now, now - 40, st.check_at);
    CHECK(json_ok(p) && !g_full && strncmp(p, buf, strlen(buf)) == 0 && count_of(p, "{\"t\":") == 4 && no_markup(p),
          "what the page fetches every two seconds: the same signature, the time, the times an age is measured from, the counts and the log");
    p = live_for(&st, NULL, now);
    CHECK(json_ok(p) && has(p, ",\"live\":null}"), "...without counts, it says there are none");

    p = state_for(&st, NULL, now);
    CHECK(json_ok(p) && strcmp(p + strlen(p) - 25, ",\"recent\":[],\"live\":null}") == 0, "without counts (an older service) the state has none");
    {
        static const SdClientKind KINDS[] = { SD_ST_OK, SD_ST_ATTENTION, SD_ST_ISOLATED, SD_ST_NOT_ENROLLED, SD_ST_STOPPED };
        static const char* const NAMES[] = { "\"kind\":\"ok\"", "\"kind\":\"attention\"", "\"kind\":\"isolated\"", "\"kind\":\"not_enrolled\"", "\"kind\":\"stopped\"" };
        int good = 1;
        for (i = 0; i < 5; i++) {
            SdClientState k = state_of(KINDS[i], now);
            p = state_for(&k, &lv, now);
            good = good && json_ok(p) && has(p, NAMES[i]) && count_of(p, "\"kind\":") == 1;
        }
        CHECK(good, "each state by its name (the page's script knows these five)");
    }
    {   /* the page's "register again": only a PC without a registration the server accepts gets the setup window */
        SdClientState k = state_of(SD_ST_NOT_ENROLLED, now);
        static const SdClientKind OTHER[] = { SD_ST_OK, SD_ST_ATTENTION, SD_ST_ISOLATED, SD_ST_STOPPED };
        int none = 1;
        sd_copy(k.server, sizeof k.server, "https://console.example.org");
        k.auth_rejected = 1;
        g_setup_can = 0;
        CHECK(register_for(&k) == -1 && g_setup_opens == 0, "register again: the window cannot be opened (not the installed copy): not now");
        g_setup_can = 1;
        for (i = 0; i < 4; i++) {
            SdClientState o = state_of(OTHER[i], now);
            none = none && register_for(&o) == -1;
        }
        CHECK(none && g_setup_opens == 0, "register again: a PC that is registered (or stopped, or cut off) is not given the window");
        CHECK(register_for(&k) > 0 && g_setup_opens == 1 && strcmp(g_setup_server, "https://console.example.org") == 0,
              "register again: a PC the server refuses gets the setup window, with the address it is registered at");
        CHECK(register_for(&k) == 0 && g_setup_opens == 1, "...and not a second one a moment later");
    }
    {   /* stopped: nobody is counting and nobody is looking */
        SdClientState h = state_of(SD_ST_STOPPED, now);
        SdPosture po;
        memset(&po, 0, sizeof po);
        po.at = now; po.av = 1; po.fw = 1; po.wu_days = 3; po.enc = 1;
        g_po = &po; g_rc = rc; g_nrc = n;
        p = state_for(&h, &lv, now);
        CHECK(json_ok(p) && has(p, "\"posture\":null,") && strcmp(p + strlen(p) - 13, ",\"live\":null}") == 0 && count_of(p, "{\"t\":") == n,
              "stopped: no counts and no answer about the PC even if old ones are still readable; the detections stay");
        CHECK(has(live_for(&h, &lv, now), ",\"live\":null}"), "...and none every two seconds either");
        CHECK(strcmp(sig_for(&h, &lv, now), sig_for(&h, NULL, now)) == 0, "...so old counts that come and go do not make the page ask again");
        g_po = NULL;
    }

    /* the detections */
    st = state_of(SD_ST_ATTENTION, now);
    g_rc = rc; g_nrc = n;
    p = state_for(&st, &lv, now);
    snprintf(buf, sizeof buf, ",\"recent\":[{\"t\":%lld,\"act\":0,\"test\":0,\"level\":\"critical\",\"id\":\"sd-lsass-access\",\"cat\":\"process_access\","
             "\"ja\":\"パスワードを覚えている場所が、ほかのアプリに読まれました\",\"title\":\"LSASS memory read\","
             "\"image\":\"C:\\\\Users\\\\tanaka\\\\AppData\\\\Local\\\\Temp\\\\d.exe\",\"ic\":\"%016llx\",\"parent\":\"\",\"target\":\"C:\\\\Windows\\\\System32\\\\lsass.exe\"},", now - 600,
             icon_key("C:\\Users\\tanaka\\AppData\\Local\\Temp\\d.exe"));
    CHECK(json_ok(p) && n == 3 && has(p, buf) && count_of(p, "\"level\":") == 3, "the detections, newest first: when, the rule, the program and what it was about");
    snprintf(buf, sizeof buf, "{\"t\":%lld,\"act\":1,\"test\":0,\"level\":\"high\",\"id\":\"sd-office-spawns-shell\",\"cat\":\"process_creation\",", now - 3 * 86400);
    CHECK(has(p, buf) && has(p, "\"image\":\"C:\\\\Users\\\\tanaka\\\\Downloads\\\\\\u003csetup\\u003e.exe\"")
          && has(p, "\"parent\":\"C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE\"") && no_markup(p),
          "what started the program, that it was ended, and a name with markup in it as text");
    if (argc > 1) save(argv[1], "state-attention.json", p);
    {   /* what became of one at the console goes to the page, and the page is told to ask again */
        static char was[40];
        strcpy(was, sig_for(&st, &lv, now));
        rc[0].res = 'i';
        p = state_for(&st, &lv, now);
        CHECK(json_ok(p) && has(p, "\"level\":\"critical\",\"res\":\"i\",\"got\":0,\"judged\":0,\"id\":\"sd-lsass-access\"") && count_of(p, "\"res\":") == 1,
              "a detection that is settled at the console says so, and how");
        CHECK(strcmp(was, sig_for(&st, &lv, now)) != 0, "...and an open page asks again");
        rc[0].res = 1;      /* (not a letter: nothing the page could read) */
        CHECK(count_of(state_for(&st, &lv, now), "\"res\":") == 0, "what is no letter is not passed on");
        rc[0].res = 0;
        p = state_for(&st, &lv, now);
    }
    {
        SdRecent four[4];
        memcpy(four + 1, rc, sizeof(SdRecent) * 3);
        memset(&four[0], 0, sizeof four[0]);
        four[0].t = now - 5; four[0].act = SD_ACT_KILL_FAILED;
        sd_copy(four[0].level, sizeof four[0].level, "low");
        sd_copy(four[0].id, sizeof four[0].id, SD_TEST_RULE_ID);
        g_rc = four; g_nrc = 4;
        p = state_for(&st, &lv, now);
        snprintf(buf, sizeof buf, "\"recent\":[{\"t\":%lld,\"act\":2,\"test\":1,\"level\":\"low\",\"id\":\"" SD_TEST_RULE_ID "\",", now - 5);
        CHECK(json_ok(p) && has(p, buf) && count_of(p, "\"test\":1") == 1 && count_of(p, "\"test\":0") == 3,
              "a test detection is marked as one (by its rule), and so is a program that could not be ended");
        g_rc = rc; g_nrc = n;
    }

    {   /* what Windows itself does to protect the PC */
        SdClientState h = state_of(SD_ST_OK, now);
        SdPosture po, back;
        unsigned char on[SD_PF_COUNT];
        char path[MAX_PATH], a[24];
        memset(&po, 0, sizeof po);
        po.at = now - 600; po.av = 1; po.fw = 1; po.wu_days = 12; po.enc = 1;
        CHECK(posture_findings(&po, on) == 0 && posture_findings(NULL, on) == 0, "everything fine: nothing deserves a look");
        g_po = &po;
        strcpy(a, sig_for(&h, &lv, now));
        p = state_for(&h, &lv, now);
        snprintf(buf, sizeof buf, "\"posture\":{\"at\":%lld,\"av\":1,\"fw\":1,\"wu_days\":12,\"enc\":1,\"on\":{\"av\":0,\"fw\":0,\"wu\":0,\"reboot\":0,\"enc\":0,"
                 "\"rdp\":0,\"smb1\":0,\"uac\":0,\"autologon\":0,\"wdigest\":0}},", now - 600);
        CHECK(json_ok(p) && has(p, buf), "all fine: the answers, and no point that deserves a look");
        po.at = now - 5;
        CHECK(strcmp(a, sig_for(&h, &lv, now)) == 0, "looked at again with the same answers: the page does not ask again");
        po.reboot = 1;
        CHECK(strcmp(a, sig_for(&h, &lv, now)) != 0, "...a changed answer makes it ask");
        po.av = 0; po.fw = 0; po.wu_days = 63; po.reboot = 1; po.enc = 0; po.rdp = 1; po.smb1 = 1; po.uac_off = 1; po.autologon = 1; po.wdigest = 1;
        CHECK(posture_findings(&po, on) == SD_PF_COUNT, "everything wrong: ten points");
        p = state_for(&h, &lv, now);
        CHECK(json_ok(p) && has(p, "\"av\":0,\"fw\":0,\"wu_days\":63,\"enc\":0,\"on\":{\"av\":1,\"fw\":1,\"wu\":1,\"reboot\":1,\"enc\":1,\"rdp\":1,\"smb1\":1,\"uac\":1,\"autologon\":1,\"wdigest\":1}}"),
              "everything wrong: each point is on");
        memset(&po, 0, sizeof po);
        po.at = now; po.av = -1; po.fw = -1; po.wu_days = -1; po.enc = -1;
        CHECK(posture_findings(&po, on) == 0, "what is not known is not counted as wrong");
        p = state_for(&h, &lv, now);
        CHECK(json_ok(p) && has(p, "\"av\":-1,\"fw\":-1,\"wu_days\":-1,\"enc\":-1,\"on\":{\"av\":0,\"fw\":0,\"wu\":0,"), "not known is said as not known, not as fine and not as wrong");
        po.av = 1; po.fw = 1; po.enc = 1; po.wu_days = SD_POSTURE_WU_DAYS;
        CHECK(posture_findings(&po, on) == 0, "an update forty days ago is not yet a point");
        po.wu_days = SD_POSTURE_WU_DAYS + 1;
        CHECK(posture_findings(&po, on) == 1 && on[SD_PF_WU] && has(state_for(&h, &lv, now), "\"wu\":1,"), "...forty-one days ago is");
        /* the file */
        snprintf(path, sizeof path, "%s\\posture-test.json", argc > 1 ? argv[1] : ".");
        po.av = 0; po.fw = 1; po.wu_days = 33; po.reboot = 1; po.enc = 2; po.rdp = 1; po.smb1 = 0; po.uac_off = 1; po.autologon = 0; po.wdigest = 1; po.at = now - 5;
        CHECK(posture_save_to(path, &po) && posture_load_from(path, &back) && memcmp(&po, &back, sizeof po) == 0,
              "what the monitoring process wrote is what the page reads");
        {
            FILE* f = fopen(path, "wb");
            if (f) { fputs("{\"at\":1798000000,\"av\":1}", f); fclose(f); }
            CHECK(posture_load_from(path, &back) && back.av == 1 && back.fw == -1 && back.wu_days == -1 && back.enc == -1 && !back.rdp,
                  "a file of an older build: what it does not say is not known, not wrong");
            f = fopen(path, "wb");
            if (f) { fputs("garbage", f); fclose(f); }
            CHECK(!posture_load_from(path, &back) && !posture_load_from("Z:\\no\\such\\file", &back), "a broken or missing file is no answer");
            DeleteFileA(path);
        }
        g_po = NULL;
    }

    {   /* the signature: when the page asks for the whole state again */
        SdClientState h = state_of(SD_ST_OK, now), k;
        char a[24];
        size_t j;
        int hex;
        strcpy(a, sig_for(&h, &lv, now));       /* a copy: sig_for() reuses its buffers */
        hex = strlen(a) == 16;
        for (j = 0; a[j]; j++) hex = hex && isxdigit((unsigned char)a[j]);
        CHECK(hex && strcmp(a, sig_for(&h, &lv, now)) == 0 && strcmp(a, sig_for(&h, &lv, now + 20)) == 0,
              "sixteen hex digits, the same as long as nothing but the counts changes (and it does not carry the contact's name)");
        k = h; sd_copy(k.contact_name, sizeof k.contact_name, "田中");            CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "another contact: asks again");
        k = h; sd_copy(k.notice, sizeof k.notice, "x"); k.notice_at = now - 60;   CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "a message from the contact: asks again");
        {
            SdClientState k2 = k;
            sd_copy(k2.notice, sizeof k2.notice, "y");
            CHECK(strcmp(sig_for(&k, &lv, now), sig_for(&k2, &lv, now)) != 0, "...and when its words change in the same second");
        }
        k = h; k.diag_at = now - 5;                                               CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "diagnostic information was sent: asks again");
        k.diag_failed = 1;                                                        CHECK(strcmp(sig_for(&k, &lv, now), a) != 0, "...or could not be");
        k = h; k.dealt_at = now - 5; k.dealt_n = 3;                               CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "\"all dealt with\" was done from this page: asks again");
        { SdClientState k2 = k; k2.dealt_n = -1;                                  CHECK(strcmp(sig_for(&k, &lv, now), sig_for(&k2, &lv, now)) != 0, "...or could not be"); }
        k = h; k.local = 1;                                                       CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "used without registering: asks again");
        k = h; k.server_ok = now - 3600;                                          CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "the server went silent: asks again");
        k = h; k.auth_rejected = 1;                                               CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "the registration was refused: asks again");
        k = h; k.kind = SD_ST_ISOLATED;                                           CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "another state: asks again");
        CHECK(strcmp(a, sig_for(&h, NULL, now)) != 0, "losing the counts: asks again");
        g_rules_ver = "2026.12.26.1"; strcpy(a, sig_for(&h, &lv, now));
        g_rules_ver = "2026.12.26.2";                                             CHECK(strcmp(a, sig_for(&h, &lv, now)) != 0, "new rules: asks again, to show their issue");
        k = h; k.server_ok = now - 60; strcpy(a, sig_for(&k, &lv, now));
        sd_copy(k.rules_ok, sizeof k.rules_ok, "2026.12.26.1");                   CHECK(strcmp(a, sig_for(&k, &lv, now)) == 0, "the server called older rules the newest: says nothing of these");
        sd_copy(k.rules_ok, sizeof k.rules_ok, g_rules_ver);                      CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "...these: asks again, to show it");
        k.server_ok = now - 25 * 3600;
        { PageIn in = in_of(&k, &lv, now);                                        CHECK(!rules_now(&in), "...not when it was more than a day ago"); }
        g_rules_ver = NULL;
        g_rc = rc; g_nrc = 3; strcpy(a, sig_for(&h, &lv, now));
        g_rc = &rc[1]; g_nrc = 2;                                                 CHECK(strcmp(a, sig_for(&h, &lv, now)) != 0, "a new detection: asks again");
        g_rc = rc; g_nrc = n;
        /* the self-check */
        sd_copy(h.drv_ver, sizeof h.drv_ver, "1.1.0.0"); h.drv_dropped = 0; h.check_at = now - 20;
        strcpy(a, sig_for(&h, &lv, now));
        p = state_for(&h, &lv, now);
        snprintf(buf, sizeof buf, "\"drv_ver\":\"1.1.0.0\",\"drv_dropped\":0,\"check_at\":%lld,\"check_bad\":0,\"diag_at\":0,\"diag_failed\":0,", now - 20);
        CHECK(json_ok(p) && has(p, buf), "the driver's version, its dropped events and the self-check");
        CHECK(has(p, "\"dealt_at\":0,\"dealt_n\":0"), "nobody has pressed \"all dealt with\": the page is told so");
        {   /* "all of it is dealt with": what the page is told, and where it may be asked for */
            SdClientState d = h;
            d.dealt_at = now - 30; d.dealt_n = 4;
            p = state_for(&d, &lv, now);
            snprintf(buf, sizeof buf, "\"dealt_at\":%lld,\"dealt_n\":4", now - 30);
            CHECK(json_ok(p) && has(p, buf), "when it was done from this page, and how many it marked");
            d.dealt_n = -1;
            p = state_for(&d, &lv, now);
            snprintf(buf, sizeof buf, "\"dealt_at\":%lld,\"dealt_n\":-1", now - 30);
            CHECK(json_ok(p) && has(p, buf), "...or that the server did not do it");
            d = h; d.solo = 1; d.kind = SD_ST_ATTENTION; d.open_known = 1; sd_copy(d.server, sizeof d.server, "https://s.example");
            CHECK(dealt_may(&d), "one person's own PC with the warning up: the page may ask for it");
            d.solo = 0;                 CHECK(!dealt_may(&d), "an organization's PC: not (its contact decides that)");
            d.solo = 1; d.kind = SD_ST_OK;           CHECK(!dealt_may(&d), "nothing is waiting: not");
            d.kind = SD_ST_ISOLATED;    CHECK(!dealt_may(&d), "cut off from the network: not");
            d.kind = SD_ST_STOPPED;     CHECK(!dealt_may(&d), "the watching is stopped: not");
            d.kind = SD_ST_ATTENTION; d.open_known = 0;  CHECK(!dealt_may(&d), "a server that does not say what is open: not (nothing would take the warning down)");
            d.open_known = 1; d.server[0] = 0;       CHECK(!dealt_may(&d), "no server: not");
        }
        k = h; k.check_at = now + 40;       CHECK(strcmp(a, sig_for(&k, &lv, now + 60)) == 0, "the self-check done again a minute later: the page does not ask again");
        k = h; k.check_bad = 1;             CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "a self-check that did not see what it should have: asks again");
        k = h;                              CHECK(strcmp(a, sig_for(&k, &lv, now + 3600)) != 0, "no self-check for an hour: asks again");
        k = h; k.drv_dropped = 9;           CHECK(strcmp(a, sig_for(&k, &lv, now)) != 0, "dropped events: asks again");
        k = h; k.drv_dropped = -1; k.drv_ver[0] = 0;
        CHECK(has(state_for(&k, &lv, now), "\"drv_ver\":\"\",\"drv_dropped\":-1,"), "a driver that does not say its version or its count: said as not known");
    }

    /* the issue of the rules */
    st = state_of(SD_ST_OK, now);
    g_rules_ver = "2026.12.26.2";
    CHECK(has(state_for(&st, &lv, now), "\"rules_ver\":\"2026.12.26.2\",\"rules_at\":1798000000,"), "which issue of the rules is here, and the date of the file");
    g_rules_ver = "<script>1</script>";
    p = state_for(&st, &lv, now);
    CHECK(json_ok(p) && has(p, "\"rules_ver\":\"\",") && !has(p, "script\\u003e1"), "an issue that is not digits and dots is not passed on");
    g_rules_ver = NULL;
    CHECK(has(state_for(&st, &lv, now), "\"rules_ver\":\"\","), "rules that state no issue: none");

    {   /* names that try to be something else */
        SdClientState h = state_of(SD_ST_ATTENTION, now);
        static SdRecent bad[2];
        static SdLive bl;
        static const char X[] = "\"}],\"kind\":\"ok\",\"x\":\"</script><script>alert(1)</script><img src=x onerror=alert(2)>&amp;\\";
        memset(bad, 0, sizeof bad);
        sd_copy(h.contact_name, sizeof h.contact_name, X);
        sd_copy(h.contact_phone, sizeof h.contact_phone, X);
        sd_copy(h.notice, sizeof h.notice, X); h.notice_at = now;
        sd_copy(h.server, sizeof h.server, "javascript:alert(3)//\"<>");
        sd_copy(h.drv_ver, sizeof h.drv_ver, "\"<\x01\xff");
        sd_copy(h.sensor, sizeof h.sensor, "\"<\\");
        bad[0].t = now; bad[1].t = now - 1;
        sd_copy(bad[0].level, sizeof bad[0].level, "\"<\\"); sd_copy(bad[0].id, sizeof bad[0].id, X); sd_copy(bad[0].category, sizeof bad[0].category, "\"<\\");
        sd_copy(bad[0].ja, sizeof bad[0].ja, X); sd_copy(bad[0].title, sizeof bad[0].title, X); sd_copy(bad[0].image, sizeof bad[0].image, X);
        sd_copy(bad[0].parent, sizeof bad[0].parent, X); sd_copy(bad[0].target, sizeof bad[0].target, X);
        sd_copy(bad[1].image, sizeof bad[1].image, "C:\\\x93\x63\x92\x86\\\r\n\t.exe");        /* a folder named in the PC's own code page */
        memset(&bl, 0, sizeof bl);
        sd_live_feed(&bl, SD_LG_PROCESS, 1, "\"<\\>&'.exe", "\x01\x02\xff", now);
        g_rc = bad; g_nrc = 2;
        p = state_for(&h, &bl, now);
        CHECK(json_ok(p) && !g_full, "whatever the names are, the state is still JSON");
        CHECK(no_markup(p) && utf8_ok(p), "...with no < > & and no broken character in it");
        CHECK(count_of(p, "\"kind\":") == 1 && has(p, "\"kind\":\"attention\"") && count_of(p, "\"x\":") == 0,
              "...and a name cannot add a key of its own or change one");
        CHECK(has(p, "\"image\":\"C:\\\\\\ufffdc\\ufffd\\ufffd\\\\\\u000d\\u000a\\u0009.exe\""), "a name that is not UTF-8 arrives with U+FFFD in it, not as broken JSON");
        if (argc > 1) save(argv[1], "state-markup.json", p);
        p = live_for(&h, &bl, now);
        CHECK(json_ok(p) && no_markup(p) && utf8_ok(p), "the same for what is fetched every two seconds");
        /* shared memory whose names do not end */
        memset(bl.feed, 'A', sizeof bl.feed);
        bl.feed_n = 3;
        p = live_for(&h, &bl, now);
        CHECK(json_ok(p) && count_of(p, "\"who\":\"") == 3 && !has(p, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
              "names in the shared block that do not end are cut at their length, not read on");
        g_rc = rc; g_nrc = n;
    }

    {   /* the longest things there can be */
        static SdRecent full[SD_RECENT_MAX];
        SdClientState h = state_of(SD_ST_ATTENTION, now);
        Buf b;
        PageIn in;
        memset(h.contact_name, 1, sizeof h.contact_name - 1);   h.contact_name[sizeof h.contact_name - 1] = 0;
        memset(h.contact_phone, 1, sizeof h.contact_phone - 1); h.contact_phone[sizeof h.contact_phone - 1] = 0;
        memset(h.notice, 1, sizeof h.notice - 1);               h.notice[sizeof h.notice - 1] = 0;
        memset(h.server, 1, sizeof h.server - 1);               h.server[sizeof h.server - 1] = 0;
        memset(&l, 0xff, sizeof l);
        l.minute = (unsigned int)(now / 60); l.started_at = now - 86400 * 40; l.last_event_at = now;
        l.feed_n = SD_LIVE_FEED * 2;
        for (i = 0; i < SD_LIVE_FEED; i++) {
            l.feed[i].t = now; l.feed[i].group = SD_LG_TAMPER; l.feed[i].hit = 1;
            memset(l.feed[i].who, 1, SD_LIVE_NAMESZ); memset(l.feed[i].what, 1, SD_LIVE_NAMESZ);       /* each byte becomes six */
        }
        for (i = 0; i < SD_RECENT_MAX; i++) {
            SdRecent* r = &full[i];
            memset(r, 1, sizeof *r);
            r->t = now - i; r->act = SD_ACT_KILL_FAILED;
            r->level[sizeof r->level - 1] = 0; r->id[sizeof r->id - 1] = 0; r->category[sizeof r->category - 1] = 0;
            r->ja[sizeof r->ja - 1] = 0; r->title[sizeof r->title - 1] = 0; r->image[sizeof r->image - 1] = 0;
            r->parent[sizeof r->parent - 1] = 0; r->target[sizeof r->target - 1] = 0;
        }
        g_rc = full; g_nrc = SD_RECENT_MAX;
        p = state_for(&h, &l, now);
        CHECK(json_ok(p) && !g_full && count_of(p, "\"level\":") == SD_RECENT_MAX && count_of(p, "\"who\":") == SD_LIVE_FEED,
              "a full history and a full log of the longest names, each byte at its longest: all of it fits (%d of %d bytes)", (int)strlen(p), SD_STATE_JSON_MAX);
        p = live_for(&h, &l, now);
        CHECK(json_ok(p) && !g_full && count_of(p, "\"who\":") == SD_LIVE_FEED,
              "...and so does what is fetched every two seconds (%d of %d bytes)", (int)strlen(p), SD_LIVE_JSON_MAX);
        /* a buffer that cannot hold it: the lists are closed early rather than cut */
        in = in_of(&h, &l, now);
        b.b = g_out; b.cap = SD_LIVE_JSON_MAX + 6 * (int)sizeof(SdRecent) * 3; b.len = 0; b.full = 0; g_out[0] = 0;
        build_state_json(&b, &in);
        CHECK(json_ok(g_out) && !b.full && count_of(g_out, "\"level\":") > 0 && count_of(g_out, "\"level\":") < SD_RECENT_MAX,
              "with less room, fewer detections are sent, and what is sent is whole (%d of them)", count_of(g_out, "\"level\":"));
        b.b = g_out; b.cap = 4000; b.len = 0; b.full = 0; g_out[0] = 0;
        build_state_json(&b, &in);
        CHECK(b.full, "with no room at all it says so (and the tray then answers that it is busy)");
        g_rc = rc; g_nrc = n;
    }

    {   /* what the console is told while somebody has this PC's page open there (the "view" command) */
        static SdRecent full[SD_RECENT_MAX];
        SdRecent some[5];
        SdClientState h = state_of(SD_ST_ATTENTION, now);
        SdPosture po;
        SdLive vl;
        Buf b;
        PageIn in;
        int len = 0;
        const char* ver_was = g_rules_ver;
        const SdPosture* po_was = g_po;
        sd_copy(h.contact_name, sizeof h.contact_name, "SECRET-CONTACT");
        sd_copy(h.contact_phone, sizeof h.contact_phone, "03-SECRET");
        sd_copy(h.notice, sizeof h.notice, "SECRET-NOTICE");
        sd_copy(h.server, sizeof h.server, "https://secret.example");
        sd_copy(h.drv_ver, sizeof h.drv_ver, "1.1.0.0");
        memset(&vl, 0, sizeof vl);
        sd_live_feed(&vl, SD_LG_PROCESS, 0, "chrome.exe", "explorer.exe", now);
        memset(&po, 0, sizeof po);
        po.at = now - 60; po.av = 1; po.fw = 0; po.wu_days = 41; po.enc = 0; po.rdp = 1;
        memset(some, 0, sizeof some);
        some[0].t = now - 1; some[0].act = SD_ACT_KILLED;      sd_copy(some[0].id, sizeof some[0].id, "ransom_shadow_delete"); sd_copy(some[0].image, sizeof some[0].image, "C:\\Windows\\System32\\vssadmin.exe");
        some[1].t = now - 2; some[1].act = SD_ACT_KILLED;      sd_copy(some[1].id, sizeof some[1].id, SD_STOP_RULE_ID);        sd_copy(some[1].image, sizeof some[1].image, "C:\\Users\\tanaka\\own-choice.exe");
        some[2].t = now - 3; some[2].act = SD_ACT_KILL_FAILED; sd_copy(some[2].id, sizeof some[2].id, SD_STOP_ORG_RULE_ID);    sd_copy(some[2].image, sizeof some[2].image, "C:\\Tools\\org-choice.exe");
        some[3].t = now - 4; some[3].act = SD_ACT_NONE;        sd_copy(some[3].id, sizeof some[3].id, "only_recorded");        sd_copy(some[3].image, sizeof some[3].image, "C:\\Tools\\recorded.exe");
        some[4].t = now - 5; some[4].act = SD_ACT_KILLED;      sd_copy(some[4].id, sizeof some[4].id, SD_TEST_RULE_ID);        sd_copy(some[4].image, sizeof some[4].image, "C:\\Tools\\test-button.exe");
        g_rc = some; g_nrc = 5; g_po = &po; g_rules_ver = "2026.12.27.1";
        in = in_of(&h, &vl, now);
        b.b = g_out; b.cap = sizeof g_out; b.len = 0; b.full = 0; g_out[0] = 0;
        build_view_json(&b, &in);
        p = g_out;
        CHECK(json_ok(p) && !b.full && no_markup(p) && has(p, "\"v\":\"" SD_VERSION "\"") && has(p, "\"kind\":\"attention\"")
              && has(p, "\"rules_ver\":\"2026.12.27.1\"") && has(p, "\"drv_ver\":\"1.1.0.0\"") && has(p, "\"check_stale\":"),
              "view: how the monitoring is doing, as JSON");
        CHECK(has(p, "\"posture\":{\"at\":") && has(p, "\"wu_days\":41") && has(p, "\"rdp\":1") && has(p, "\"who\":\"chrome.exe\"") && has(p, "\"seen\":"),
              "view: what Windows itself does to protect the PC, the counts and the log");
        CHECK(count_of(p, "\"act\":") == 2 && has(p, "ransom_shadow_delete") && has(p, "vssadmin.exe") && has(p, SD_STOP_ORG_RULE_ID) && has(p, "org-choice.exe"),
              "view: the programs sheepdog ended by itself, and the ones the contact asked it to stop");
        CHECK(!has(p, SD_STOP_RULE_ID) && !has(p, "own-choice.exe"), "view: what the person at this PC stopped for themselves is not told");
        CHECK(!has(p, "only_recorded") && !has(p, "recorded.exe") && !has(p, SD_TEST_RULE_ID) && !has(p, "test-button.exe"),
              "view: nor a detection that ended nothing (the console has those), nor the test button's");
        CHECK(!has(p, "PC-TANAKA") && !has(p, "SECRET") && !has(p, "secret.example") && !has(p, "\"host\"") && !has(p, "\"notice\"")
              && !has(p, "\"contact") && !has(p, "\"recent\":[") && !has(p, "\"sig\"") && !has(p, "\"ic\""),
              "view: not the computer's name, the server, the contact or the notice, and no keys for pictures");
        if (argc > 1) save(argv[1], "view-state.json", p);      /* server/tools/smoke_test.py reads it with the console's own reader, when it is there */
        /* stopped: nobody is counting, and old answers would say otherwise */
        h = state_of(SD_ST_STOPPED, now);
        in = in_of(&h, &vl, now);
        b.b = g_out; b.cap = sizeof g_out; b.len = 0; b.full = 0; g_out[0] = 0;
        build_view_json(&b, &in);
        CHECK(json_ok(g_out) && has(g_out, "\"kind\":\"stopped\"") && has(g_out, "\"posture\":null") && has(g_out, "\"live\":null"),
              "view, with the monitoring stopped: no counts and no answers from before");
        /* the longest there can be */
        h = state_of(SD_ST_ATTENTION, now);
        memset(&vl, 0xff, sizeof vl);
        vl.minute = (unsigned int)(now / 60); vl.started_at = now - 86400 * 40; vl.last_event_at = now;
        vl.feed_n = SD_LIVE_FEED * 2;
        for (i = 0; i < SD_LIVE_FEED; i++) {
            vl.feed[i].t = now; vl.feed[i].group = SD_LG_TAMPER; vl.feed[i].hit = 1;
            memset(vl.feed[i].who, 1, SD_LIVE_NAMESZ); memset(vl.feed[i].what, 1, SD_LIVE_NAMESZ);
        }
        for (i = 0; i < SD_RECENT_MAX; i++) {
            SdRecent* r = &full[i];
            memset(r, 1, sizeof *r);
            r->t = now - i; r->act = SD_ACT_KILLED;
            r->level[sizeof r->level - 1] = 0; r->id[sizeof r->id - 1] = 0; r->category[sizeof r->category - 1] = 0;
            r->ja[sizeof r->ja - 1] = 0; r->title[sizeof r->title - 1] = 0; r->image[sizeof r->image - 1] = 0;
            r->parent[sizeof r->parent - 1] = 0; r->target[sizeof r->target - 1] = 0;
        }
        g_rc = full; g_nrc = SD_RECENT_MAX;
        in = in_of(&h, &vl, now);
        b.b = g_out; b.cap = sizeof g_out; b.len = 0; b.full = 0; g_out[0] = 0;
        build_view_json(&b, &in);
        CHECK(json_ok(g_out) && !b.full && count_of(g_out, "\"act\":") == SD_RECENT_MAX && count_of(g_out, "\"who\":") == SD_LIVE_FEED,
              "view: a full history and a full log of the longest names fit (%d of %d bytes)", (int)strlen(g_out), SD_STATE_JSON_MAX);
        CHECK(localui_view_json("apps", &len) == NULL && len == 0 && localui_view_json("", &len) == NULL, "view: only \"state\" and \"net\" are answered");
        {
            char* nj = localui_view_json("net", &len);
            CHECK(nj && json_ok(nj) && (int)strlen(nj) == len && has(nj, ",\"blocked\":[],\"pol\":{\"m\":0,\"w\":0,\"r\":1,\"a\":[]}}"),
                  "view net: the contact's page is told the devices this PC is not to talk with and the rule about unknown ones, read from the monitoring process's own lists (none here)");
            free(nj);
        }
        g_rc = rc; g_nrc = n; g_po = po_was; g_rules_ver = ver_was;
    }

    {   /* the page's own files, as this exe carries them */
        int len = 0, good = 1;
        const char* f;
        f = asset_bytes(SD_UI_INDEX, &len);
        CHECK(f && len > 2000 && strncmp(f, "<!doctype html>", 15) == 0 && has(f, "<script src=\"/lang.js\"></script>") && has(f, "<script src=\"/view.js\"></script>") && has(f, "<script src=\"/app.js\"></script>")
              && has(f, "<link rel=stylesheet href=\"/app.css\">"), "index.html is in the exe, and asks for the other four");
        f = asset_bytes(SD_UI_CSS, &len);   good = good && f && len > 5000 && has(f, ".app{");
        f = asset_bytes(SD_UI_VIEW, &len);  good = good && f && len > 10000 && has(f, "SdView");
        f = asset_bytes(SD_UI_APP, &len);   good = good && f && len > 8000 && has(f, "/api/state") && has(f, "/api/live");
        f = asset_bytes(SD_UI_LANG, &len);  good = good && f && len > 20000 && has(f, "SdLang") && has(f, "api.ko");
        CHECK(good, "...and so are app.css, view.js, app.js and lang.js");
        CHECK(asset_bytes(999, &len) == NULL && len == 0, "a file it does not carry is none");
        CHECK(asset_for("GET / HTTP/1.1\r\n")->id == SD_UI_INDEX && asset_for("GET /app.css HTTP/1.1\r\n")->id == SD_UI_CSS
              && asset_for("GET /view.js HTTP/1.1\r\n")->id == SD_UI_VIEW && asset_for("GET /app.js HTTP/1.1\r\n")->id == SD_UI_APP
              && asset_for("GET /lang.js HTTP/1.1\r\n")->id == SD_UI_LANG
              && asset_for("GET /favicon.ico HTTP/1.1\r\n")->id == SD_UI_ICON, "the six addresses of the page's files");
        CHECK(!asset_for("GET /app.js?x HTTP/1.1\r\n") && !asset_for("GET /app.jsx HTTP/1.1\r\n") && !asset_for("GET //app.js HTTP/1.1\r\n")
              && !asset_for("GET /../app.js HTTP/1.1\r\n") && !asset_for("GET /APP.JS HTTP/1.1\r\n") && !asset_for("GET /index.html HTTP/1.1\r\n")
              && !asset_for("POST / HTTP/1.1\r\n") && !asset_for("GET /api/state HTTP/1.1\r\n") && !asset_for("GET /app.js") && !asset_for(""),
              "nothing else is a file: the address is one of the five, exactly");
        CHECK(strcmp(ASSETS[0].type, "text/html") == 0 && strcmp(ASSETS[1].type, "text/css") == 0 && strcmp(ASSETS[2].type, "text/javascript") == 0
              && strcmp(ASSETS[3].type, "text/javascript") == 0 && strcmp(ASSETS[4].type, "text/javascript") == 0, "each with its own type (the browser is told not to guess)");
        CHECK(!has(SD_UI_HEADERS, "unsafe") && has(SD_UI_HEADERS, "default-src 'none'") && has(SD_UI_HEADERS, "script-src 'self'") && has(SD_UI_HEADERS, "style-src 'self'")
              && has(SD_UI_HEADERS, "frame-ancestors 'none'") && has(SD_UI_HEADERS, "X-Content-Type-Options: nosniff") && has(SD_UI_HEADERS, "Cache-Control: no-store"),
              "the policy sent with every answer: scripts and styles from this address only, none written into the page");
    }

    {   /* which requests are answered */
        char exe[MAX_PATH], cmd[MAX_PATH + 64];
        CHECK(host_is_ours("GET / HTTP/1.1\r\nHost: 127.0.0.1:27604\r\n\r\n") && host_is_ours("GET / HTTP/1.1\r\nhost: LOCALHOST:27604\r\n\r\n"),
              "a request to this address is answered");
        CHECK(!host_is_ours("GET / HTTP/1.1\r\nHost: evil.example:27604\r\n\r\n") && !host_is_ours("GET / HTTP/1.1\r\n\r\n")
              && !host_is_ours("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") && !host_is_ours("GET / HTTP/1.1\r\nHost: 127.0.0.1:27604.evil.example\r\n\r\n")
              && !host_is_ours("GET / HTTP/1.1\r\nX-Host: 127.0.0.1:27604\r\n\r\n"),
              "a request that names another host is not (a name pointed at 127.0.0.1 cannot read the page)");
        CHECK(origin_is_ours("POST /t HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nOrigin: http://127.0.0.1:27604\r\n\r\n")
              && origin_is_ours("POST /t HTTP/1.1\r\nhost: localhost:27604\r\norigin: http://localhost:27604\r\n\r\n"),
              "the page itself may ask for a test detection");
        CHECK(!origin_is_ours("POST /t HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nOrigin: https://example.test\r\n\r\n")
              && !origin_is_ours("POST /t HTTP/1.1\r\nHost: 127.0.0.1:27604\r\n\r\n")
              && !origin_is_ours("POST /t HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nOrigin: http://127.0.0.1:27604.example.test\r\n\r\n")
              && !origin_is_ours("POST /t HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nOrigin: null\r\n\r\n"),
              "a page of another site, or a request that does not say where it comes from, may not");
        CHECK(fetch_site_ok("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nSec-Fetch-Site: same-origin\r\n\r\n")
              && fetch_site_ok("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nsec-fetch-site: none\r\n\r\n")
              && fetch_site_ok("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:27604\r\n\r\n"),
              "the state is given to the page itself, to an address typed in, and to a client that is not a browser");
        CHECK(!fetch_site_ok("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nSec-Fetch-Site: cross-site\r\n\r\n")
              && !fetch_site_ok("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nSec-Fetch-Site: same-site\r\n\r\n")
              && !fetch_site_ok("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:27604\r\nSec-Fetch-Site: \r\n\r\n"),
              "...not to a request the browser says another site made");
        CHECK(test_command(exe, sizeof exe, cmd, sizeof cmd) && strlen(exe) > 8 && _stricmp(exe + strlen(exe) - 8, "\\cmd.exe") == 0
              && cmd[0] == '"' && strlen(cmd) > strlen(SD_TEST_MARK) && strcmp(cmd + strlen(cmd) - strlen(" /d /c rem " SD_TEST_MARK), " /d /c rem " SD_TEST_MARK) == 0,
              "the test detection is cmd.exe doing nothing, with the words its rule looks for (%s)", cmd);
    }
    g_rc = NULL; g_nrc = 0;

    {   /* the page for real: this test answers on the loopback and asks itself */
        static char ans[SD_STATE_JSON_MAX];
        char req[400];
        SOCKET held = INVALID_SOCKET;
        WSADATA w;
        int port, ms = 0, first;
        WSAStartup(MAKEWORD(2, 2), &w);
        first = localui_start();
        if (first <= 0) {
            SKIP("no port for the page could be had here");
        } else {
            CHECK(first >= SD_LOCAL_PORT && first < SD_LOCAL_PORT + SD_LOCAL_PORTS && localui_port() == first && localui_start() == first,
                  "the page answers on a port of its own (%d); starting it twice is still one page", first);
            snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n", 57) == 0 && has(ans, "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';")
                  && has(ans, "X-Frame-Options: DENY\r\n") && has(ans, "X-Content-Type-Options: nosniff\r\n") && has(ans, "Cache-Control: no-store\r\n")
                  && !has(ans, "unsafe-inline") && strncmp(body_of(ans), "<!doctype html>", 15) == 0 && has(ans, "<title>sheepdog</title>"),
                  "GET /: the page, with the policy that allows no script written into it");
            snprintf(req, sizeof req, "GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(has(ans, "HTTP/1.1 200 OK\r\nContent-Type: text/javascript; charset=utf-8\r\n") && has(body_of(ans), "/api/live") && has(body_of(ans), "textContent"),
                  "GET /app.js: the script, as a script");
            snprintf(req, sizeof req, "GET /api/state HTTP/1.1\r\nHost: localhost:%d\r\nSec-Fetch-Site: same-origin\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(has(ans, "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n") && json_ok(body_of(ans)) && has(body_of(ans), "\"v\":\"" SD_VERSION "\",\"kind\":\"")
                  && no_markup(body_of(ans)), "GET /api/state: this PC as it is, as JSON");
            snprintf(req, sizeof req, "GET /api/live HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(has(ans, "HTTP/1.1 200 OK\r\n") && json_ok(body_of(ans)) && strncmp(body_of(ans), "{\"sig\":\"", 8) == 0, "GET /api/live: the signature and the counts");
            snprintf(req, sizeof req, "GET /api/apps HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(has(ans, "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n") && json_ok(body_of(ans))
                  && strncmp(body_of(ans), "{\"now\":", 7) == 0 && has(body_of(ans), "\"apps\":"), "GET /api/apps: the programs that are running (or that there is no list)");
            snprintf(req, sizeof req, "GET /api/apps HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nSec-Fetch-Site: cross-site\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(has(ans, "HTTP/1.1 403 "), "...not for a page of another site");
            snprintf(req, sizeof req, "GET /api/apps HTTP/1.1\r\nHost: evil.example:%d\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(has(ans, "HTTP/1.1 403 "), "...and not under another name for this PC");
            {   /* the pictures of the files the page was told about */
                char kb[200], key[17];
                Buf b;
                int len, asks;
                const char* body;
                b.b = kb; b.cap = sizeof kb; b.len = 0; b.full = 0; kb[0] = 0;
                bicon(&b, "i", "C:\\Program Files\\A\\a.exe");
                CHECK(b.len == 23 && strncmp(kb, ",\"i\":\"", 6) == 0 && kb[22] == '"' && icon_key("C:\\Program Files\\A\\a.exe") == icon_key("c:\\program files\\a\\A.EXE")
                      && icon_key("C:\\Program Files\\A\\a.exe") != icon_key("C:\\Program Files\\A\\b.exe"),
                      "a file the page is told about gets a key: sixteen digits made from its place, whatever the capitals (%s)", kb);
                memcpy(key, kb + 6, 16); key[16] = 0;
                b.len = 0; kb[0] = 0;
                bicon(&b, "i", "\\\\server\\share\\a.exe"); bicon(&b, "i", ""); bicon(&b, "i", "192.168.200.23"); bicon(&b, "i", "a.exe"); bicon(&b, "i", "C:a.exe"); bicon(&b, "i", NULL);
                CHECK(b.len == 0, "no key for what is not a whole place on a disk: a file on the network, a device, a bare name");
                asks = g_icon_asks;
                snprintf(req, sizeof req, "GET /api/icon/%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nSec-Fetch-Site: same-origin\r\n\r\n", key, first);
                len = http_ask(first, req, 0, ans, sizeof ans, NULL);
                body = body_of(ans);
                CHECK(has(ans, "HTTP/1.1 200 OK\r\nContent-Type: image/x-icon\r\n") && has(ans, "X-Content-Type-Options: nosniff\r\n") && has(ans, "img-src 'self'")
                      && has(ans, "Cross-Origin-Resource-Policy: same-origin\r\n") && len - (int)(body - ans) == (int)sizeof TEST_ICO && memcmp(body, TEST_ICO, sizeof TEST_ICO) == 0,
                      "GET /api/icon/<key>: the picture, as a picture and nothing else, byte for byte");
                CHECK(g_icon_asks == asks + 1 && strcmp(g_icon_asked, "C:\\Program Files\\A\\a.exe") == 0, "...of the file the key stands for (%s)", g_icon_asked);
                http_ask(first, req, 0, ans, sizeof ans, NULL);
                CHECK(has(ans, "HTTP/1.1 200 OK\r\n") && g_icon_asks == asks + 1, "asked again, it is not made again");
                snprintf(req, sizeof req, "GET /api/icon/%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nSec-Fetch-Site: cross-site\r\n\r\n", key, first);
                http_ask(first, req, 0, ans, sizeof ans, NULL);
                CHECK(has(ans, "HTTP/1.1 403 "), "...not for a page of another site");
                snprintf(req, sizeof req, "GET /api/icon/%s HTTP/1.1\r\nHost: evil.example:%d\r\n\r\n", key, first);
                http_ask(first, req, 0, ans, sizeof ans, NULL);
                CHECK(has(ans, "HTTP/1.1 403 "), "...and not under another name for this PC");
                asks = g_icon_asks;
                snprintf(req, sizeof req, "GET /api/icon/%016llx HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", icon_key("C:\\Windows\\System32\\config\\SAM"), first);
                http_ask(first, req, 0, ans, sizeof ans, NULL);
                CHECK(has(ans, "HTTP/1.1 404 ") && g_icon_asks == asks, "a key the page was never given: nothing, and no file is looked at");
                {
                    static const char* const BAD[] = { "C:\\Windows\\explorer.exe", "C%3A%5CWindows%5Cexplorer.exe", "../../app.js", "0123456789ABCDEF", "0123456789abcde", "0123456789abcdef0",
                                                       "0123456789abcdef/x", "0123456789abcdef?p=C:\\x.exe", "0000000000000000", "" };
                    int i, bad = 0;
                    for (i = 0; i < (int)(sizeof BAD / sizeof BAD[0]); i++) {
                        snprintf(req, sizeof req, "GET /api/icon/%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", BAD[i], first);
                        http_ask(first, req, 0, ans, sizeof ans, NULL);
                        if (!has(ans, "HTTP/1.1 404 ")) bad++;
                    }
                    CHECK(bad == 0 && g_icon_asks == asks, "a place, a name or anything else that is not a key: nothing (the page cannot name a file)");
                }
                g_icon_none = 1;
                b.len = 0; kb[0] = 0;
                bicon(&b, "ic", "D:\\tools\\nopic.exe");
                memcpy(key, kb + 7, 16); key[16] = 0;
                snprintf(req, sizeof req, "GET /api/icon/%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", key, first);
                http_ask(first, req, 0, ans, sizeof ans, NULL);
                asks = g_icon_asks;
                http_ask(first, req, 0, ans, sizeof ans, NULL);
                CHECK(has(ans, "HTTP/1.1 404 ") && g_icon_asks == asks && strncmp(kb, ",\"ic\":\"", 7) == 0, "a file without a picture: nothing, and it is not tried again at once");
                g_icon_none = 0;
            }
            {   /* the buttons at a program: asked of the monitoring process, by the key of a file the page was told about */
                char kb[200], key[17], post[500];
                Buf b;
                b.b = kb; b.cap = sizeof kb; b.len = 0; b.full = 0; kb[0] = 0;
                bicon(&b, "i", "C:\\Users\\tanaka\\Downloads\\tool \"x\".exe");
                memcpy(key, kb + 6, 16); key[16] = 0;
#define POST_DO(what, k, more) (snprintf(post, sizeof post, "POST /api/do/%s/%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n%sContent-Length: 0\r\n\r\n", what, k, first, more), \
                                g_asked[0] = 0, http_ask(first, post, 0, ans, sizeof ans, NULL))
                snprintf(req, sizeof req, "Origin: http://127.0.0.1:%d\r\nSec-Fetch-Site: same-origin\r\n", first);
                g_ask_says = "+stops: on 0123456789abcdef stopped=2";
                POST_DO("stop", key, req);
                CHECK(has(ans, "HTTP/1.1 200 OK\r\nContent-Type: application/json") && strcmp(body_of(ans), "{\"ok\":true,\"say\":\"stops: on 0123456789abcdef stopped=2\"}") == 0
                      && strcmp(g_asked, "stop C:\\Users\\tanaka\\Downloads\\tool \"x\".exe") == 0, "POST /api/do/stop/<key>: the file the key stands for is what is asked about (%s)", g_asked);
                g_ask_says = "-vault: no such file, or not yours to move";
                POST_DO("keep", key, req);
                CHECK(strcmp(body_of(ans), "{\"ok\":false,\"say\":\"vault: no such file, or not yours to move\"}") == 0 && strncmp(g_asked, "keep C:\\Users\\", 14) == 0, "...keep: what is refused comes back with its reason");
                g_ask_says = "-stops: <script>alert(1)</script> \"q\"";
                POST_DO("unstop", "0123456789abcdef", req);
                CHECK(json_ok(body_of(ans)) && no_markup(body_of(ans)) && strcmp(g_asked, "unstop 0123456789abcdef") == 0, "unstop <id>: asked as it is; whatever comes back is text in JSON");
                g_ask_says = "+vault: back 6641e98cc6cde73e";
                POST_DO("back", "6641e98cc6cde73e", req);
                CHECK(has(body_of(ans), "\"ok\":true") && strcmp(g_asked, "back 6641e98cc6cde73e") == 0, "back <id>");
                g_ask_says = "+netblock: on 0123456789abcdef addrs=1";
                POST_DO("block", "001122000023", req);
                CHECK(strcmp(body_of(ans), "{\"ok\":true,\"say\":\"netblock: on 0123456789abcdef addrs=1\"}") == 0 && strcmp(g_asked, "block 001122000023") == 0,
                      "block <a device's hardware address>: asked as it is (the monitoring process takes only a device it has seen)");
                g_ask_says = "+netblock: off 0123456789abcdef";
                POST_DO("unblock", "0123456789abcdef", req);
                CHECK(has(body_of(ans), "\"ok\":true") && strcmp(g_asked, "unblock 0123456789abcdef") == 0, "unblock <id>");
                g_ask_says = "+netpolicy: rule 1";
                POST_DO("policy", "1", req);
                CHECK(has(body_of(ans), "\"ok\":true") && strcmp(g_asked, "policy 1") == 0, "policy <0..3>: the rule about unknown devices");
                g_ask_says = "+share: asked";
                POST_DO("share", "1", req);
                CHECK(has(body_of(ans), "\"ok\":true") && strcmp(g_asked, "share 1") == 0, "share <0|1>: whether support may look at what was found");
                g_ask_says = "+netpolicy: allowed";
                POST_DO("allow", "001122000023", req);
                CHECK(has(body_of(ans), "\"ok\":true") && strcmp(g_asked, "allow 001122000023") == 0, "allow <a device's hardware address>");
                POST_DO("stop", "0123456789abcdef", req);
                CHECK(has(ans, "HTTP/1.1 404 ") && !g_asked[0], "a key the page was never given: nothing is asked");
                {
                    static const char* const BAD[][2] = { { "drop", "6641e98cc6cde73e" }, { "put", "6641e98cc6cde73e" }, { "stop", "C:\\Windows\\explorer.exe" }, { "keep", "..%2F..%2Fx" },
                                                          { "back", "../../x" }, { "back", "0123" }, { "unstop", "0123456789ABCDEF" }, { "unstop", "0123456789abcdef/x" },
                                                          { "STOP", "0123456789abcdef" }, { "", "0123456789abcdef" },
                                                          { "block", "0123456789abcdef" }, { "block", "00:11:22:00:00:23" }, { "block", "0011220000" }, { "block", "00112200002G" },
                                                          { "unblock", "001122000023" }, { "unstop", "001122000023" }, { "back", "0123456789abcdef0123456789abcdef" },
                                                          { "policy", "4" }, { "policy", "01" }, { "policy", "a" }, { "policy", "" }, { "allow", "1" }, { "unallow", "0123456789abcdef" }, { "stop", "1" } };
                    int i, bad = 0;
                    for (i = 0; i < (int)(sizeof BAD / sizeof BAD[0]); i++) {
                        POST_DO(BAD[i][0], BAD[i][1], req);
                        if (!has(ans, "HTTP/1.1 404 ") || g_asked[0]) bad++;
                    }
                    CHECK(bad == 0, "another word, a place, an id that is none: nothing is asked (deleting for good is not on the page)");
                }
                POST_DO("stop", key, "");
                CHECK(has(ans, "HTTP/1.1 403 ") && !g_asked[0], "a request that does not say it comes from the page: refused, nothing asked");
                POST_DO("stop", key, "Origin: http://evil.example\r\nSec-Fetch-Site: cross-site\r\n");
                CHECK(has(ans, "HTTP/1.1 403 ") && !g_asked[0], "...one from another site: refused");
                snprintf(post, sizeof post, "GET /api/do/stop/%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", key, first);
                g_asked[0] = 0;
                http_ask(first, post, 0, ans, sizeof ans, NULL);
                CHECK(has(ans, "HTTP/1.1 404 ") && !g_asked[0], "...and nothing is done by just opening an address");
                g_ask_says = NULL;
                POST_DO("stop", key, req);
                CHECK(has(ans, "HTTP/1.1 503 "), "with no monitoring process to ask, it says so");
                /* the language picked on the page: kept for the person, said by the menu, given back with the state */
                {
                    int was = sd_lang_chosen();
#define POST_LANG(code, more) (snprintf(post, sizeof post, "POST /api/lang/%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n%sContent-Length: 0\r\n\r\n", code, first, more), \
                               http_ask(first, post, 0, ans, sizeof ans, NULL))
                    POST_LANG("ko", req);
                    CHECK(has(ans, "HTTP/1.1 200 OK") && strcmp(body_of(ans), "{\"ok\":true}") == 0 && sd_lang() == SD_LANG_KO && sd_lang_chosen() == SD_LANG_KO,
                          "POST /api/lang/ko: the menu and the notifications are Korean from now on, and it is kept");
                    snprintf(post, sizeof post, "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
                    http_ask(first, post, 0, ans, sizeof ans, NULL);
                    CHECK(has(ans, ",\"lang\":\"ko\""), "...and the page hears it back");
                    POST_LANG("ko", "Origin: https://example.test\r\nSec-Fetch-Site: cross-site\r\n");
                    CHECK(has(ans, "HTTP/1.1 403 "), "...one from another site: refused");
                    POST_LANG("zh", req);
                    CHECK(has(ans, "HTTP/1.1 404 ") && sd_lang() == SD_LANG_KO, "...a language the page does not have: nothing changes");
                    POST_LANG("kox", req);
                    CHECK(has(ans, "HTTP/1.1 404 ") && sd_lang() == SD_LANG_KO, "...nor for something longer than a code");
                    snprintf(post, sizeof post, "GET /api/lang/en HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
                    http_ask(first, post, 0, ans, sizeof ans, NULL);
                    CHECK(has(ans, "HTTP/1.1 404 ") && sd_lang() == SD_LANG_KO, "...and nothing is done by just opening an address");
                    POST_LANG("auto", req);
                    CHECK(has(ans, "HTTP/1.1 200 OK") && sd_lang_chosen() == -1 && sd_lang() == sd_lang_from_os(GetUserDefaultUILanguage()),
                          "POST /api/lang/auto: nothing is kept, the language of Windows again");
                    if (was >= 0) sd_lang_choose(sd_lang_code(was));     /* (as this PC had it) */
                    sd_lang_set(SD_LANG_JA);
                }
                /* the lists come with the programs */
                g_ask_says = "{\"last\":0,\"last_name\":\"\",\"stops\":[{\"i\":\"0123456789abcdef\",\"p\":\"C:\\\\x\\\\a.exe\",\"a\":1,\"n\":0,\"l\":0}],\"kept\":[]}";
                snprintf(post, sizeof post, "GET /api/apps HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
                http_ask(first, post, 0, ans, sizeof ans, NULL);
                CHECK(json_ok(body_of(ans)) && (has(body_of(ans), ",\"mine\":{\"last\":0,") || has(body_of(ans), ",\"mine\":null}")),
                      "GET /api/apps carries what this person has stopped and put away (or null while nothing watches)");
                g_ask_says = "not json";
                http_ask(first, post, 0, ans, sizeof ans, NULL);
                CHECK(json_ok(body_of(ans)) && has(body_of(ans), ",\"mine\":null}"), "an answer that is no list is not passed on");
                g_ask_says = NULL;
                {   /* the programs that are not to start come with their pictures (the contact's list and the person's own) */
                    static const char M[] = "{\"last\":0,\"last_name\":\"\",\"org\":[{\"i\":\"1111111111111111\",\"p\":\"C:\\\\Program Files\\\\Org\\\\o.exe\",\"a\":1,\"n\":0,\"l\":0}],"
                        "\"stops\":[{\"i\":\"0123456789abcdef\",\"p\":\"C:\\\\x\\\\a \\\"b\\\".exe\",\"a\":1,\"n\":0,\"l\":0},{\"i\":\"2222222222222222\",\"p\":\"\\\\\\\\srv\\\\s\\\\n.exe\",\"a\":1,\"n\":0,\"l\":0},"
                        "{\"i\":\"333\",\"p\":\"C:\\\\x\\\\short-id.exe\",\"a\":1,\"n\":0,\"l\":0}],"
                        "\"kept\":[{\"i\":\"4444444444444444\",\"p\":\"C:\\\\x\\\\k.exe\",\"a\":1,\"z\":1,\"m\":1}]}";
                    char pj[600], want[200], get[300];
                    Buf pb;
                    int asks2;
                    pb.b = pj; pb.cap = sizeof pj; pb.len = 0; pb.full = 0; pj[0] = 0;
                    mine_pics(&pb, M, M + sizeof M - 1);
                    snprintf(want, sizeof want, ",\"mpics\":{\"1111111111111111\":\"%016llx\",\"0123456789abcdef\":\"%016llx\"}",
                             icon_key("C:\\Program Files\\Org\\o.exe"), icon_key("C:\\x\\a \"b\".exe"));
                    CHECK(!pb.full && strcmp(pj, want) == 0 && json_ok(pj + 9),
                          "the programs that are not to start come with the keys of their pictures; a file on the network, an entry that is not one, and a file put away have none (%s)", pj);
                    asks2 = g_icon_asks;
                    snprintf(get, sizeof get, "GET /api/icon/%016llx HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nSec-Fetch-Site: same-origin\r\n\r\n", icon_key("C:\\x\\a \"b\".exe"), first);
                    http_ask(first, get, 0, ans, sizeof ans, NULL);
                    CHECK(has(ans, "HTTP/1.1 200 OK\r\nContent-Type: image/x-icon\r\n") && g_icon_asks == asks2 + 1 && strcmp(g_icon_asked, "C:\\x\\a \"b\".exe") == 0,
                          "...and the picture is the one of that file, its place read back as it was written (%s)", g_icon_asked);
                    snprintf(get, sizeof get, "GET /api/icon/%016llx HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", icon_key("C:\\x\\k.exe"), first);
                    http_ask(first, get, 0, ans, sizeof ans, NULL);
                    CHECK(has(ans, "HTTP/1.1 404 "), "...a file that was put away is not one the page was told about");
                    pb.cap = 40; pb.len = 0; pb.full = 0; pj[0] = 0;
                    mine_pics(&pb, M, M + sizeof M - 1);
                    CHECK(pb.full, "...keys that do not fit are known not to (the answer then goes without them)");
                    pb.cap = sizeof pj; pb.len = 0; pb.full = 0; pj[0] = 0;
                    mine_pics(&pb, M, M + 40);
                    CHECK(!pb.full && strcmp(pj, ",\"mpics\":{}") == 0, "...and a list that is cut short is read no further than it goes (%s)", pj);
                }
#undef POST_DO
            }
            {   /* Windows' part for real (src/fileicon.c): a program of Windows itself, and names without a file */
                char sys[MAX_PATH + 16];
                int len = 0, len2 = 0, len3 = 0, i, seen = 0;
                unsigned char *ico, *ico2, *ico3;
                GetWindowsDirectoryA(sys, MAX_PATH);
                strcat(sys, "\\explorer.exe");
                ico = sd_file_icon(sys, &len);
                for (i = 22 + 40; ico && i + 3 < 22 + 40 + 32 * 32 * 4; i += 4) if (ico[i + 3]) seen++;
                CHECK(ico && len == 22 + 40 + 32 * 32 * 4 + 32 * 4 && memcmp(ico, "\0\0\1\0\1\0", 6) == 0 && ico[6] == 32 && ico[7] == 32 && ico[12] == 32 && ico[18] == 22
                      && ico[22] == 40 && ico[26] == 32 && ico[30] == 64 && ico[36] == 32 && seen > 100 && seen < 32 * 32,
                      "the picture of a program, as an .ico: one picture of 32 by 32 with see-through parts (%d bytes, %d dots drawn)", len, seen);
                ico2 = sd_file_icon("C:\\no such folder here\\gone.exe", &len2);
                ico3 = sd_file_icon("\\\\no-such-server.invalid\\share\\far.exe", &len3);
                CHECK(ico2 && len2 == len && ico3 && len3 == len, "a file that is gone, or far away: the picture Windows has for its kind, by the name alone");
                CHECK(!sd_file_icon("", &len2) && len2 == 0 && !sd_file_icon(NULL, &len2), "no name, no picture");
                free(ico); free(ico2); free(ico3);
            }
            snprintf(req, sizeof req, "GET /api/net HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(has(ans, "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n") && json_ok(body_of(ans))
                  && strncmp(body_of(ans), "{\"now\":", 7) == 0 && has(body_of(ans), "\"devs\":"), "GET /api/net: the devices on the network (or that there is no list)");
            CHECK(has(body_of(ans), ",\"blocked\":[") || has(body_of(ans), ",\"blocked\":null,\"pol\":"), "...and the devices this PC is not to talk with (or that it cannot be asked now)");
            CHECK(has(body_of(ans), ",\"pol\":{\"m\":") || has(body_of(ans), ",\"pol\":null}"), "...and the rule about unknown devices (or that it cannot be asked now)");
            snprintf(req, sizeof req, "GET /api/net HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nSec-Fetch-Site: cross-site\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(has(ans, "HTTP/1.1 403 "), "...not for a page of another site");
            snprintf(req, sizeof req, "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nSec-Fetch-Site: cross-site\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0 && !has(ans, "\"kind\""), "a request the browser says another site made gets nothing");
            http_ask(first, "GET /api/state HTTP/1.1\r\nHost: attacker.example\r\n\r\n", 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0 && !has(ans, "\"kind\""), "a request under another host's name gets nothing");
            http_ask(first, "GET / HTTP/1.1\r\nHost: attacker.example\r\n\r\n", 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0 && !has(ans, "<title>"), "...not the page either");
            snprintf(req, sizeof req, "POST /t HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 0\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0, "POST /t that does not say it comes from the page: refused");
            snprintf(req, sizeof req, "POST /d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: https://attacker.example\r\nContent-Length: 0\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0, "POST /d from a page of another site: refused");
            {
                int before = g_setup_opens;
                snprintf(req, sizeof req, "POST /r HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 0\r\n\r\n", first);
                http_ask(first, req, 0, ans, sizeof ans, NULL);
                CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0, "POST /r that does not say it comes from the page: refused");
                snprintf(req, sizeof req, "POST /r HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: https://attacker.example\r\nContent-Length: 0\r\n\r\n", first);
                http_ask(first, req, 0, ans, sizeof ans, NULL);
                CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0 && g_setup_opens == before,
                      "POST /r from a page of another site: refused, and no setup window is asked for");
            }
            snprintf(req, sizeof req, "POST /a HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: https://attacker.example\r\nContent-Length: 0\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0 && g_dealt_signals == 0, "POST /a (\"all dealt with\") from a page of another site: refused, nothing is asked of the server");
            snprintf(req, sizeof req, "POST /a HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 0\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0 && g_dealt_signals == 0, "...or one that does not say it comes from the page");
            snprintf(req, sizeof req, "POST /a HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: http://127.0.0.1:%d\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n", first, first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 409 ", 13) == 0 && g_dealt_signals == 0, "...and from the page itself where it is not offered (here: no such PC): not now, nothing is asked");
            snprintf(req, sizeof req, "POST /d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: http://127.0.0.1:%d\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n\r\n", first, first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0, "...also when it claims the page's address but the browser says otherwise");
            snprintf(req, sizeof req, "GET /app.js?x=1 HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 404 ", 13) == 0, "an address that is not one of the page's: 404");
            snprintf(req, sizeof req, "DELETE / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
            http_ask(first, req, 0, ans, sizeof ans, NULL);
            CHECK(strncmp(ans, "HTTP/1.1 405 ", 13) == 0, "a method the page does not use: 405");
            {
                static char big[SD_REQ_MAX + 4096];
                int k = snprintf(big, sizeof big, "GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nCookie: ", first);
                memset(big + k, 'c', 9000); strcpy(big + k + 9000, "\r\n\r\n");
                http_ask(first, big, 0, ans, sizeof ans, NULL);
                CHECK(strncmp(ans, "HTTP/1.1 200 ", 13) == 0, "9 KB of cookies from other local pages do not keep the page away");
                memset(big + k, 'c', SD_REQ_MAX); strcpy(big + k + SD_REQ_MAX, "\r\n\r\n");
                http_ask(first, big, 0, ans, sizeof ans, NULL);
                CHECK(strncmp(ans, "HTTP/1.1 400 ", 13) == 0 || ans[0] == 0, "headers longer than the page takes are refused, not read on");
            }
            snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
            http_ask(first, req, 1, ans, sizeof ans, &ms);
            CHECK(ms < 6000, "a client that sends a byte now and then is hung up on after a few seconds (%d ms)", ms);
            http_ask(first, req, 0, ans, sizeof ans, &ms);
            CHECK(strncmp(ans, "HTTP/1.1 200 ", 13) == 0 && ms < 3000, "...and the page answers the next one at once (%d ms)", ms);
            localui_stop();
            CHECK(localui_port() == 0 && http_ask(first, req, 0, ans, sizeof ans, NULL) < 0, "stopped: it has no port and nothing answers there");

            /* the usual port is taken by something else */
            {
                struct sockaddr_in a;
                BOOL yes = 1;
                held = socket(AF_INET, SOCK_STREAM, 0);
                setsockopt(held, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char*)&yes, sizeof yes);
                memset(&a, 0, sizeof a);
                a.sin_family = AF_INET; a.sin_port = htons((u_short)first); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                if (bind(held, (struct sockaddr*)&a, sizeof a) != 0 || listen(held, 1) != 0) { closesocket(held); held = INVALID_SOCKET; }
            }
            if (held == INVALID_SOCKET) SKIP("the port could not be held to play another program");
            else {
                port = localui_start();
                CHECK(port > first && port < SD_LOCAL_PORT + SD_LOCAL_PORTS && localui_port() == port,
                      "something else holds the port: the page takes the next free one (%d), and that is the one the tray opens", port);
                snprintf(req, sizeof req, "GET /api/live HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", port);
                http_ask(port, req, 0, ans, sizeof ans, NULL);
                CHECK(strncmp(ans, "HTTP/1.1 200 ", 13) == 0, "...and answers there under its own address");
                snprintf(req, sizeof req, "GET /api/live HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", first);
                http_ask(port, req, 0, ans, sizeof ans, NULL);
                CHECK(strncmp(ans, "HTTP/1.1 403 ", 13) == 0, "...not under the address the other program holds");
                localui_stop();
                closesocket(held);
            }
        }
        WSACleanup();
    }

    /* --- the shared block itself (needs the right to make a global object) --- */
    live_open();
    if (!live_read(&lv)) {
        SKIP("the shared block could not be made here (not elevated, or a sheepdog service owns the name)");
    } else if (lv.seen != 0 || lv.rules != 0) {
        SKIP("a sheepdog service is running here: its counts are not this test's to check");
    } else {
        SdEvent e = ev_of("process_creation");
        ev_set(&e, "Image", "C:\\Windows\\System32\\cmd.exe");
        ev_set(&e, "ParentImage", "C:\\Windows\\explorer.exe");
        ev_set(&e, "CommandLine", "cmd /c echo SECRET-PASSWORD-123");
        live_event(&e, 55, 0);
        live_event(&e, 55, 0);
        e = ev_of("registry_event");
        ev_set(&e, "Image", "C:\\Windows\\regedit.exe");
        ev_set(&e, "TargetObject", "HKCU\\Software\\SECRET-KEY-NAME");
        live_event(&e, 55, 1);
        CHECK(live_read(&lv) && lv.seen == 3 && lv.group[SD_LG_PROCESS] == 2 && lv.group[SD_LG_SETTING] == 1 && lv.rules == 55
              && lv.started_at >= real && lv.last_event_at >= real,
              "what the monitoring side counts is what the page side reads");
        CHECK(lv.feed_n == 2 && strcmp(sd_live_item(&lv, 1)->who, "cmd.exe") == 0 && strcmp(sd_live_item(&lv, 1)->what, "explorer.exe") == 0
              && sd_live_item(&lv, 1)->count == 2 && strcmp(sd_live_item(&lv, 0)->who, "regedit.exe") == 0 && sd_live_item(&lv, 0)->hit == 1
              && sd_live_item(&lv, 0)->what[0] == 0,
              "...and the log: the programs by name, a repeat counted, a match marked");
        {
            static char raw[sizeof(SdLive) + 1];
            size_t k;
            int leak = 0;
            memcpy(raw, &lv, sizeof lv);
            for (k = 0; k + 6 < sizeof lv; k++) if (memcmp(raw + k, "SECRET", 6) == 0) leak = 1;
            CHECK(!leak, "no command line and no registry key is in the block every user can read");
        }
        {   /* the whole way: a rule set, an event, what the page's log then says of it */
            static SdRuleSet rs;
            static SdSink none;
            SdEngine eng;
            char tmp[MAX_PATH], rp[MAX_PATH];
            FILE* f;
            int k, hit[3];
            static const char* const PROG[3] = { "C:\\p\\onlyprivate.exe", "C:\\p\\onlyopen.exe", "C:\\p\\both.exe" };
            GetTempPathA(sizeof tmp, tmp);
            snprintf(rp, sizeof rp, "%ssheepdog-localui-%lu.rules", tmp, GetCurrentProcessId());
            f = fopen(rp, "wb");
            if (f) {
                fputs("[rule]\nid = p1\nlevel = high\ncategory = process_creation\nprivate = yes\nmatch = Image|endswith \\onlyprivate.exe\nor = \\both.exe\n"
                      "[rule]\nid = o1\nlevel = high\ncategory = process_creation\nmatch = Image|endswith \\onlyopen.exe\nor = \\both.exe\n", f);
                fclose(f);
            }
            memset(&eng, 0, sizeof eng);
            CHECK(rules_load(rp, &rs) == 2, "(two rules, one of them private)");
            eng.rs = &rs; eng.sink = &none;
            for (k = 0; k < 3; k++) {
                e = ev_of("process_creation");
                ev_set(&e, "Image", PROG[k]);
                engine_on_event(&e, &eng);
                live_read(&lv);
                hit[k] = sd_live_item(&lv, 0) ? sd_live_item(&lv, 0)->hit : -1;
            }
            CHECK(eng.hits == 4 && hit[0] == 0, "a match of a private rule: judged as ever, and its line looks like any program that started (%d, %ld)", hit[0], (long)eng.hits);
            CHECK(hit[1] == 1 && hit[2] == 1, "a match of any other rule is marked, also when a private one matched with it");
            DeleteFileA(rp);
        }
    }
    /* --- the programs that are running, as the page is given them --- */
    {
        static SdApps ap;
        static char js[SD_APPS_JSON_MAX];
        Buf b;
        SdApp* a;
        unsigned k;
        char row[400];
        CHECK(path_under("C:\\Users\\tanaka\\a.exe", "C:\\Users\\tanaka") && path_under("c:\\users\\TANAKA\\x\\a.exe", "C:\\Users\\tanaka\\")
              && !path_under("C:\\Users\\tanaka2\\a.exe", "C:\\Users\\tanaka") && !path_under("C:\\Users\\tanaka", "C:\\Users\\tanaka")
              && !path_under("C:\\x", ""), "a file is in a folder or below it, not beside one whose name starts the same");
        CHECK(app_visible("C:\\Program Files\\A\\a.exe", "C:\\Users", "C:\\Users\\tanaka")
              && app_visible("C:\\Users\\tanaka\\Downloads\\a.exe", "C:\\Users", "C:\\Users\\tanaka")
              && app_visible("C:\\Users\\Public\\a.exe", "C:\\Users", "C:\\Users\\tanaka"),
              "a program anywhere but in a personal folder, in one's own, or in the shared one is shown");
        CHECK(!app_visible("C:\\Users\\sato\\Downloads\\a.exe", "C:\\Users", "C:\\Users\\tanaka")
              && !app_visible("C:\\Users\\sato\\a.exe", "C:\\Users", "")
              && !app_visible("C:\\Users\\tanaka2\\a.exe", "C:\\Users", "C:\\Users\\tanaka")
              && !app_visible("C:\\Users\\PublicX\\a.exe", "C:\\Users", "C:\\Users\\tanaka"),
              "one in another person's folder is not, also when one's own folder is not known");

        b.b = js; b.cap = sizeof js; b.len = 0; b.full = 0; js[0] = 0;
        build_apps_json(&b, NULL, now, "C:\\Users", "C:\\Users\\tanaka");
        CHECK(json_ok(js) && has(js, "\"apps\":null") && has(js, "\"new_days\":7") && !b.full, "no list: said as such, with the time");

        memset(&ap, 0, sizeof ap);
        ap.at = now - 4; ap.since = now - 86400; ap.cut = 2;
        a = &ap.app[ap.n++];
        a->sig = SD_SIG_OK; a->kind = SD_APPK_WINDOWS; a->n = 62; a->started = now - 3000; a->first = now - 86000; a->base = 1;
        sd_copy(a->path, sizeof a->path, "C:\\Windows\\System32\\svchost.exe");
        sd_copy(a->name, sizeof a->name, "Host Process for Windows Services");
        sd_copy(a->org, sizeof a->org, "Microsoft Corporation");
        a = &ap.app[ap.n++];
        a->sig = SD_SIG_NONE; a->n = 1; a->first = now - 60;
        sd_copy(a->path, sizeof a->path, "C:\\Users\\tanaka\\Downloads\\<img src=x onerror=alert(1)>.exe");
        sd_copy(a->name, sizeof a->name, "</script><script>alert(1)</script> \"q\" \\ \x01 \xff \xe8\xab\x8b\xe6\xb1\x82");
        a = &ap.app[ap.n++];
        a->sig = SD_SIG_OK; a->n = 3; a->first = now - 60;
        sd_copy(a->path, sizeof a->path, "C:\\Users\\sato\\AppData\\Local\\secret-tool\\tool.exe");
        sd_copy(a->org, sizeof a->org, "Sato & Sons");
        b.len = 0; b.full = 0; js[0] = 0;
        build_apps_json(&b, &ap, now, "C:\\Users", "C:\\Users\\tanaka");
        CHECK(json_ok(js) && utf8_ok(js) && no_markup(js) && !b.full, "a list with markup, quotes and bytes that are no text in its names is still JSON, and nothing in it is markup");
        CHECK(count_of(js, "{\"s\":") == 2 && has(js, "\"hidden\":1") && has(js, "\"cut\":2") && !has(js, "sato") && !has(js, "secret-tool") && !has(js, "Sons"),
              "the program in somebody else's folder is counted, and nothing about it is said");
        snprintf(row, sizeof row, "\"b\":1,\"p\":\"C:\\\\Windows\\\\System32\\\\svchost.exe\",\"i\":\"%016llx\",\"x\":1,\"n\":\"Host Process for Windows Services\",\"o\":\"Microsoft Corporation\"}",
                 icon_key("c:\\windows\\system32\\SVCHOST.EXE"));
        CHECK(has(js, "\"s\":2,\"k\":2,\"c\":62,") && has(js, row)
              && has(js, "\"s\":1,\"k\":0,\"c\":1,"), "each row: the signature, the kind, how many, since when, the path, the name, who made it");
        if (argc > 1) save(argv[1], "apps.json", js);
        b.len = 0; b.full = 0; js[0] = 0;
        build_apps_json(&b, &ap, now, "", "");
        CHECK(json_ok(js) && count_of(js, "{\"s\":") == 3 && has(js, "\"hidden\":0"), "with no personal folders known there is nothing to tell apart");

        /* more rows than fit: the list is closed properly and says how many are missing */
        memset(&ap, 0, sizeof ap);
        ap.at = now;
        for (k = 0; k < SD_APPS_MAX; k++) {
            a = &ap.app[ap.n++];
            a->sig = SD_SIG_NONE; a->n = 1;
            memset(a->path, '<', sizeof a->path - 1);        /* six bytes each in the answer */
            memcpy(a->path, "C:\\x\\", 5);
            memset(a->name, '&', sizeof a->name - 1);
        }
        b.cap = 512 * 1024; b.len = 0; b.full = 0; js[0] = 0;      /* a quarter of the room the tray has */
        build_apps_json(&b, &ap, now, "C:\\Users", "C:\\Users\\tanaka");
        {
            const char* c = strstr(js, "\"cut\":");
            int cut = c ? atoi(c + 6) : -1;
            CHECK(json_ok(js) && !b.full && cut > 0 && count_of(js, "{\"s\":") + cut == SD_APPS_MAX && count_of(js, "{\"s\":") > 100,
                  "the longest list there can be: what fits is whole, and the rest is counted (%d rows, %d left out)", count_of(js, "{\"s\":"), cut);
        }
    }

    /* ---- the devices on the network, as the page is given them (/api/net) ---- */
    {
        static SdNetDevs nd;
        static char js[SD_NET_JSON_MAX];
        Buf b;
        unsigned i;
        b.b = js; b.cap = sizeof js; b.len = 0; b.full = 0; js[0] = 0;
        build_net_json(&b, NULL, now);
        CHECK(json_ok(js) && has(js, "\"devs\":null") && has(js, "\"new_days\":7") && !b.full, "no list: said as such");
        memset(&nd, 0, sizeof nd);
        nd.state = SD_NS_OK; nd.at = now - 30; nd.since = now - 600; nd.n = 2;
        ((unsigned char*)&nd.gw)[0] = 192; ((unsigned char*)&nd.gw)[1] = 168; ((unsigned char*)&nd.gw)[2] = 200; ((unsigned char*)&nd.gw)[3] = 1;
        nd.dev[0].ip = nd.gw; nd.dev[0].flags = SD_ND_ROUTER | SD_ND_BASE | SD_ND_HERE; nd.dev[0].first = now - 600; nd.dev[0].last = now - 30;
        memcpy(nd.dev[0].mac, "\x00\xa0\xde\x11\x22\x33", 6);
        strcpy(nd.dev[0].name, "RTR830"); strcpy(nd.dev[0].vendor, "YAMAHA CORPORATION");
        strcpy(nd.dev[0].kind, "NetworkInfrastructure"); strcpy(nd.dev[0].model, "RTR830"); strcpy(nd.dev[0].url, "http://192.168.200.1/a?b=1&c=2");
        ((unsigned char*)&nd.dev[1].ip)[0] = 192; ((unsigned char*)&nd.dev[1].ip)[1] = 168; ((unsigned char*)&nd.dev[1].ip)[2] = 200; ((unsigned char*)&nd.dev[1].ip)[3] = 61;
        memcpy(nd.dev[1].mac, "\x9a\x10\x20\x30\x40\x50", 6);
        nd.dev[1].flags = SD_ND_HERE; nd.dev[1].first = now - 90; nd.dev[1].last = now - 30;
        nd.dev[1].cover = 7;
        strcpy(nd.dev[1].name, "</script><b>\"x\"\\");
        b.b = js; b.cap = sizeof js; b.len = 0; b.full = 0; js[0] = 0;
        build_net_json(&b, &nd, now);
        CHECK(json_ok(js) && !b.full && count_of(js, "{\"i\":") == 2 && has(js, "\"gw\":\"192.168.200.1\"") && has(js, "\"learn\":3000")
              && has(js, "{\"i\":\"192.168.200.1\",\"m\":\"00:a0:de:11:22:33\"") && has(js, "\"r\":1,\"s\":0,\"b\":1,\"h\":1,\"p\":0,\"c\":0,\"n\":\"RTR830\",\"v\":\"YAMAHA CORPORATION\",\"k\":\"NetworkInfrastructure\",\"o\":\"RTR830\",\"u\":\"http://192.168.200.1/a?b=1\\u0026c=2\"}")
              && has(js, "\"k\":\"\",\"o\":\"\",\"u\":\"\"}")
              && has(js, "\"m\":\"9a:10:20:30:40:50\"") && has(js, "\"b\":0,\"h\":1,\"p\":1,\"c\":7,") && no_markup(js),
              "a list: each device with its addresses, its marks, and whether its address is one it made up; what it says it is, its model and its page; a name is text");
        if (argc > 1) save(argv[1], "view-net.json", js);
        nd.since = now - 2 * SD_NETDEV_LEARN_SECS;
        b.b = js; b.cap = sizeof js; b.len = 0; b.full = 0; js[0] = 0;
        build_net_json(&b, &nd, now);
        CHECK(has(js, "\"learn\":0,"), "a network known for longer than the learning time is not being learned");
        nd.n = SD_NETDEV_MAX;
        for (i = 0; i < SD_NETDEV_MAX; i++) {
            memset(nd.dev[i].name, '&', SD_NETDEV_NAMESZ - 1); memset(nd.dev[i].vendor, '<', SD_NETDEV_VENDSZ - 1);
            memset(nd.dev[i].kind, '>', SD_NETDEV_KINDSZ - 1); memset(nd.dev[i].model, '&', SD_NETDEV_MODELSZ - 1); memset(nd.dev[i].url, '&', SD_NETDEV_URLSZ - 1);
        }
        b.b = js; b.cap = sizeof js; b.len = 0; b.full = 0; js[0] = 0;
        build_net_json(&b, &nd, now);
        CHECK(json_ok(js) && !b.full && count_of(js, "{\"i\":") == SD_NETDEV_MAX, "the longest list there can be fits whole (%d bytes)", b.len);
    }

    /* ---- where the page's window goes (pagewin.c): its size, mid-screen; never larger than the screen ---- */
    {
        RECT full = { 0, 0, 1920, 1040 }, second = { -1280, 0, 0, 984 }, small = { 0, 0, 800, 560 }, r;
        sd_pagewin_rect(&full, SD_PAGE_W, SD_PAGE_H, &r);
        CHECK(r.right - r.left == SD_PAGE_W && r.bottom - r.top == SD_PAGE_H && r.left == (1920 - SD_PAGE_W) / 2 && r.top == (1040 - SD_PAGE_H) / 2,
              "a large screen: the page's own size, in the middle (%ldx%ld at %ld,%ld)", r.right - r.left, r.bottom - r.top, r.left, r.top);
        sd_pagewin_rect(&second, SD_PAGE_W, SD_PAGE_H, &r);
        CHECK(r.left >= -1280 && r.right <= 0 && r.top >= 0 && r.bottom <= 984 && r.right - r.left == SD_PAGE_W,
              "a screen to the left of the main one: inside that screen (%ld..%ld)", r.left, r.right);
        sd_pagewin_rect(&small, SD_PAGE_W, SD_PAGE_H, &r);
        CHECK(r.left > 0 && r.top > 0 && r.right < 800 && r.bottom < 560 && r.right - r.left >= 700,
              "a small screen: all of the window is on it, with a margin (%ldx%ld)", r.right - r.left, r.bottom - r.top);
        CHECK(sd_pagewin_find(NULL) == NULL && sd_pagewin_find(L"") == NULL && sd_pagewin_find(L"C:\\no\\such\\msedge.exe") == NULL,
              "no Edge, or an Edge that runs no such window: no window is taken for the page's");
        /* one of two sizes: a little wider on a large screen, the same height */
        {
            RECT large = { 0, 0, 1707, 912 }, edge_of = { 0, 0, 1600, 860 }, laptop = { 0, 0, 1536, 816 }, left = { -1920, 0, 0, 1040 };
            int w = 0, h = 0;
            sd_pagewin_size(&large, &w, &h);
            CHECK(w == SD_PAGE_W_WIDE && h == SD_PAGE_H, "a large screen (2560 at 150%%): the wider size (%dx%d)", w, h);
            sd_pagewin_size(&edge_of, &w, &h);
            CHECK(w == SD_PAGE_W_WIDE, "exactly at the line: the wider size");
            sd_pagewin_size(&laptop, &w, &h);
            CHECK(w == SD_PAGE_W && h == SD_PAGE_H, "a laptop's screen (1920 at 125%%): the usual size (%dx%d)", w, h);
            sd_pagewin_size(&left, &w, &h);
            CHECK(w == SD_PAGE_W_WIDE, "a large screen to the left of the main one: by its width, not by where it is");
            sd_pagewin_size(NULL, &w, &h);
            CHECK(w == SD_PAGE_W && h == SD_PAGE_H, "a screen that cannot be asked about: the usual size");
            {   /* ...and of a third on a very large one: wider and higher */
                RECT qhd = { 0, 0, 2560, 1392 }, ultra = { 2560, 0, 6000, 1392 }, low = { 0, 0, 2560, 900 }, just = { 0, 0, 2400, 1000 }, under = { 0, 0, 2399, 1392 };
                sd_pagewin_size(&qhd, &w, &h);
                CHECK(w == SD_PAGE_W_LARGE && h == SD_PAGE_H_LARGE, "a very large screen (2560 x 1440, not scaled): wider and higher (%dx%d)", w, h);
                sd_pagewin_size(&ultra, &w, &h);
                CHECK(w == SD_PAGE_W_LARGE && h == SD_PAGE_H_LARGE, "a 3440 screen beside the main one: the same");
                sd_pagewin_size(&just, &w, &h);
                CHECK(w == SD_PAGE_W_LARGE && h == SD_PAGE_H_LARGE, "exactly at the line: the largest size");
                sd_pagewin_size(&low, &w, &h);
                CHECK(w == SD_PAGE_W_WIDE && h == SD_PAGE_H, "wide but low: the wider size, not the higher one (%dx%d)", w, h);
                sd_pagewin_size(&under, &w, &h);
                CHECK(w == SD_PAGE_W_WIDE && h == SD_PAGE_H, "just under the line: the wider size");
                sd_pagewin_rect(&qhd, SD_PAGE_W_LARGE, SD_PAGE_H_LARGE, &r);
                CHECK(r.right - r.left == SD_PAGE_W_LARGE && r.bottom - r.top == SD_PAGE_H_LARGE && r.left == (2560 - SD_PAGE_W_LARGE) / 2 && r.top == (1392 - SD_PAGE_H_LARGE) / 2,
                      "the largest size sits in the middle too");
            }
            sd_pagewin_rect(&large, SD_PAGE_W_WIDE, SD_PAGE_H, &r);
            CHECK(r.right - r.left == SD_PAGE_W_WIDE && r.left == (1707 - SD_PAGE_W_WIDE) / 2, "the wider size sits in the middle too");
        }
        /* the size before the window is shown (the watch): harmless to start and stop with no
         * window on its way, twice over, and nothing counts as placed by it */
        {
            POINT at = { 100, 100 };
            sd_pagewin_unwatch();
            sd_pagewin_watch(NULL, at);
            sd_pagewin_watch(L"", at);
            sd_pagewin_watch(L"C:\\no\\such\\msedge.exe", at);
            sd_pagewin_watch(L"C:\\no\\such\\msedge.exe", at);
            sd_pagewin_unwatch();
            sd_pagewin_unwatch();
            CHECK(!sd_pagewin_placed(NULL) && !sd_pagewin_placed(GetDesktopWindow()),
                  "watching for the page's window with none on its way: nothing is taken for it, nothing is moved");
        }
    }

    popup_checks();
    purpose_checks();
    traymenu_checks();
    feed_pic_checks(now);
    settled_checks();
    return FINISH("localui_test");
}
