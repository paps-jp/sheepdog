/* Host isolation (src/isolate.c), with the Windows Filtering Platform and the
 * name lookup replaced by stand-ins (isolate_fake.h): this test cannot reach
 * the real filter engine, so nothing it does can cut this PC off. The record
 * goes to a throw-away key under HKCU instead of HKLM\SOFTWARE\sheepdog. */
#define SD_REG_HIVE HKEY_CURRENT_USER
#define SD_REG_PATH "Software\\sheepdog-isolatetest"
#include "../../src/state.c"

#define SD_ISOLATE_HOOKS "isolate_fake.h"
#define ISO_EVENT_NAME  "Local\\sheepdog-isolate-test"
#define ISO_EVENT_SDDL  "D:P(A;;GA;;;WD)"
#define ISO_TICK_MS     150
#define ISO_RETRY_MS    80
#define ISO_ANSWER_MS   3000
#define ISO_POLL_MS     40
static int g_fake_service;              /* what the service manager would say: 1 running, 0 not, <0 cannot tell */
#define ISO_SERVICE_RUNNING() g_fake_service
#include "../../src/isolate.c"
#include "t.h"

/* the real ones talk to the kernel sensor: never in a test */
static int g_legacy_off_calls;
void response_legacy_isolate_off(void) { g_legacy_off_calls++; }
int  response_isolate(int on) { (void)on; return -1; }
int  response_kill(unsigned long pid) { (void)pid; return -1; }
const SdModule sd_mod_response = { "response" };   /* the part response.c is (modules.c): here it answers nothing */

static void set_server(const char* url) {
    HKEY hk;
    if (RegCreateKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) != ERROR_SUCCESS) return;
    if (url) RegSetValueExA(hk, "ServerUrl", 0, REG_SZ, (const BYTE*)url, (DWORD)strlen(url) + 1);
    else RegDeleteValueA(hk, "ServerUrl");
    RegCloseKey(hk);
}
static unsigned long reg(const char* name) { unsigned long v = 0; return state_get_dword(name, &v) == 0 ? v : 0xdeadUL; }
static int key_exists(void) {
    HKEY hk;
    if (RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS) return 0;
    RegCloseKey(hk);
    return 1;
}
static void addrs(const char* a, const char* b) {
    fk_naddrs = 0;
    if (a) fk_addrs[fk_naddrs++] = a;
    if (b) fk_addrs[fk_naddrs++] = b;
}

/* how many filters in place are exactly this */
static int have(const GUID* layer, int block, const char* desc) {
    int i, n = 0;
    for (i = 0; i < fk_live.n; i++) {
        const FkFilter* f = &fk_live.f[i];
        if (IsEqualGUID(&f->layer, layer) && f->block == block && strcmp(f->desc, desc) == 0 &&
            f->weight == (block ? ISO_W_BLOCK : ISO_W_PERMIT) && IsEqualGUID(&f->sub, &ISO_SUBLAYER_GUID)) n++;
    }
    return n;
}
static int permits_without_condition(void) {
    int i, n = 0;
    for (i = 0; i < fk_live.n; i++) if (!fk_live.f[i].block && fk_live.f[i].nconds == 0) n++;
    return n;
}
static int on_known_layers(void) {
    int i;
    for (i = 0; i < fk_live.n; i++) {
        const GUID* l = &fk_live.f[i].layer;
        if (!IsEqualGUID(l, &FWPM_LAYER_ALE_AUTH_CONNECT_V4) && !IsEqualGUID(l, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4) &&
            !IsEqualGUID(l, &FWPM_LAYER_ALE_AUTH_CONNECT_V6) && !IsEqualGUID(l, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)) return 0;
    }
    return 1;
}
/* the fixed part of the set: 4 blocks, loopback, DHCP, neighbor discovery, DNS */
static int base_set_ok(void) {
    const GUID* C4 = &FWPM_LAYER_ALE_AUTH_CONNECT_V4; const GUID* R4 = &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    const GUID* C6 = &FWPM_LAYER_ALE_AUTH_CONNECT_V6; const GUID* R6 = &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    const char* lo = "f=all:0x00000001";
    return have(C4, 1, "") == 1 && have(R4, 1, "") == 1 && have(C6, 1, "") == 1 && have(R6, 1, "") == 1 &&
           fk_blocks() == 4 &&
           have(C4, 0, lo) == 1 && have(R4, 0, lo) == 1 && have(C6, 0, lo) == 1 && have(R6, 0, lo) == 1 &&
           have(C4, 0, "p=17 l=68 r=67") == 1 && have(R4, 0, "p=17 l=68 r=67") == 1 &&
           have(C6, 0, "p=17 l=546 r=547") == 1 && have(R6, 0, "p=17 l=546 r=547") == 1 &&
           have(C6, 0, "p=58 l=133-136") == 1 && have(R6, 0, "p=58 l=133-136") == 1 &&
           have(C4, 0, "p=17 p=6 r=53") == 1 && have(C6, 0, "p=17 p=6 r=53") == 1 &&
           permits_without_condition() == 0 && on_known_layers();
}
#define BASE 16     /* filters in the fixed part */

static int wait_for(int (*cond)(void), int ms) {
    int t;
    for (t = 0; t < ms; t += 20) { if (cond()) return 1; Sleep(20); }
    return cond();
}
static int c_in_place(void)  { return fk_live.n > 0 && !fk_in_tx; }
static int c_none(void)      { return fk_live.n == 0 && !fk_open_now; }
static int c_has_server(void){ return have(&FWPM_LAYER_ALE_AUTH_CONNECT_V4, 0, "a=0x0a010203 p=6 r=8443") == 1; }

static void reset_engine(void) {
    EnterCriticalSection(&g_cs);
    iso_remove_locked();
    LeaveCriticalSection(&g_cs);
    fk_fail_open = fk_fail_add_at = fk_fail_commit = fk_add_counter = 0;
}

int main(void) {
    const GUID* C4 = &FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    const GUID* C6 = &FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    IsoEp ep[ISO_MAX_EP];
    char host[64];
    unsigned short port;
    unsigned n;
    int i, ok, total, i_opens;
    DWORD e;

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("isolate_test\n");
    RegDeleteTreeA(SD_REG_HIVE, SD_REG_PATH);
    InitializeCriticalSection(&g_cs); g_cs_ready = 1;

    /* --- the record --- */
    CHECK(reg(REG_WANTED) == 0xdeadUL, "no record on a PC that never isolated");
    CHECK(state_set_dword(REG_WANTED, 0, 0) == 0 && !key_exists(), "turning the record off on a PC without sheepdog creates nothing");
    CHECK(state_set_dword(REG_WANTED, 1, 1) == 0 && reg(REG_WANTED) == 1, "the record is stored and read back");
    state_set_dword(REG_WANTED, 0, 1);

    /* --- the server's address --- */
    CHECK(split_server_url("https://console.example.org/x", host, sizeof host, &port) && !strcmp(host, "console.example.org") && port == 443, "https: port 443");
    CHECK(split_server_url("http://127.0.0.1:8099", host, sizeof host, &port) && !strcmp(host, "127.0.0.1") && port == 8099, "an explicit port");
    CHECK(split_server_url("https://u:p@[2001:db8::1]:8443/a?b", host, sizeof host, &port) && !strcmp(host, "2001:db8::1") && port == 8443, "an IPv6 literal with a user part");
    CHECK(!split_server_url("https://", host, sizeof host, &port), "an address without a host is refused");
    set_server(NULL);
    addrs("10.1.2.3", NULL);
    CHECK(server_endpoints(ep, ISO_MAX_EP) == 0, "a PC that is not registered has no server address");
    set_server("https://console.example.org:8443");
    addrs("10.1.2.3", "2001:db8::1");
    n = server_endpoints(ep, ISO_MAX_EP);
    CHECK(n == 2 && !strcmp(fk_last_host, "console.example.org") && ep[0].family == 4 && ep[0].port == 8443 && ep[0].protocol == 6 && ep[1].family == 6,
          "the server's name is looked up and both of its addresses are kept");

    /* --- the filter set --- */
    EnterCriticalSection(&g_cs);
    e = iso_install_locked(ep, n);
    LeaveCriticalSection(&g_cs);
    CHECK(e == 0 && fk_opens == 1 && fk_begins == 1 && fk_commits == 1 && fk_aborts == 0, "putting the set in place: one session, one transaction");
    CHECK(fk_live.n == BASE + 2 && base_set_ok(), "the set: 4 blocks, and permits only for loopback, DHCP, neighbor discovery and DNS (%d filters)", fk_live.n);
    CHECK(have(C4, 0, "a=0x0a010203 p=6 r=8443") == 1 && have(C6, 0, "a=20010db8000000000000000000000001 p=6 r=8443") == 1,
          "the server stays reachable: its addresses, TCP, its port, outbound only");
    CHECK(fk_live.providers == 1 && fk_live.sublayers == 1, "one provider and one sublayer of our own");

    /* replace: new addresses, same session, never without the block */
    addrs("10.9.9.9", NULL);
    n = server_endpoints(ep, ISO_MAX_EP);
    fk_min_blocks = 999;
    EnterCriticalSection(&g_cs);
    e = iso_install_locked(ep, n);
    LeaveCriticalSection(&g_cs);
    CHECK(e == 0 && fk_opens == 1 && fk_commits == 2 && fk_live.n == BASE + 1 && base_set_ok() &&
          have(C4, 0, "a=0x0a090909 p=6 r=8443") == 1 && have(C4, 0, "a=0x0a010203 p=6 r=8443") == 0,
          "new addresses replace the old ones in the same session");
    CHECK(fk_min_blocks == 4, "there is no moment without the block while the set is replaced");

    /* release */
    reset_engine();
    CHECK(fk_closes == 1 && fk_live.n == 0 && g_eng == NULL, "releasing closes the session and every filter goes with it");

    /* --- failures: at every step of a first install, nothing is left behind --- */
    addrs("10.1.2.3", "2001:db8::1");
    n = server_endpoints(ep, ISO_MAX_EP);
    total = BASE + 2;
    for (ok = 1, i = 1; i <= total; i++) {
        int closes = fk_closes;
        fk_add_counter = 0; fk_fail_add_at = i;
        EnterCriticalSection(&g_cs);
        e = iso_install_locked(ep, n);
        LeaveCriticalSection(&g_cs);
        if (e == 0 || g_eng != NULL || fk_live.n != 0 || fk_open_now || fk_closes != closes + 1 || fk_in_tx) { ok = 0; break; }
    }
    CHECK(ok, "a first install that fails at any of its %d filters leaves no filter and no session (failed at %d)", total, ok ? 0 : i);
    fk_fail_commit = 1;
    EnterCriticalSection(&g_cs);
    e = iso_install_locked(ep, n);
    LeaveCriticalSection(&g_cs);
    CHECK(e != 0 && g_eng == NULL && fk_live.n == 0 && !fk_open_now, "a first install whose commit fails leaves nothing either");
    fk_fail_open = 1753;
    EnterCriticalSection(&g_cs);
    e = iso_install_locked(ep, n);
    LeaveCriticalSection(&g_cs);
    CHECK(e == 1753 && g_eng == NULL, "the filter engine not running is reported as it is (1753)");
    fk_fail_open = 0;

    /* --- failures while replacing: the set in place stays exactly as it was --- */
    EnterCriticalSection(&g_cs);
    e = iso_install_locked(ep, n);
    LeaveCriticalSection(&g_cs);
    {
        IsoEp ep2[ISO_MAX_EP];
        unsigned n2;
        FkStore before = fk_live;
        addrs("10.9.9.9", NULL);
        n2 = server_endpoints(ep2, ISO_MAX_EP);
        for (ok = (e == 0), i = 1; ok && i <= BASE + 1; i++) {
            fk_add_counter = 0; fk_fail_add_at = i;
            EnterCriticalSection(&g_cs);
            e = iso_install_locked(ep2, n2);
            LeaveCriticalSection(&g_cs);
            if (e == 0 || g_eng == NULL || memcmp(&before, &fk_live, sizeof before) != 0 || fk_in_tx ||
                g_neps != 2 || g_nids != (unsigned)before.n || g_ids[0] != before.f[0].id) ok = 0;
        }
        CHECK(ok, "a replace that fails at any filter keeps the previous set, block included (failed at %d)", ok ? 0 : i - 1);
        fk_fail_commit = 1;
        EnterCriticalSection(&g_cs);
        e = iso_install_locked(ep2, n2);
        LeaveCriticalSection(&g_cs);
        CHECK(e != 0 && memcmp(&before, &fk_live, sizeof before) == 0 && g_eng != NULL, "a replace whose commit fails keeps the previous set");
    }
    reset_engine();

    /* --- matching the filters to the record --- */
    addrs("10.1.2.3", NULL);
    state_set_dword(REG_WANTED, 1, 1);
    e = reconcile();
    CHECK(e == 0 && fk_live.n == BASE + 1 && base_set_ok() && reg(REG_APPLIED) == 1 && reg(REG_ERROR) == 0 && !g_pending,
          "record on: the filters go in and the service says so");
    i = fk_commits;
    e = reconcile();
    CHECK(e == 0 && fk_commits == i, "nothing changed: the filters are left alone");
    fk_dns_fail = 1;
    e = reconcile();
    CHECK(e == 0 && fk_commits == i && c_has_server(),
          "a name lookup that fails keeps the server's addresses we have");
    fk_dns_fail = 0;
    addrs("10.1.2.3", "10.9.9.9");
    i_opens = fk_opens;
    e = reconcile();
    CHECK(e == 0 && fk_live.n == BASE + 2 && have(C4, 0, "a=0x0a090909 p=6 r=8443") == 1 && fk_opens == i_opens && base_set_ok(),
          "the server's addresses changed: the set is replaced");
    /* the filter engine was restarted under us */
    memset(&fk_live, 0, sizeof fk_live); fk_live.sublayers = 0;
    i = fk_opens;
    e = reconcile();
    CHECK(e == 0 && fk_opens == i + 1 && fk_live.n == BASE + 2 && base_set_ok(), "filters that vanished are put back with a new session");
    state_set_dword(REG_WANTED, 0, 1);
    e = reconcile();
    CHECK(e == 0 && fk_live.n == 0 && !fk_open_now && reg(REG_APPLIED) == 0, "record off: the filters go");

    /* a record that is there but cannot be read: neither open nor close */
    state_set_dword(REG_WANTED, 1, 1);
    e = reconcile();
    {
        HKEY hk;
        FkStore before = fk_live;
        RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_SET_VALUE, &hk);
        RegSetValueExA(hk, REG_WANTED, 0, REG_SZ, (const BYTE*)"1", 2);
        RegCloseKey(hk);
        i = fk_closes;
        e = reconcile();
        CHECK(e == ERROR_INVALID_DATA && fk_closes == i && memcmp(&before, &fk_live, sizeof before) == 0 && fk_live.n > 0,
              "a record that cannot be read does not lift an isolation that is in place");
        state_set_dword(REG_WANTED, 0, 1);
        reconcile();
        RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_SET_VALUE, &hk);
        RegSetValueExA(hk, REG_WANTED, 0, REG_SZ, (const BYTE*)"1", 2);
        RegCloseKey(hk);
        e = reconcile();
        CHECK(e == ERROR_INVALID_DATA && fk_live.n == 0 && !fk_open_now, "and does not start one either");
        state_set_dword(REG_WANTED, 0, 1);
    }

    /* no address to keep: isolate anyway, pick the server up later */
    fk_dns_fail = 1;
    state_set_dword(REG_WANTED, 1, 1);
    e = reconcile();
    CHECK(e == 0 && fk_live.n == BASE && base_set_ok() && g_soon, "with the server's name not resolving the PC is still isolated, and the lookup is tried again soon");
    fk_dns_fail = 0; addrs("10.1.2.3", NULL);
    e = reconcile();
    CHECK(e == 0 && c_has_server() && base_set_ok() && !g_soon, "and the server becomes reachable once its name resolves");
    /* the engine is not up: not isolated, and it says so */
    reset_engine();
    fk_fail_open = 1753;
    e = reconcile();
    CHECK(e == 1753 && g_pending && reg(REG_APPLIED) == 0 && reg(REG_ERROR) == 1753, "filters that cannot be put in place are reported, not assumed");
    fk_fail_open = 0;
    state_set_dword(REG_WANTED, 0, 1);
    reconcile();

    /* --- the service: start, stop, restart --- */
    state_set_dword(REG_WANTED, 1, 1);
    isolate_start();
    g_fake_service = 1;
    CHECK(g_owner && wait_for(c_in_place, 3000) && base_set_ok() && c_has_server(), "a service that starts with the record on isolates again by itself");
    isolate_stop();
    CHECK(c_none() && reg(REG_WANTED) == 1 && reg(REG_APPLIED) == 0 && !g_owner,
          "a service that stops takes its filters with it and leaves the record for its next start");

    /* the engine comes up after the service */
    fk_fail_open = 1753;
    isolate_start();
    Sleep(250);
    ok = c_none();
    fk_fail_open = 0;
    CHECK(ok && wait_for(c_in_place, 3000) && base_set_ok(), "it keeps trying until the filter engine is up");

    /* --- another process asks (sheepdog isolate on|off) --- */
    CHECK(ask_service(0) == 0 && c_none() && reg(REG_WANTED) == 0, "asked to release: the service releases and answers");
    CHECK(ask_service(1) == 0 && c_in_place() && base_set_ok() && reg(REG_WANTED) == 1, "asked to isolate: the service isolates and answers");
    fk_fail_open = 5;
    ask_service(0);
    i = ask_service(1);
    CHECK(i == -5 && c_none(), "asked to isolate when the filters cannot be put in place: the answer is that failure (%d)", i);
    fk_fail_open = (int)0x80320009;      /* one of the filter engine's own codes */
    ask_service(0);
    i = ask_service(1);
    CHECK(i < 0 && isolate_error_code(i) == 0x80320009UL && isolate_error_code(-5) == 5 && isolate_error_code(-(int)WAIT_TIMEOUT) == WAIT_TIMEOUT,
          "a failure code of the filter engine comes back negative and readable (0x%08lx)", isolate_error_code(i));
    fk_fail_open = 0;
    ask_service(0);

    /* --- the agent itself is told by the console --- */
    g_legacy_off_calls = 0;
    CHECK(isolate_set(1) == 0 && c_in_place() && base_set_ok() && g_legacy_off_calls == 0, "isolate from the console: in place, and the driver is not involved");
    CHECK(isolate_set(0) == 0 && c_none() && g_legacy_off_calls == 1, "release from the console: gone, and an older driver is told to let go too");
    isolate_stop();

    /* --- someone made the wake-up event first, manual-reset and left signalled --- */
    {
        HANDLE squat = CreateEventA(NULL, TRUE, TRUE, ISO_EVENT_NAME);
        int commits;
        state_set_dword(REG_WANTED, 0, 1);
        isolate_start();
        CHECK(squat != NULL && g_owner && g_changed_evt == NULL, "an event of our name that existed already is not used");
        CHECK(ask_service(1) == 0 && c_in_place() && base_set_ok(), "the service still finds the request by looking at the record");
        commits = fk_commits + fk_closes;
        Sleep(300);
        CHECK(fk_commits + fk_closes == commits, "looking at an unchanged record does not touch the filters");
        CHECK(ask_service(0) == 0 && c_none(), "and the release is found the same way");
        /* stopping while a request arrives: no filter is put in after the stop began */
        EnterCriticalSection(&g_cs); g_stopping = 1; LeaveCriticalSection(&g_cs);
        state_set_dword(REG_WANTED, 1, 1);
        e = reconcile();
        CHECK(e == ERROR_SHUTDOWN_IN_PROGRESS && c_none(), "once stopping has begun no filter is put in");
        isolate_stop();
        CHECK(c_none() && reg(REG_WANTED) == 1, "and the record is kept for the next start");
        state_set_dword(REG_WANTED, 0, 1);
        CloseHandle(squat);
    }

    /* --- no service --- */
    g_fake_service = 0;
    state_set_dword(REG_WANTED, 0, 1);
    i = ask_service(1);
    CHECK(i == -(int)ERROR_SERVICE_NOT_ACTIVE && reg(REG_WANTED) == 0 && c_none(), "isolate with no service running: refused, and nothing is recorded");
    state_set_dword(REG_WANTED, 1, 1);
    CHECK(ask_service(0) == 0 && reg(REG_WANTED) == 0, "release with no service running: the record is cleared, so its next start does not isolate");
    g_fake_service = -5;
    state_set_dword(REG_WANTED, 0, 1);
    CHECK(ask_service(1) == -5 && reg(REG_WANTED) == 0, "when it cannot tell whether the service runs, nothing is recorded");
    /* the service is said to run but does not answer */
    g_fake_service = 1;
    i = ask_service(1);
    CHECK(i == -(int)WAIT_TIMEOUT && reg(REG_WANTED) == 1 && c_none(), "a service that does not answer: reported as such, the request stays recorded");
    state_set_dword(REG_WANTED, 0, 1);
    CHECK(fk_in_tx == 0 && fk_open_now == 0 && fk_live.n == 0, "at the end no session and no filter is left");

    RegDeleteTreeA(SD_REG_HIVE, SD_REG_PATH);
    return FINISH("isolate_test");
}
