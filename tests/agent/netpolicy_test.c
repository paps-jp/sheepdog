/* What to do about devices nobody has vouched for (src/netpolicy.c, with src/netblock.c under it),
 * with the Windows Filtering Platform replaced by stand-ins (isolate_fake.h) and the network made
 * up here: this test cannot reach the real filter engine and asks the real network nothing.
 * What it checks: which device which rule blocks, that nothing is blocked until somebody chose a
 * rule, that what this PC needs is left alone, that an allowed device gets through and stays so,
 * who decides (the organisation before the person), what an older or a cut answer of the server
 * does, what survives a restart, what the server is told, and that the log names no device.
 * Usage: netpolicy_test <scratch folder>. It writes only into <scratch folder>\netpolicy-test. */
#define SD_NETBLOCK_HOOKS "isolate_fake.h"
#define SD_NB_ENV   test_env
#define SD_NB_KNOWN test_known
#define SD_NB_PROBE test_probe
#define SD_NP_DEVS  test_devs
#include "../../src/netblock.c"
static int test_devs(SdNetDevs* out);
#include "../../src/netpolicy.c"
#include "t.h"

#define U1 "S-1-5-21-1111-2222-3333-1001"
static char g_root[MAX_PATH], g_file[MAX_PATH], g_list[MAX_PATH], g_log[MAX_PATH];
static int has(const char* hay, const char* needle) { return strstr(hay, needle) != NULL; }

/* ---- the network, made up: device number i is 00:11:22:00:00:<i> at 192.168.1.<i> ---- */
enum { PC = 1, GW = 2, DNS = 3, OLDCAM = 10, OLDBLANK = 11, NEWCAM = 20, NEWBLANK = 21, UNASKED = 22, AWAY = 23 };
static NbEnv g_env;
static SdNetDevs g_nd;
static int test_env(NbEnv* e) { *e = g_env; return 1; }
static void test_probe(const NbAddr* a, unsigned long ifidx) { (void)a; (void)ifidx; }
static int test_devs(SdNetDevs* out) { *out = g_nd; return 1; }
static void mac_of(int i, unsigned char* m) { m[0] = 0; m[1] = 0x11; m[2] = 0x22; m[3] = m[4] = 0; m[5] = (unsigned char)i; }
static const char* mac12(int i) { static char t[4][13]; static int at; char* s = t[at++ & 3]; snprintf(s, 13, "0011220000%02x", i); return s; }
static NbAddr at_of(int i) { NbAddr a; memset(&a, 0, sizeof a); a.family = 4; a.a[0] = 192; a.a[1] = 168; a.a[2] = 1; a.a[3] = (unsigned char)i; return a; }
static int test_known(const unsigned char* mac, char* name, int namesz, NbAddr* last, int* fixed) {
    unsigned i;
    if (name && namesz > 0) name[0] = 0;
    if (last) memset(last, 0, sizeof *last);
    if (fixed) *fixed = 0;
    for (i = 0; i < g_nd.n; i++) {
        if (memcmp(g_nd.dev[i].mac, mac, 6) != 0) continue;
        if (name && namesz > 0) sd_copy(name, namesz, g_nd.dev[i].name);
        if (fixed) *fixed = (g_nd.dev[i].flags & (SD_ND_ROUTER | SD_ND_SELF)) != 0;
        return 1;
    }
    return 0;
}
static SdNetDev* dev(int i, int flags, const char* name, int asked) {
    SdNetDev* d = &g_nd.dev[g_nd.n++];
    NbNeigh* nb;
    memset(d, 0, sizeof *d);
    mac_of(i, d->mac);
    d->flags = (unsigned char)flags;
    sd_copy(d->name, sizeof d->name, name);
    d->cover = flags & (SD_ND_ROUTER | SD_ND_SELF) ? 0 : netpolicy_cover((flags & SD_ND_BASE) != 0, name[0] != 0, asked);
    if (flags & SD_ND_HERE) {
        nb = &g_env.neigh[g_env.n_neigh++];
        memset(nb, 0, sizeof *nb);
        nb->at = at_of(i); mac_of(i, nb->mac); nb->ifidx = 7;
    }
    return d;
}
static void office(void) {
    memset(&g_env, 0, sizeof g_env);
    memset(&g_nd, 0, sizeof g_nd);
    g_nd.state = SD_NS_OK;
    mac_of(PC, g_env.own[g_env.n_own++]);
    g_env.keep[g_env.n_keep++] = at_of(GW);
    g_env.keep[g_env.n_keep++] = at_of(DNS);
    dev(PC, SD_ND_SELF | SD_ND_BASE | SD_ND_HERE, "THIS-PC", 1);
    dev(GW, SD_ND_ROUTER | SD_ND_HERE, "", 1);
    dev(DNS, SD_ND_HERE, "", 1);                                /* new and nothing known of it - and this PC needs it */
    dev(OLDCAM, SD_ND_BASE | SD_ND_HERE, "camera", 1);
    dev(OLDBLANK, SD_ND_BASE | SD_ND_HERE, "", 1);
    dev(NEWCAM, SD_ND_HERE, "new camera", 1);
    dev(NEWBLANK, SD_ND_HERE, "", 1);
    dev(UNASKED, SD_ND_HERE, "", 0);
    dev(AWAY, 0, "", 1);
}

static int filtered(int i) {        /* 1 = no connection to it and none from it */
    char want[32];
    int k, n = 0;
    snprintf(want, sizeof want, "a=0xc0a801%02x", i);
    for (k = 0; k < fk_live.n; k++) if (strcmp(fk_live.f[k].desc, want) == 0 && fk_live.f[k].block) n++;
    return n == 2 ? 1 : n ? -1 : 0;
}
/* which of the made-up devices are filtered, as a line of numbers */
static const char* stopped(void) {
    static char out[4][200];
    static int at;
    char* s = out[at++ & 3];
    int i, len = 0;
    s[0] = 0;
    for (i = 1; i < 60; i++) if (filtered(i)) len += snprintf(s + len, (size_t)(200 - len), "%s%d%s", len ? " " : "", i, filtered(i) < 0 ? "?" : "");
    return s;
}
static char g_json[SD_NB_JSON_MAX];
static const char* blocks(const char* viewer) { netblock_json_for(viewer, g_json, sizeof g_json); return g_json; }
static const char* pol(int contact) { static char j[SD_NP_JSON_MAX]; int n = netpolicy_json(contact, j, sizeof j); return n == (int)strlen(j) ? j : "(wrong length)"; }
static char* slurp(const char* path) {
    static char buf[64 * 1024];
    FILE* f = fopen(path, "rb");
    size_t n;
    buf[0] = 0;
    if (!f) return buf;
    n = fread(buf, 1, sizeof buf - 1, f);
    buf[n] = 0;
    fclose(f);
    return buf;
}
static void close_filters(void) { AcquireSRWLockExclusive(&g_nb_apply); nb_close_locked(); ReleaseSRWLockExclusive(&g_nb_apply); }
static void restart(int forget) {
    if (forget) { DeleteFileA(g_file); DeleteFileA(g_list); }
    close_filters();
    netblock_begin(g_list);
    netpolicy_begin(g_file);
}
static int ask(const char* request, char* why, int whysz) {
    const char* what = NULL;
    const SdAskVerb* v = sd_modules_ask(request, &what);
    SdAsk a;
    if (!v) { snprintf(why, whysz, "nobody's request"); return -9; }
    a.token = NULL; a.sid = U1; a.what = what;
    return v->run(&a, why, whysz);
}

int main(int argc, char** argv) {
    char why[4096], beat[400];
    int i, n;

    if (argc < 2) { printf("usage: netpolicy_test <scratch folder>\n"); return 2; }
    snprintf(g_root, sizeof g_root, "%s\\netpolicy-test", argv[1]);
    CreateDirectoryA(g_root, NULL);
    snprintf(g_file, sizeof g_file, "%s\\netpolicy.tsv", g_root);
    snprintf(g_list, sizeof g_list, "%s\\netblock.tsv", g_root);
    snprintf(g_log, sizeof g_log, "%s\\log.txt", g_root);
    DeleteFileA(g_log);
    sd_log_to(g_log);
    printf("netpolicy_test\n");

    /* ---- which rule blocks which device ---- */
    CHECK(netpolicy_cover(1, 1, 1) == 0 && netpolicy_cover(1, 0, 1) == 4 && netpolicy_cover(0, 1, 1) == 2 && netpolicy_cover(0, 0, 1) == 7,
          "a known device from the start: no rule; an unknown one: rule 3; a new known one: rule 2; new and unknown: all three");
    CHECK(netpolicy_cover(1, 0, 0) == 0 && netpolicy_cover(0, 0, 0) == 2, "one whose name has not been asked for yet is not \"unknown\": it is looked at first");

    /* ---- nothing until somebody chose ---- */
    office();
    restart(1);
    netpolicy_apply(NULL);
    CHECK(fk_opens == 0 && strcmp(blocks(U1), "[]") == 0 && strcmp(pol(0), "{\"m\":0,\"w\":0,\"o\":0,\"r\":1,\"a\":[]}") == 0, "at the start: devices are told of, none is blocked, no filter engine is opened");

    /* ---- the person's choice ---- */
    CHECK(ask("policy 1", why, sizeof why) == 0 && strcmp(why, "netpolicy: rule 1") == 0 && strcmp(stopped(), "21") == 0, "rule 1: the new device nothing is known of [%s]", stopped());
    CHECK(has(blocks(U1), "\"w\":3") && has(pol(0), "{\"m\":1,\"w\":0,\"o\":1,"), "...the page is told it is the rule's doing");
    CHECK(ask("policy 2", why, sizeof why) == 0 && strcmp(stopped(), "20 21 22") == 0, "rule 2: every new device, but not the name server [%s]", stopped());
    CHECK(ask("policy 3", why, sizeof why) == 0 && strcmp(stopped(), "11 21") == 0, "rule 3: what nothing is known of, also from before [%s]", stopped());
    CHECK(!has(blocks(U1), "0011220000") && !has(blocks(U1), "00:11:22:00:00:03"), "a device this PC needs is not on the page's list of blocked ones either");
    for (n = 0, i = 0; i < 5; i++) {
        static const char* const BAD[] = { "policy 4", "policy", "policy 11", "policy x", "policy -1" };
        n += ask(BAD[i], why, sizeof why) == 0;
    }
    CHECK(n == 0 && strcmp(stopped(), "11 21") == 0, "a rule there is none of: refused, nothing changes");

    /* ---- the filters keep up with the network ---- */
    CHECK(ask("policy 1", why, sizeof why) == 0 && strcmp(stopped(), "21") == 0, "back to rule 1");
    dev(30, SD_ND_HERE, "", 1);
    netpolicy_apply(NULL);
    CHECK(strcmp(stopped(), "21 30") == 0, "a new unknown device turns up: blocked with the next look [%s]", stopped());
    sd_copy(g_nd.dev[g_nd.n - 1].name, SD_NETDEV_NAMESZ, "printer");
    g_nd.dev[g_nd.n - 1].cover = netpolicy_cover(0, 1, 1);
    netpolicy_apply(NULL);
    CHECK(strcmp(stopped(), "21") == 0, "...something is known of it now: let through again [%s]", stopped());
    n = (int)g_nd.n; g_nd.n = 0; g_nd.state = SD_NS_PUBLIC;
    netpolicy_apply(NULL);
    CHECK(strcmp(stopped(), "21") == 0, "while the network cannot be looked at, what is blocked stays blocked");
    g_nd.n = (unsigned)n; g_nd.state = SD_NS_OK;

    /* ---- allowed ---- */
    CHECK(ask("allow 001122000015", why, sizeof why) == 0 && strcmp(why, "netpolicy: allowed") == 0 && strcmp(stopped(), "") == 0 && fk_open_now == 0, "allow: it gets through (%s)", why);
    CHECK(has(pol(0), "\"a\":[{\"m\":\"00:11:22:00:00:15\",\"n\":\"\",\"w\":0}]"), "...and is on the list of allowed ones");
    netpolicy_apply(NULL);
    CHECK(ask("policy 2", why, sizeof why) == 0 && strcmp(stopped(), "20 22 30") == 0, "...whatever the rule is [%s]", stopped());
    CHECK(ask("allow 0011220000ff", why, sizeof why) != 0 && has(why, "not a device of this network") && ask("allow 001122000002", why, sizeof why) != 0 && ask("allow 00112200", why, sizeof why) != 0 && has(why, "bad request")
          && ask("allow ffffffffffff", why, sizeof why) != 0, "a device nobody has seen, the router, and what is no address cannot be allowed");
    restart(0);
    nb_reconcile();             /* (netblock.c's thread does it at the start) */
    netpolicy_apply(NULL);
    CHECK(strcmp(stopped(), "20 22 30") == 0 && has(pol(0), "00:11:22:00:00:15") && has(pol(0), "\"m\":2"), "after a restart: the same rule, the same devices, the same exception [%s]", stopped());
    restart(0);
    nb_reconcile();
    CHECK(strcmp(stopped(), "20 22 30") == 0, "...and they are blocked before the network has been looked at");
    CHECK(ask("unallow 001122000015", why, sizeof why) == 0 && strcmp(stopped(), "20 21 22 30") == 0 && ask("unallow 001122000015", why, sizeof why) != 0 && has(why, "not on the list"), "no longer allowed: the rule holds for it again [%s]", stopped());

    /* ---- the button "block" and its way back, together with the rule ---- */
    CHECK(ask("allow 00112200000a", why, sizeof why) == 0 && ask("block 00112200000a", why, sizeof why) == 0 && filtered(OLDCAM) == 1 && !has(pol(0), "00:11:22:00:00:0a"),
          "a device that was allowed is blocked by hand: it is not allowed as well");
    CHECK(ask("block 001122000014", why, sizeof why) == 0 && filtered(NEWCAM) == 1, "a device the rule blocks can be blocked by hand too (one filter for each address, not two)");
    {
        char req[40], id[17];
        unsigned char m[6];
        mac_of(NEWCAM, m); make_id(U1, m, id);
        snprintf(req, sizeof req, "unblock %s", id);
        CHECK(ask(req, why, sizeof why) == 0 && filtered(NEWCAM) == 0 && has(pol(0), "00:11:22:00:00:14"), "\"unblock\" means let it through: the rule does not take it again");
        make_id(NB_AUTO, m, id);
        mac_of(NEWBLANK, m); make_id(NB_AUTO, m, id);
        snprintf(req, sizeof req, "unblock %s", id);
        CHECK(ask(req, why, sizeof why) != 0 && filtered(NEWBLANK) == 1, "the rule's entry itself is not taken off: allowing the device does it (%s)", why);
    }
    CHECK(netblock_add(NB_AUTO, "001122000014", why, sizeof why) != 0, "nobody puts an entry on the list in the rule's name");
    CHECK(ask("policy 0", why, sizeof why) == 0 && strcmp(stopped(), "10") == 0, "back to telling only: the rule's go, what a person blocked stays [%s]", stopped());
    CHECK(has(pol(0), "00:11:22:00:00:14"), "...and what was allowed is remembered");

    /* ---- what the organisation says ---- */
    CHECK(strcmp(pol(1), "{\"m\":0,\"w\":0,\"r\":1,\"a\":[]}") == 0, "the person's own choice and list are not told to the server: %s", pol(1));
    office();
    restart(1);
    CHECK(ask("policy 2", why, sizeof why) == 0 && has(blocks(U1), "\"w\":3") && strcmp(blocks(SD_STOP_ALL), "[]") == 0 && !has(pol(1), "\"m\":2"), "...nor what that choice blocks");
    sd_modules_heartbeat("{\"ok\":true,\"netpol\":\"1r\",\"netpass\":\"\"}", "", "");
    CHECK(strcmp(stopped(), "21") == 0 && has(pol(0), "{\"m\":1,\"w\":1,\"o\":2,\"r\":1,"), "the organisation's rule holds instead of the person's [%s]", stopped());
    CHECK(has(blocks(SD_STOP_ALL), "\"w\":3") && has(pol(1), "{\"m\":1,\"w\":1,\"r\":1,"), "...and its page sees what it blocks here");
    CHECK(ask("policy 0", why, sizeof why) != 0 && has(why, "the contact decides") && strcmp(stopped(), "21") == 0, "the person cannot change it (%s)", why);
    CHECK(ask("allow 001122000015", why, sizeof why) == 0 && strcmp(stopped(), "") == 0 && has(pol(1), "00:11:22:00:00:15"), "they can allow a device here, and the organisation's page says so");
    sd_modules_heartbeat("{\"ok\":true,\"netpol\":\"1-\",\"netpass\":\"\"}", "", "");
    CHECK(strcmp(stopped(), "21") == 0 && has(pol(0), "\"r\":0") && ask("allow 001122000015", why, sizeof why) != 0 && has(why, "only the contact"), "unless the organisation does not let them (%s)", why);
    sd_modules_heartbeat("{\"ok\":true,\"netpol\":\"2-\",\"netpass\":\"001122000014 001122000015 zz 001122000014 0011220000151 ffffffffffff\"}", "", "");
    CHECK(strcmp(stopped(), "22") == 0, "the devices the organisation allows get through [%s]", stopped());
    CHECK(has(pol(0), "{\"m\":\"00:11:22:00:00:14\",\"n\":\"\",\"w\":1},{\"m\":\"00:11:22:00:00:15\",\"n\":\"\",\"w\":1}"), "...each once, and what is no address is passed over");
    CHECK(ask("unallow 001122000014", why, sizeof why) != 0, "the person does not take the organisation's off");

    /* ---- answers that say nothing ---- */
    {
        static const char* const NOTHING[] = { "{\"ok\":true}", "{\"ok\":true,\"netpol\":\"\"}", "{\"ok\":true,\"netpass\":\"\"}", "{\"ok\":true,\"netpol\":\"\",\"netpass\":\"0011",
                                               "{\"ok\":true,\"netpol\":\"7r\",\"netpass\":\"\"}", "{\"ok\":true,\"netpol\":\"1\",\"netpass\":\"\"}", "{\"ok\":true,\"netpol\":\"1rr\",\"netpass\":\"\"}", "" };
        for (n = 0, i = 0; i < (int)(sizeof NOTHING / sizeof NOTHING[0]); i++) { sd_modules_heartbeat(NOTHING[i], "", ""); n += strcmp(stopped(), "22") != 0; }
        CHECK(n == 0, "an older server, an answer cut short, a rule of a later server: what holds stays");
    }
    restart(0);
    nb_reconcile();             /* (netblock.c's thread does it at the start) */
    netpolicy_apply(NULL);
    CHECK(strcmp(stopped(), "22") == 0 && has(pol(0), "{\"m\":2,\"w\":1,\"o\":2,\"r\":0,"), "after a restart, without the server: the organisation's rule still holds [%s]", stopped());
    sd_modules_heartbeat("{\"ok\":true,\"netpol\":\"0r\",\"netpass\":\"\"}", "", "");
    CHECK(strcmp(stopped(), "") == 0 && has(pol(0), "{\"m\":0,\"w\":1,\"o\":2,"), "the organisation says \"tell only\": nothing is blocked, although the person had chosen a rule");
    sd_modules_heartbeat("{\"ok\":true,\"netpol\":\"\",\"netpass\":\"\"}", "", "");
    CHECK(strcmp(stopped(), "20 22") == 0 && has(pol(0), "{\"m\":2,\"w\":0,\"o\":2,\"r\":1,"), "it leaves it to the PC again: the person's choice (and what they allowed) comes back [%s]", stopped());

    /* ---- room ---- */
    office();
    restart(1);
    for (i = 0; i < 150; i++) dev(60 + i, SD_ND_HERE, "", 1);
    CHECK(ask("policy 1", why, sizeof why) == 0 && filtered(NEWBLANK) == 1 && filtered(60) == 1 && fk_live.n == (SD_NB_AUTO - 2) * 2, "more unknown devices than there is room for: the first %d are blocked (one of them is away, one this PC needs)", SD_NB_AUTO);
    CHECK(ask("block 00112200000a", why, sizeof why) == 0 && filtered(OLDCAM) == 1, "...and there is still room for what a person blocks");
    CHECK((int)strlen(blocks(U1)) < SD_NB_JSON_MAX - 1000 && g_json[strlen(g_json) - 1] == ']', "...and the list fits what the page is given (%d bytes)", (int)strlen(g_json));
    for (i = 0; i < SD_NP_OWN + 2; i++) { snprintf(beat, sizeof beat, "allow %s", mac12(60 + i)); if (ask(beat, why, sizeof why) != 0) break; }
    CHECK(i == SD_NP_OWN && has(why, "list is full") && pol(0)[strlen(pol(0)) - 1] == '}', "a person can allow %d devices; then it says it is full (%s)", SD_NP_OWN, why);

    /* ---- a file somebody wrote into ---- */
    {
        FILE* f = fopen(g_file, "wb");
        fputs("garbage\nP\town\t9\nP\tsomebody\t1\nA\town\tzz1122000015\t1\tx\nA\town\t001122000015\t5\tna\x01me \"q\"\r\nA\town\t001122000015\t5\ttwice\nA\torg\tffffffffffff\nP\torg\t3\t0\nA\torg\t00112200000b\n", f);
        fclose(f);
        netpolicy_begin(g_file);
        CHECK(has(pol(0), "{\"m\":3,\"w\":1,\"o\":0,\"r\":0,\"a\":[{\"m\":\"00:11:22:00:00:0b\"") && has(pol(0), "na me \\\"q\\\"") && !has(pol(0), "twice") && !has(pol(0), "ff:ff"),
              "lines that are none of ours are passed over, the rest counts: %s", pol(0));
    }
    {
        const char* log = slurp(g_log);
        CHECK(has(log, "netpolicy: ") && !has(log, "192.168.") && !has(log, "001122") && !has(log, "00:11:22") && !has(log, "camera") && !has(log, "S-1-5-21"),
              "the log says which rule and how many - no address, no name, nobody's SID");
    }
    restart(1);
    CHECK(fk_open_now == 0 && fk_live.n == 0, "at the end: no session, no filter");
    return FINISH("netpolicy_test");
}
