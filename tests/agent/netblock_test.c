/* Devices this PC is not to talk with (src/netblock.c), with the Windows Filtering Platform
 * replaced by stand-ins (isolate_fake.h) and the network made up here (who the neighbours are,
 * what this PC needs, what netdev.c saw): this test cannot reach the real filter engine, and it
 * asks the real network nothing - so nothing it does can cut a PC off from anything.
 * What it checks: which devices are refused, that a device's addresses are filtered both ways
 * and followed, that an address stays filtered until another device has it, that what the PC
 * needs is never filtered, whose entry may be taken off by whom, that the contact's list is made
 * to match the server's, what survives a restart, and that the log names no device.
 * Usage: netblock_test <scratch folder>. It writes only into <scratch folder>\netblock-test. */
#define SD_NETBLOCK_HOOKS "isolate_fake.h"
#define SD_NB_ENV   test_env
#define SD_NB_KNOWN test_known
#define SD_NB_PROBE test_probe
#include "../../src/netblock.c"
#include "t.h"

#define U1 "S-1-5-21-1111-2222-3333-1001"
#define U2 "S-1-5-21-1111-2222-3333-1002"
#define PC   "00:11:22:00:00:01"
#define GW   "00:11:22:00:00:fe"
#define DNS  "00:11:22:00:00:53"
#define CAM  "00:11:22:00:00:23"
#define PRN  "00:11:22:00:00:40"
#define NAS  "00:11:22:00:00:60"
#define NEWB "00:11:22:00:00:77"

static char g_root[MAX_PATH], g_file[MAX_PATH], g_log[MAX_PATH];
static int has(const char* hay, const char* needle) { return strstr(hay, needle) != NULL; }
static int starts(const char* s, const char* with) { return strncmp(s, with, strlen(with)) == 0; }
static int exists_file(const char* path) { return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES; }

/* ---- the network, made up ---- */
static NbEnv g_env;
static int g_env_ok = 1;
static int test_env(NbEnv* e) { if (!g_env_ok) return 0; *e = g_env; return 1; }

static void hex6(const char* text, unsigned char* mac) {
    unsigned v[6];
    int i;
    sscanf(text, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]);
    for (i = 0; i < 6; i++) mac[i] = (unsigned char)v[i];
}
static NbAddr A(const char* text) {
    NbAddr a;
    memset(&a, 0, sizeof a);
    if (strchr(text, ':')) { a.family = 6; inet_pton(AF_INET6, text, a.a); }
    else { a.family = 4; inet_pton(AF_INET, text, a.a); }
    return a;
}
static void neigh_drop(const char* ip) {
    NbAddr a = A(ip);
    int i;
    for (i = 0; i < g_env.n_neigh; i++)
        if (addr_same(&g_env.neigh[i].at, &a)) {
            memmove(&g_env.neigh[i], &g_env.neigh[i + 1], (size_t)(g_env.n_neigh - i - 1) * sizeof g_env.neigh[0]);
            g_env.n_neigh--;
            return;
        }
}
static void neigh(const char* ip, const char* mac) {       /* this address is that device's now */
    NbNeigh* n;
    neigh_drop(ip);
    n = &g_env.neigh[g_env.n_neigh++];
    memset(n, 0, sizeof *n);
    n->at = A(ip);
    hex6(mac, n->mac);
    n->ifidx = 7;
}
static void keep(const char* ip) { g_env.keep[g_env.n_keep++] = A(ip); }
static void own(const char* mac) { hex6(mac, g_env.own[g_env.n_own++]); }

typedef struct { unsigned char mac[6]; const char* name; const char* last; int fixed; } Known;
static Known g_known[16];
static int g_nknown;
static void known(const char* mac, const char* name, const char* last, int fixed) {
    Known* k = &g_known[g_nknown++];
    hex6(mac, k->mac); k->name = name; k->last = last; k->fixed = fixed;
}
static int test_known(const unsigned char* mac, char* name, int namesz, NbAddr* last, int* fixed) {
    int i;
    if (name && namesz > 0) name[0] = 0;
    if (last) memset(last, 0, sizeof *last);
    if (fixed) *fixed = 0;
    for (i = 0; i < g_nknown; i++) {
        if (memcmp(g_known[i].mac, mac, 6) != 0) continue;
        if (name && namesz > 0) sd_copy(name, namesz, g_known[i].name);
        if (last && g_known[i].last) *last = A(g_known[i].last);
        if (fixed) *fixed = g_known[i].fixed;
        return 1;
    }
    return 0;
}
static int g_probes;
static NbAddr g_probed[64];
static void test_probe(const NbAddr* a, unsigned long ifidx) { (void)ifidx; g_probed[g_probes++ & 63] = *a; }
static int probed(const char* ip) {
    NbAddr a = A(ip);
    int i, n = 0;
    for (i = 0; i < g_probes && i < 64; i++) if (addr_same(&g_probed[i], &a)) n++;
    return n;
}

/* the usual office: this PC, a router that is also the server of addresses, a name server, a
 * camera with two addresses, a printer, a disk */
static void office(void) {
    memset(&g_env, 0, sizeof g_env);
    g_env_ok = 1;
    own(PC);
    keep("192.168.1.1"); keep("fe80::1"); keep("192.168.1.53");
    neigh("192.168.1.1", GW); neigh("fe80::1", GW);
    neigh("192.168.1.53", DNS);
    neigh("192.168.1.23", CAM); neigh("fe80::23", CAM);
    neigh("192.168.1.40", PRN);
    neigh("192.168.1.60", NAS);
}

/* ---- what the stand-in filter engine holds ---- */
/* 2 = this address is filtered as it should be: one filter for connections to it, one for
 * connections from it, both blocking; 0 = not filtered; anything else = something is wrong */
static int filtered(const char* ip) {
    NbAddr a = A(ip);
    char want[64];
    int i, out = 0, in = 0, odd = 0;
    if (a.family == 4) snprintf(want, sizeof want, "a=0x%02x%02x%02x%02x", a.a[0], a.a[1], a.a[2], a.a[3]);
    else {
        strcpy(want, "a=");
        for (i = 0; i < 16; i++) snprintf(want + 2 + i * 2, 3, "%02x", a.a[i]);
    }
    for (i = 0; i < fk_live.n; i++) {
        const FkFilter* f = &fk_live.f[i];
        if (strcmp(f->desc, want) != 0) continue;
        if (!f->block || f->nconds != 1 || !IsEqualGUID(&f->sub, &NB_SUBLAYER_GUID)) odd++;
        if (IsEqualGUID(&f->layer, a.family == 4 ? &FWPM_LAYER_ALE_AUTH_CONNECT_V4 : &FWPM_LAYER_ALE_AUTH_CONNECT_V6)) out++;
        else if (IsEqualGUID(&f->layer, a.family == 4 ? &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)) in++;
        else odd++;
    }
    if (odd) return -1;
    return out == 1 && in == 1 ? 2 : out + in ? 100 + out * 10 + in : 0;
}
static const char* id_of(const char* sid, const char* mac) {
    static char id[4][17];
    static int i;
    unsigned char m[6];
    char* out = id[i++ & 3];
    hex6(mac, m);
    make_id(sid, m, out);
    return out;
}
static char g_json[SD_NB_JSON_MAX];
static const char* json(const char* viewer) { netblock_json_for(viewer, g_json, sizeof g_json); return g_json; }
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
static void fresh_list(void) {             /* as after a start with no file */
    DeleteFileA(g_file);
    AcquireSRWLockExclusive(&g_nb_apply);
    nb_close_locked();
    ReleaseSRWLockExclusive(&g_nb_apply);
    netblock_begin(g_file);
}

int main(int argc, char** argv) {
    char why[200];
    unsigned char mac[6];
    int i, n;

    if (argc < 2) { printf("usage: netblock_test <scratch folder>\n"); return 2; }
    snprintf(g_root, sizeof g_root, "%s\\netblock-test", argv[1]);
    CreateDirectoryA(g_root, NULL);
    snprintf(g_file, sizeof g_file, "%s\\netblock.tsv", g_root);
    snprintf(g_log, sizeof g_log, "%s\\log.txt", g_root);
    DeleteFileA(g_log);
    sd_log_to(g_log);

    printf("netblock_test\n");
    known(PC, "THIS-PC", "192.168.1.10", 1);
    known(GW, "router", "192.168.1.1", 1);
    known(DNS, "names", "192.168.1.53", 0);
    known(CAM, "IP Camera \"front\"", "192.168.1.23", 0);
    known(PRN, "printer", "192.168.1.40", 0);
    known(NAS, "disk", "192.168.1.60", 0);

    /* ---- a hardware address ---- */
    CHECK(mac_parse("00:11:22:00:00:23", mac) && mac[5] == 0x23 && mac_parse("00-11-22-00-00-23", mac) && mac_parse("001122000023", mac) && mac_parse("00112200002A", mac) && mac[5] == 0x2a,
          "a hardware address is read with colons, with dashes, and as twelve digits");
    CHECK(!mac_parse("", mac) && !mac_parse("00:11:22:00:00", mac) && !mac_parse("00:11:22:00:00:23:45", mac) && !mac_parse("0011220000zz", mac) && !mac_parse("00112200002", mac)
          && !mac_parse("00:11:22:00:00:23 ", mac) && !mac_parse("0:11:22:00:00:23", mac),
          "...and nothing else is: too short, too long, not digits, something after it");
    CHECK(!mac_parse("ff:ff:ff:ff:ff:ff", mac) && !mac_parse("01:00:5e:00:00:fb", mac) && !mac_parse("33:33:00:00:00:01", mac) && !mac_parse("00:00:00:00:00:00", mac),
          "an address that stands for many devices (broadcast, multicast), or for none, is not a device");

    /* ---- what is refused ---- */
    office();
    fresh_list();
    CHECK(netblock_add(U1, "00:11:22:00:00:99", why, sizeof why) != 0 && has(why, "not a device of this network") && fk_opens == 0,
          "a device netdev.c has not seen is refused (%s)", why);
    CHECK(netblock_add(U1, PC, why, sizeof why) != 0 && has(why, "this PC itself"), "this PC's own adapter is refused (%s)", why);
    CHECK(netblock_add(U1, GW, why, sizeof why) != 0 && has(why, "the way out"), "the router is refused (%s)", why);
    CHECK(netblock_add(U1, DNS, why, sizeof why) != 0 && has(why, "the way out"), "the name server is refused (%s)", why);
    known(NEWB, "odd box", "192.168.1.77", 1);
    CHECK(netblock_add(U1, NEWB, why, sizeof why) != 0 && has(why, "the way out"),
          "a device netdev.c calls the router is refused even when the table of neighbours does not show it (%s)", why);
    g_nknown--;
    g_env_ok = 0;
    CHECK(netblock_add(U1, CAM, why, sizeof why) != 0 && has(why, "cannot be read"), "while the network cannot be read, nothing is put on the list (%s)", why);
    g_env_ok = 1;
    CHECK(netblock_add(SD_STOP_ALL, CAM, why, sizeof why) != 0 && netblock_add("nobody", CAM, why, sizeof why) != 0 && netblock_add(U1, "ff:ff:ff:ff:ff:ff", why, sizeof why) != 0
          && netblock_add(U1, "", why, sizeof why) != 0,
          "nobody adds in the contact's name, without being somebody, or something that is not a device");
    CHECK(strcmp(json(U1), "[]") == 0 && fk_opens == 0 && fk_live.n == 0 && !exists_file(g_file), "after all that: nothing on the list, no filter, the filter engine never opened");

    /* ---- a device is put on the list ---- */
    CHECK(netblock_add(U1, CAM, why, sizeof why) == 0 && starts(why, "netblock: on ") && has(why, id_of(U1, CAM)) && has(why, "addrs=2") && !has(why, "err="),
          "a camera is put on the list: both its addresses are found (%s)", why);
    CHECK(filtered("192.168.1.23") == 2 && filtered("fe80::23") == 2 && fk_live.n == 4,
          "each of its addresses has two filters - no connection to it, none from it - and nothing else is filtered (%d filters)", fk_live.n);
    CHECK(filtered("192.168.1.1") == 0 && filtered("192.168.1.53") == 0 && filtered("192.168.1.40") == 0 && filtered("fe80::1") == 0, "the router, the name server and the printer are not filtered");
    CHECK(fk_opens == 1 && fk_live.providers == 1 && fk_live.sublayers == 1 && fk_commits == 1 && fk_aborts == 0, "one session, one transaction");
    CHECK(has(json(U1), id_of(U1, CAM)) && has(g_json, "\"m\":\"00:11:22:00:00:23\"") && has(g_json, "\"w\":0") && has(g_json, "\"x\":0") && has(g_json, "\"192.168.1.23\"") && has(g_json, "\"fe80::23\"")
          && has(g_json, "IP Camera \\\"front\\\""),
          "the one who made the entry sees it as theirs, with its name and what is filtered: %s", g_json);
    CHECK(has(json(U2), "\"w\":2") && !has(g_json, U1), "somebody else at the PC sees it as somebody's of this PC - not whose");
    CHECK(strcmp(json(SD_STOP_ALL), "[]") == 0, "what goes to the management server does not have it: a person's own block stays in the PC");
    CHECK(netblock_add(U1, "00-11-22-00-00-23", why, sizeof why) != 0 && has(why, "already on the list"), "the same device again is refused (%s)", why);
    CHECK(has(slurp(g_file), U1 "\t") && has(slurp(g_file), "\t001122000023\t"), "the list is kept in the file");

    /* two people, one device */
    CHECK(netblock_add(U2, CAM, why, sizeof why) == 0 && fk_live.n == 4 && filtered("192.168.1.23") == 2,
          "another person puts the same device on: an entry of their own, the same four filters (%d)", fk_live.n);
    CHECK(netblock_remove(U2, id_of(U1, CAM), why, sizeof why) != 0 && has(why, "not yours"), "they cannot take the first person's entry off (%s)", why);
    CHECK(netblock_remove(U1, id_of(U1, CAM), why, sizeof why) == 0 && filtered("192.168.1.23") == 2 && filtered("fe80::23") == 2,
          "the first takes theirs off: the device stays filtered, the other person's entry holds");
    CHECK(netblock_remove(U2, id_of(U2, CAM), why, sizeof why) == 0 && starts(why, "netblock: off ") && fk_live.n == 0 && fk_open_now == 0,
          "the last entry comes off: no filter is left, and the session is closed");
    CHECK(netblock_remove(U2, id_of(U2, CAM), why, sizeof why) != 0 && has(why, "not on the list") && netblock_remove(U2, "../../x", why, sizeof why) != 0
          && netblock_remove(U2, "0123456789ABCDEF", why, sizeof why) != 0,
          "what is not on the list, or is no id, is refused");

    /* ---- following a device ---- */
    office();
    fresh_list();
    netblock_add(U1, CAM, why, sizeof why);
    neigh("192.168.1.99", CAM);                     /* the camera took a new address... */
    neigh_drop("192.168.1.23");
    neigh("192.168.1.23", NAS);                     /* ...and the disk has the old one now */
    fk_min_blocks = 999;
    n = fk_commits;
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.99") == 2 && filtered("192.168.1.23") == 0 && filtered("fe80::23") == 2,
          "the camera changed its address: the new one is filtered, the old one - another device's now - is let go");
    CHECK(fk_commits == n + 1 && fk_min_blocks == 4 && fk_opens >= 1 && fk_open_now == 1, "the filters were replaced in one transaction: at no moment was the device unfiltered");
    n = fk_commits;
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_commits == n && fk_begins == fk_commits + fk_aborts, "nothing changed on the network: the filters are left as they are");

    neigh_drop("192.168.1.99"); neigh_drop("fe80::23");        /* the table forgot the camera (this PC no longer asks: it is filtered) */
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.99") == 2 && filtered("fe80::23") == 2,
          "the camera's lines left the table of neighbours: its addresses stay filtered");
    g_probes = 0;
    CHECK(nb_probe_round() == 2 && probed("192.168.1.99") == 1 && probed("fe80::23") == 1 && probed("192.168.1.1") == 0,
          "the network is asked who has each filtered address, and about no other");
    neigh("192.168.1.99", PRN);                     /* the answer: the printer has it now */
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.99") == 0 && filtered("fe80::23") == 2 && fk_live.n == 2,
          "another device answered for one of them: that address is let go, the other stays");
    neigh("192.168.1.150", CAM);
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.150") == 2 && filtered("fe80::23") == 2, "the camera is back at a third address: filtered again");

    /* a restart: the list is read from the file, and the address netdev.c last saw is filtered at once */
    office();
    neigh_drop("192.168.1.23"); neigh_drop("fe80::23");
    AcquireSRWLockExclusive(&g_nb_apply);
    nb_close_locked();
    ReleaseSRWLockExclusive(&g_nb_apply);
    netblock_begin(g_file);
    CHECK(has(json(U1), id_of(U1, CAM)) && has(g_json, "\"a\":[]"), "after a restart the entry is there, with nothing filtered yet");
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.23") == 2 && fk_live.n == 2,
          "...and with the neighbours not known yet, the address netdev.c last saw the camera at is filtered");
    neigh("192.168.1.23", NAS);
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_live.n == 0, "that address turned out to be another device's: let go");
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_live.n == 0, "...and it is not tried a second time");
    neigh("192.168.1.23", CAM);
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.23") == 2, "the camera shows up: filtered");

    /* ---- what this PC needs is never filtered ---- */
    office();
    fresh_list();
    netblock_add(U1, PRN, why, sizeof why);
    CHECK(filtered("192.168.1.40") == 2, "a printer is on the list and filtered");
    keep("192.168.1.40");                           /* the printer's address is a name server now */
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.40") == 0 && fk_live.n == 0 && has(json(U1), "\"x\":1") && has(g_json, "\"a\":[]"),
          "its address became one the PC needs: the filter is taken away, and the entry says so: %s", g_json);
    g_env.n_keep--;
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.40") == 2 && has(json(U1), "\"x\":0"), "...and when it is no longer needed, the printer is filtered again");
    neigh("192.168.1.1", PRN);                      /* the table shows the router's address at the printer's hardware address */
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_live.n == 0 && filtered("192.168.1.1") == 0 && has(json(U1), "\"x\":1"),
          "a device seen at the router's address is left alone altogether - the router's address is never filtered");
    office();
    neigh("192.168.1.41", PRN); keep("192.168.1.41");   /* one of two addresses is needed */
    neigh_drop("192.168.1.40");
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_live.n == 0 && has(json(U1), "\"x\":1"), "one needed address is enough to leave the whole device alone");
    office();
    own(PRN);
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_live.n == 0 && has(json(U1), "\"x\":1"), "an entry that turns out to be one of this PC's own adapters is left alone");
    office();
    g_env_ok = 0;
    CHECK(nb_reconcile() == ERROR_NOT_READY && fk_live.n == 0, "while the network cannot be read, nothing is added");
    g_env_ok = 1;
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.40") == 2, "...and when it can be read again, the printer is filtered");
    g_env_ok = 0;
    CHECK(nb_reconcile() == ERROR_NOT_READY && filtered("192.168.1.40") == 2, "what is in place stays while the network cannot be read");
    g_env_ok = 1;

    /* ---- when Windows' filter engine does not do as asked ---- */
    office();
    fresh_list();
    fk_fail_open = ERROR_ACCESS_DENIED;
    CHECK(netblock_add(U1, CAM, why, sizeof why) == 0 && has(why, "err=0x00000005") && fk_live.n == 0 && fk_open_now == 0 && has(json(U1), id_of(U1, CAM)),
          "the engine cannot be opened: the device is on the list all the same, and the answer says the filter is not in place (%s)", why);
    fk_fail_open = 0;
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.23") == 2 && filtered("fe80::23") == 2, "...the next look puts the filters in place");
    neigh("192.168.1.99", CAM);
    fk_add_counter = 0; fk_fail_add_at = 5;
    n = fk_aborts;
    CHECK(nb_reconcile() != ERROR_SUCCESS && fk_aborts == n + 1 && filtered("192.168.1.23") == 2 && filtered("fe80::23") == 2 && filtered("192.168.1.99") == 0 && fk_live.n == 4,
          "a filter cannot be added while the set is replaced: the transaction is undone and the set that was in place stays whole");
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.99") == 2 && fk_live.n == 6, "...and the next look replaces it");
    fk_fail_commit = 1;
    neigh("192.168.1.98", CAM);
    CHECK(nb_reconcile() != ERROR_SUCCESS && fk_live.n == 6 && filtered("192.168.1.98") == 0 && !fk_in_tx, "the same when the transaction cannot be closed");
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_live.n == 8, "...and again the next look does it");
    fk_live.n = 0;                                  /* the engine was restarted: our filters are gone, our handle is stale */
    n = fk_opens;
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_live.n == 8 && fk_opens == n + 1 && filtered("192.168.1.23") == 2,
          "the filters vanished under us (the engine was restarted): they are put back in a new session");
    fresh_list();
    fk_add_counter = 0; fk_fail_add_at = 2;
    CHECK(netblock_add(U1, CAM, why, sizeof why) == 0 && has(why, "err=") && fk_live.n == 0 && fk_open_now == 0,
          "the very first set fails half-way: nothing of ours is left in the engine (%s)", why);
    CHECK(nb_reconcile() == ERROR_SUCCESS && fk_live.n == 8, "...until the next look");

    /* ---- the contact's list ---- */
    office();
    fresh_list();
    netblock_add(U1, PRN, why, sizeof why);
    CHECK(netblock_sync_org("001122000023 001122000060") == 2 && filtered("192.168.1.23") == 2 && filtered("192.168.1.60") == 2 && filtered("192.168.1.40") == 2,
          "the server names two devices: both are filtered, beside the person's own");
    CHECK(has(json(U1), "\"w\":1") && has(g_json, id_of(SD_STOP_ALL, CAM)) && has(g_json, "disk") && has(g_json, "\"w\":0"),
          "the page shows the contact's entries as the contact's, with the names netdev.c knows: %s", g_json);
    CHECK(netblock_sync_org("001122000060 001122000023") == 0 && netblock_sync_org(" 001122000023  001122000060 ") == 0, "the same list again, in any order: nothing changes");
    CHECK(netblock_remove(U1, id_of(SD_STOP_ALL, CAM), why, sizeof why) != 0 && has(why, "the contact's entry") && netblock_remove(SD_STOP_ALL, id_of(SD_STOP_ALL, CAM), why, sizeof why) != 0,
          "nobody at the PC takes the contact's entry off - only the server's list does (%s)", why);
    CHECK(netblock_sync_org("001122000060") == 1 && filtered("192.168.1.23") == 0 && filtered("fe80::23") == 0 && filtered("192.168.1.60") == 2 && filtered("192.168.1.40") == 2,
          "the server drops one: its filters go, the rest stays");
    CHECK(netblock_sync_org("001122000060 0011220000fe 001122000053 001122000001 0011220000aa") == 4 && filtered("192.168.1.1") == 0 && filtered("fe80::1") == 0 && filtered("192.168.1.53") == 0
          && filtered("192.168.1.60") == 2 && fk_live.n == 4,
          "the server names the router, the name server and this PC: they are kept on the list and not filtered (%d filters)", fk_live.n);
    {
        const char* j = json(SD_STOP_ALL);
        int kept = 0;
        const char* p;
        for (p = j; (p = strstr(p, "\"x\":1")) != NULL; p++) kept++;
        CHECK(kept == 3 && has(j, "\"m\":\"00:11:22:00:00:aa\""), "...the contact's page is told which three are left alone, and sees the device that is not on the network too");
        CHECK(!has(j, "\"w\":0") && !has(j, "\"w\":2") && !has(j, "00:11:22:00:00:40"), "...and nothing of what a person of this PC blocked");
    }
    CHECK(netblock_sync_org("001122000060 zz1122000023 ffffffffffff 0011220000 00112200002300 001122000023x") == 4 && filtered("192.168.1.60") == 2 && !has(json(U1), "\"m\":\"ff"),
          "words that are no device are passed over, and what the list no longer names goes");
    {
        char many[SD_NB_ORG * 13 + 200] = "";
        for (i = 0; i < SD_NB_ORG + 10; i++) snprintf(many + strlen(many), 14, "0011223300%02x ", i);
        netblock_sync_org(many);
        AcquireSRWLockShared(&g_nb_lock);
        n = (g_nb_n - count_own());
        ReleaseSRWLockShared(&g_nb_lock);
        CHECK(n == SD_NB_ORG && has(json(U1), id_of(U1, PRN)), "a list longer than the room for it is cut at %d; the person's entry is still there", SD_NB_ORG);
    }
    CHECK(netblock_sync_org("") > 0 && filtered("192.168.1.40") == 2 && fk_live.n == 2 && !has(json(U1), "\"w\":1"), "an empty list from the server: the contact's entries all go, the person's stays");

    /* the heartbeat's answer, and the contact's command, as the parts' table hands them on */
    sd_modules_heartbeat("{\"ok\":true,\"contact_name\":\"netblock\"}", "", "");
    CHECK(!has(json(U1), "\"w\":1"), "a server that says nothing of it (an older one) changes nothing");
    sd_modules_heartbeat("{\"ok\":true,\"netblock\":\"001122000023\",\"notice\":\"\"}", "", "");
    CHECK(has(json(U1), id_of(SD_STOP_ALL, CAM)) && filtered("192.168.1.23") == 2, "the heartbeat's answer carries the contact's list");
    sd_modules_heartbeat("{\"ok\":true}", "", "");
    CHECK(has(json(U1), id_of(SD_STOP_ALL, CAM)), "...an answer without it leaves the list alone");
    sd_modules_heartbeat("{\"ok\":true,\"netblock\":\"\",\"notice\":\"cut sho", "", "");
    CHECK(has(json(U1), id_of(SD_STOP_ALL, CAM)), "...and so does an answer that was cut short");
    sd_modules_heartbeat("{\"ok\":true,\"netblock\":\"\"}", "", "");
    CHECK(!has(json(U1), "\"w\":1") && filtered("192.168.1.23") == 0, "...and an empty one clears it");
    {
        char detail[200] = "";
        CHECK(sd_modules_command("netblock") == NULL, "the console has no command for this part: the contact's entries come with the heartbeat, a person's are not the contact's to see");
        CHECK(netblock_remove(SD_STOP_ALL, id_of(U1, PRN), detail, sizeof detail) != 0 && has(detail, "not yours") && has(json(U1), id_of(U1, PRN)),
              "the contact does not take a person's entry off (%s)", detail);
        CHECK(netblock_remove(U1, id_of(U1, PRN), detail, sizeof detail) == 0 && starts(detail, "netblock: off ") && strcmp(json(U1), "[]") == 0 && fk_open_now == 0,
              "the person does (%s)", detail);
    }
    {
        const char* what = NULL;
        const SdAskVerb* v = sd_modules_ask("block 001122000023", &what);
        SdAsk a;
        char line[SD_NB_JSON_MAX];
        a.token = NULL; a.sid = U1;
        CHECK(v && v->how == SD_ASK_DO && strcmp(what, "001122000023") == 0, "the page's \"block <address>\" is a request of this part");
        a.what = what;
        CHECK(v && v->run(&a, why, sizeof why) == 0 && filtered("192.168.1.23") == 2, "...and it is done in the name of the one who asked (%s)", why);
        v = sd_modules_ask("blocks", &what);
        a.what = what;
        CHECK(v && v->how == SD_ASK_SAY && v->run(&a, line, sizeof line) > 2 && line[0] == '[' && has(line, "]\n") && has(line, "\"w\":0"), "\"blocks\" answers with the list as that person sees it, one line");
        a.sid = U2;
        CHECK(v && v->run(&a, line, sizeof line) > 2 && has(line, "\"w\":2"), "...and as somebody else's for another person");
        v = sd_modules_ask("unblock 0123456789abcdef", &what);
        CHECK(v && v->how == SD_ASK_DO && strcmp(what, "0123456789abcdef") == 0 && sd_modules_ask("blocks x", &what) == NULL && sd_modules_ask("block", &what) == NULL,
              "\"unblock <id>\" too; a request with too much or too little is nobody's");
    }

    /* ---- the file ---- */
    fresh_list();
    {
        FILE* f = fopen(g_file, "wb");
        fprintf(f, U1 "\t100\t001122000023\tcam\tmore\n");            /* a name with a tab in it: one field too many is still its name */
        fprintf(f, U1 "\t100\t001122000023\tcam again\n");            /* twice */
        fprintf(f, "S-1-1-0\t200\t001122000060\tdisk\n");
        fprintf(f, "not-a-sid\t1\t001122000040\tx\n");
        fprintf(f, U1 "\t1\tffffffffffff\tx\n");
        fprintf(f, U1 "\t1\t00:11:22:00:00:40\tx\n");                 /* not the twelve digits the file is written with */
        fprintf(f, U1 "\t1\n");
        fprintf(f, "\n");
        fclose(f);
    }
    netblock_begin(g_file);
    AcquireSRWLockShared(&g_nb_lock);
    n = g_nb_n;
    ReleaseSRWLockShared(&g_nb_lock);
    CHECK(n == 2 && has(json(U1), id_of(U1, CAM)) && has(g_json, id_of(SD_STOP_ALL, NAS)) && has(g_json, "\"t\":100"),
          "a file somebody wrote into: the lines that are entries are taken (once each), the rest is passed over (%d)", n);
    CHECK(nb_reconcile() == ERROR_SUCCESS && filtered("192.168.1.23") == 2 && filtered("192.168.1.60") == 2 && fk_live.n == 6, "...and they are filtered");
    fresh_list();
    for (i = 0; i < SD_NB_OWN + 3; i++) {
        char m[20];
        snprintf(m, sizeof m, "00:11:22:44:00:%02x", i);
        known(m, "many", NULL, 0);
        n = netblock_add(U1, m, why, sizeof why);
        g_nknown--;
        if (n != 0) break;
    }
    CHECK(i == SD_NB_OWN && has(why, "list is full"), "the people of a PC can put %d devices on the list; then it says it is full (%s)", SD_NB_OWN, why);
    CHECK(netblock_sync_org("001122000023") == 1 && filtered("192.168.1.23") == 2, "...and the contact's entries still have their room");
    CHECK((int)strlen(json(U1)) < SD_NB_JSON_MAX - 1000 && g_json[strlen(g_json) - 1] == ']', "the whole list fits what the page is given (%d bytes)", (int)strlen(g_json));

    /* ---- many addresses ---- */
    office();
    fresh_list();
    for (i = 0; i < SD_NB_ADDRS + 4; i++) {
        char ip[32];
        snprintf(ip, sizeof ip, "192.168.1.%d", 200 + i);
        neigh(ip, CAM);
    }
    CHECK(netblock_add(U1, CAM, why, sizeof why) == 0 && fk_live.n == SD_NB_ADDRS * 2 && has(why, "addrs=6"),
          "a device with more addresses than one entry holds: the first %d are filtered (%s)", SD_NB_ADDRS, why);

    /* ---- the log names no device ---- */
    {
        const char* log = slurp(g_log);
        CHECK(strlen(log) > 200 && has(log, "netblock: ") && !has(log, "192.168.") && !has(log, "fe80") && !has(log, "00:11:22") && !has(log, "001122") && !has(log, "Camera") && !has(log, "S-1-5-21"),
              "the log says that the list changed and how many are on it - no address, no hardware address, no name, nobody's SID");
    }
    fresh_list();
    CHECK(fk_open_now == 0 && fk_live.n == 0 && fk_in_tx == 0, "at the end: no session, no filter");
    return FINISH("netblock_test");
}
