/* The devices on the PC's network (src/netdev.c): which device counts as known, what is on
 * record after a restart, what a line of the record that is not ours does, how a maker is found,
 * that a new device reaches the rules as a detection - and, against the network this machine is
 * really on, one whole look (meant for the test VM: its network is the VM and its host).
 * Usage: netdev_test <scratch folder> <rules file>. It writes only into the scratch folder and
 * into a block of memory of its own (not the product's). */
#define SD_NETDEV_NAME "Local\\sheepdog-netdev-test"
#define SD_NETDEV_ANY_NETWORK 1     /* the test VM's network is a "public" one to Windows; the product never looks at such a one */
#include "../../src/netdev.c"
#include "t.h"

static const unsigned char GW1[6] = { 0x00, 0xa0, 0xde, 0x11, 0x22, 0x33 }, GW2[6] = { 0x00, 0xa0, 0xde, 0x44, 0x55, 0x66 };
static const unsigned char CAM[6] = { 0x34, 0x76, 0xc5, 0x01, 0x02, 0x03 }, NAS[6] = { 0x00, 0xa0, 0xb0, 0x0a, 0x0b, 0x0c };
static const unsigned char PHONE[6] = { 0x9a, 0x10, 0x20, 0x30, 0x40, 0x50 };   /* made up by the device: bit 2 of the first byte */

static unsigned int ip4(int a, int b, int c, int d) { unsigned int v; unsigned char* o = (unsigned char*)&v; o[0] = (unsigned char)a; o[1] = (unsigned char)b; o[2] = (unsigned char)c; o[3] = (unsigned char)d; return v; }

static NdSet new_set(void) { NdSet s; memset(&s, 0, sizeof s); s.dev = (NdKnown*)calloc(SD_ND_KNOWN, sizeof(NdKnown)); return s; }

/* a table of makers as tools/oui_build.py writes it */
static unsigned make_oui(unsigned char* out) {
    static const char names[] = "YAMAHA CORPORATION\0I-O DATA DEVICE,INC.\0Bad\x01Name \xe6\x97\xa5\xe6\x9c\xac\0";
    static const unsigned char rows[3][6] = { { 0x00, 0xa0, 0xb0, 19, 0, 0 }, { 0x00, 0xa0, 0xde, 0, 0, 0 }, { 0x34, 0x76, 0xc5, 40, 0, 0 } };
    unsigned n = (unsigned)sizeof names - 1;
    memcpy(out, "SDOUI1\0\0", 8);
    out[8] = 3; out[9] = out[10] = out[11] = 0;
    out[12] = (unsigned char)n; out[13] = out[14] = out[15] = 0;
    memcpy(out + 16, rows, 18);
    memcpy(out + 34, names, n);
    return 34 + n;
}

static int file_has(const char* path, const char* text) {
    FILE* f = fopen(path, "rb");
    static char buf[256 * 1024];
    size_t n;
    if (!f) return 0;
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    return strstr(buf, text) != NULL;
}

int main(int argc, char** argv) {
    const long long T = 1800000000LL;
    const char* scratch = argc > 1 ? argv[1] : ".";
    const char* rules = argc > 2 ? argv[2] : "rules\\sheepdog.rules";
    char file[MAX_PATH], text[256];
    unsigned char oui[256], m[6];
    unsigned int a, b, len;
    NdSet s, r;
    NdNet* net;
    NdKnown* k;
    int created, fresh, i;
    WSADATA wsa;

    printf("netdev_test\n");
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* --- addresses as text --- */
    mac_hex(CAM, text, 1);      CHECK(strcmp(text, "34:76:c5:01:02:03") == 0, "a hardware address, as people write it");
    mac_hex(CAM, text, 0);      CHECK(hex_mac(text, m) && memcmp(m, CAM, 6) == 0, "...and as the record keeps it, read back");
    CHECK(!hex_mac("3476c501020", m) && !hex_mac("3476c5010203x", m) && !hex_mac("3476c50102zz", m), "what is not twelve hex digits is no address");
    a = ip4(192, 168, 200, 21); ip_text(a, text, sizeof text);
    CHECK(strcmp(text, "192.168.200.21") == 0 && text_ip(text, &b) && a == b, "an IP address there and back");
    CHECK(!text_ip("192.168.200", &b) && !text_ip("192.168.200.256", &b) && !text_ip("1.2.3.4x", &b) && !text_ip("", &b), "...and what is none");
    CHECK(mac_ok(CAM) && !mac_ok((const unsigned char*)"\0\0\0\0\0\0") && !mac_ok((const unsigned char*)"\xff\xff\xff\xff\xff\xff")
          && !mac_ok((const unsigned char*)"\x01\x00\x5e\x00\x00\xfb"), "only an address one device can have counts (not empty, not everybody's, not a group's)");

    /* --- which addresses are asked --- */
    nd_range(ip4(192, 168, 200, 57), 24, &a, &b);   CHECK(a == 0xC0A8C801u && b == 0xC0A8C8FEu, "a /24: .1 to .254");
    nd_range(ip4(10, 1, 6, 9), 22, &a, &b);         CHECK(a == 0x0A010401u && b == 0x0A0107FEu, "a /22: all 1022");
    nd_range(ip4(10, 1, 6, 9), 8, &a, &b);          CHECK(a == 0x0A010601u && b == 0x0A0106FEu, "a network of millions: only the 254 around the PC");

    /* --- text from outside --- */
    nd_name_clean("CAFE\tHDD\r\n\x7f.", text, sizeof text);         CHECK(strcmp(text, "CAFE HDD") == 0, "a name keeps no tab and no line end (a tab becomes a space), no dot at its end: [%s]", text);
    nd_name_clean("\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e", text, 6);  CHECK(strcmp(text, "\xe6\x97\xa5") == 0, "a long one is cut between characters");
    nd_name_clean("a\xff\xfe" "b", text, sizeof text);              CHECK(strcmp(text, "ab") == 0, "bytes that are not text are left out");
    strcpy(text, "  in place \x01 ");                               nd_name_clean(text, text, sizeof text);
    CHECK(strcmp(text, "in place") == 0, "...also when it is cleaned where it stands");

    /* --- what is known, what is new --- */
    s = new_set();
    net = nd_net(&s, GW1, T, &created);
    CHECK(net && created && s.nnet == 1 && net->since == T, "a network looked at for the first time is put on record");
    k = nd_note(&s, net, CAM, ip4(192, 168, 200, 21), T + 10, 1, &fresh);
    CHECK(k && !fresh && k->base && k->told && k->first == T + 10 && k->here, "a device that is there while the network is learned belongs there: nothing to tell");
    k = nd_note(&s, net, NAS, ip4(192, 168, 200, 19), T + 4000, 0, &fresh);
    CHECK(k && fresh && !k->base && !k->told && s.ndev == 2, "a device that turns up later is a new one, to be told of");
    k = nd_note(&s, net, NAS, ip4(192, 168, 200, 77), T + 5000, 0, &fresh);
    CHECK(k && !fresh && s.ndev == 2 && k->first == T + 4000 && k->last == T + 5000 && k->ip == ip4(192, 168, 200, 77),
          "the same device with another IP address (the router gave it a new one) is the same device");
    k = nd_note(&s, net, PHONE, ip4(192, 168, 200, 30), T + 5000, 0, &fresh);
    CHECK(k && fresh, "a phone with an address it made up is a device like any other");
    CHECK(!nd_note(&s, net, (const unsigned char*)"\xff\xff\xff\xff\xff\xff", ip4(192, 168, 200, 255), T + 5000, 0, &fresh) && !fresh && s.ndev == 3,
          "the address of everybody is no device");
    net = nd_net(&s, GW2, T + 6000, &created);
    k = nd_note(&s, net, CAM, ip4(10, 0, 0, 5), T + 6000, 1, &fresh);
    CHECK(created && k && s.ndev == 4 && k->first == T + 6000, "the same device on another network is on that network's record, apart");
    net = nd_net(&s, GW1, T + 7000, &created);
    CHECK(!created && net->since == T && net->last == T + 7000, "a network that is on record stays the one it was");

    /* --- the record, written and read --- */
    snprintf(file, sizeof file, "%s\\netdev-test.tsv", scratch);
    DeleteFileA(file);
    nd_find(&s, GW1, NAS)->told = 1;
    sd_copy(nd_find(&s, GW1, NAS)->name, SD_NETDEV_NAMESZ, "NAS-BOX");
    CHECK(nd_save(file, &s) && !s.dirty, "the record is written");
    r = new_set();
    CHECK(nd_load(file, &r) && r.nnet == 2 && r.ndev == 4, "...and read: %d networks, %d devices", r.nnet, r.ndev);
    k = nd_find(&r, GW1, NAS);
    CHECK(k && k->first == T + 4000 && k->last == T + 5000 && k->told && !k->base && strcmp(k->name, "NAS-BOX") == 0 && k->ip == ip4(192, 168, 200, 77) && !k->here,
          "a device comes back as it was (first seen, told of, its name); whether it is here now is not kept");
    k = nd_find(&r, GW1, PHONE);
    CHECK(k && !k->told, "one not told of yet is still to be told of after a restart");
    /* what the rules about unknown devices go by */
    CHECK(nd_find(&r, GW1, NAS)->ident && !k->ident && nd_cover(k) == 2, "a device with a name is known; one whose name has not been asked for is not called unknown yet");
    k->asked = T + 5100;
    CHECK(nd_cover(k) == 7, "...asked, and nothing is known of it: every rule is about it");
    k->ident = 1; r.dirty = 1;
    CHECK(nd_save(file, &r), "it said once what it is");
    free(r.dev); r = new_set();
    CHECK(nd_load(file, &r) && (k = nd_find(&r, GW1, PHONE)) != NULL && k->ident && !k->name[0] && nd_cover(k) == 2, "...that is on record: silent after a restart, it is still a known one");
    {   /* lines that are not ours */
        FILE* f = fopen(file, "ab");
        fputs("garbage\n", f);
        fputs("D\t00a0de112233\tzz76c5010203\t192.168.200.9\t5\t5\t0\t0\t0\tx\n", f);
        fputs("D\t00a0de112233\t3476c5010299\t192.168.200.999\t5\t5\t0\t0\t0\tx\n", f);
        fputs("D\t00a0de999999\t3476c5010204\t192.168.200.9\t5\t5\t0\t0\t0\torphan\n", f);
        fputs("D\t00a0de112233\t3476c5010203\t192.168.200.9\t5\t5\t0\t0\t0\ttwice\n", f);
        fputs("D\t00a0de112233\t3476c5010205\t192.168.200.9\t5\t5\t0\t0\t0\tname\twith\ttabs\n", f);
        fputs("D\t00a0de112233\t3476c5010206\t192.168.200.6\t5\t5\t0\t0\t1\t", f);
        for (i = 0; i < 400; i++) fputc('A', f);
        fputs("\nD\t00a0de112233\t3476c5010207\t192.168.200.7\t9\t9\t0\t1\t1\tlast one\n", f);
        fclose(f);
    }
    free(r.dev); r = new_set();
    nd_load(file, &r);
    CHECK(r.nnet == 2 && r.ndev == 6 && nd_find(&r, GW1, CAM) && nd_find(&r, GW1, CAM)->first == T + 10,
          "lines that are no record (a broken address, a network not on record, a device twice, too many parts) are left out, the rest counts: %d devices", r.ndev);
    m[0] = 0x34; m[1] = 0x76; m[2] = 0xc5; m[3] = 1; m[4] = 2; m[5] = 6;
    k = nd_find(&r, GW1, m);
    CHECK(k == NULL || strlen(k->name) < SD_NETDEV_NAMESZ, "a name longer than a line holds never runs over");
    m[5] = 7; k = nd_find(&r, GW1, m);
    CHECK(k && strcmp(k->name, "last one") == 0 && k->base && k->ident, "...and the line after the long one is read (a line as written before 1.0.2.30)");

    /* --- room --- */
    for (i = 0; i < SD_ND_NETS + 2; i++) {
        unsigned char g[6] = { 0x02, 0, 0, 0, 0, 0 };
        g[5] = (unsigned char)i;
        net = nd_net(&r, g, T + 9000 + i, &created);
        m[0] = 0x00; m[1] = 0x11; m[2] = 0x22; m[3] = 0; m[4] = 0; m[5] = (unsigned char)i;
        nd_note(&r, net, m, ip4(10, 0, 0, 2), T + 9000 + i, 1, NULL);
    }
    CHECK(r.nnet == SD_ND_NETS && !nd_find(&r, GW1, CAM) && !nd_find(&r, GW2, CAM),
          "more networks than the record holds: the ones not seen for the longest go, with their devices");
    for (i = 0; i < r.ndev; i++) r.dev[i].here = 0;
    net = nd_net(&r, GW1, T + 20000, &created);
    for (i = 0; i < SD_ND_KNOWN + 5; i++) {
        m[0] = 0x00; m[1] = 0x50; m[2] = 0x56; m[3] = (unsigned char)(i >> 8); m[4] = (unsigned char)i; m[5] = 1;
        if (!nd_note(&r, net, m, ip4(10, 9, i >> 8, i & 255), T + 20000 + i, 0, &fresh)) break;
        if (i >= 5) r.dev[r.ndev - 1].here = 0;
    }
    CHECK(i == SD_ND_KNOWN + 5 && r.ndev == SD_ND_KNOWN, "more devices than the record holds: the ones not seen for the longest make room");
    free(r.dev);

    /* --- who made it --- */
    len = make_oui(oui);
    CHECK(sd_oui_lookup(oui, len, NAS, text, sizeof text) && strcmp(text, "I-O DATA DEVICE,INC") == 0, "a maker is found by the first three bytes: [%s]", text);
    CHECK(sd_oui_lookup(oui, len, GW1, text, sizeof text) && strcmp(text, "YAMAHA CORPORATION") == 0, "...the first of the table too");
    CHECK(sd_oui_lookup(oui, len, CAM, text, sizeof text) && strcmp(text, "Bad Name \xe6\x97\xa5\xe6\x9c\xac") == 0, "a name in the table is cleaned like any text from outside: [%s]", text);
    CHECK(!sd_oui_lookup(oui, len, PHONE, text, sizeof text) && text[0] == 0, "an address a device made up names no maker");
    m[0] = 0x00; m[1] = 0x00; m[2] = 0x01;
    CHECK(!sd_oui_lookup(oui, len, m, text, sizeof text) && text[0] == 0, "an address nobody in the table has");
    CHECK(!sd_oui_lookup(oui, len - 1, NAS, text, sizeof text) && !sd_oui_lookup(NULL, 0, NAS, text, sizeof text) && !sd_oui_lookup(oui, 10, NAS, text, sizeof text),
          "a table that is cut short, or not there, answers nothing");
    oui[8] = 200;
    CHECK(!sd_oui_lookup(oui, len, NAS, text, sizeof text), "...nor one that claims more rows than it has");
    oui[8] = 3; oui[16 + 3] = 250;
    CHECK(!sd_oui_lookup(oui, len, NAS, text, sizeof text), "...nor a row that points outside the names");

    /* --- what a device says of itself (as Windows passes it on) --- */
    {
        static NdSaid tab[4];
        NdSet q = new_set();
        NdNet* qn = nd_net(&q, GW1, T, &created);
        unsigned int cam = ip4(192, 168, 200, 23), nas_ip = ip4(192, 168, 200, 19), pc = ip4(192, 168, 200, 40);
        char u[SD_NETDEV_URLSZ];
        int tn = 0;
        CHECK(nd_url_ok("http://192.168.200.23/index.htm", cam, u, sizeof u) && strcmp(u, "http://192.168.200.23/index.htm") == 0
              && nd_url_ok("https://192.168.200.23", cam, u, sizeof u) && nd_url_ok("http://192.168.200.23:8080/a?b=c&d=%20e#f", cam, u, sizeof u)
              && nd_url_ok("http://192.168.200.23:65535", cam, u, sizeof u), "a page on the device's own address is a page to show");
        CHECK(!nd_url_ok("http://192.168.200.230/", cam, u, sizeof u) && u[0] == 0 && !nd_url_ok("http://192.168.200.2/", cam, u, sizeof u)
              && !nd_url_ok("http://192.168.200.23.evil.example/", cam, u, sizeof u) && !nd_url_ok("http://192.168.200.23@evil.example/", cam, u, sizeof u)
              && !nd_url_ok("http://evil.example/192.168.200.23", cam, u, sizeof u) && !nd_url_ok("http://www.microsoft.com", cam, u, sizeof u),
              "an address that is not the device's own is none (a device can name any address it likes)");
        CHECK(!nd_url_ok("javascript:alert(1)", cam, u, sizeof u) && !nd_url_ok("file://192.168.200.23/c$", cam, u, sizeof u) && !nd_url_ok("HTTP://192.168.200.23/", cam, u, sizeof u)
              && !nd_url_ok("//192.168.200.23/", cam, u, sizeof u) && !nd_url_ok("", cam, u, sizeof u) && !nd_url_ok(NULL, cam, u, sizeof u),
              "...nor anything that is not http or https");
        CHECK(!nd_url_ok("http://192.168.200.23/a b", cam, u, sizeof u) && !nd_url_ok("http://192.168.200.23/\"><script>", cam, u, sizeof u) && !nd_url_ok("http://192.168.200.23/a\nb", cam, u, sizeof u)
              && !nd_url_ok("http://192.168.200.23/\xe6\x97\xa5", cam, u, sizeof u) && !nd_url_ok("http://192.168.200.23:/", cam, u, sizeof u) && !nd_url_ok("http://192.168.200.23:123456/", cam, u, sizeof u)
              && !nd_url_ok("http://192.168.200.23:80x/", cam, u, sizeof u) && !nd_url_ok("http://192.168.200.23/a'b", cam, u, sizeof u),
              "...nor one with a blank, a quote, a bracket, or a port that is none");
        {
            char big[SD_NETDEV_URLSZ + 40];
            strcpy(big, "http://192.168.200.23/");
            memset(big + strlen(big), 'a', SD_NETDEV_URLSZ);
            big[22 + SD_NETDEV_URLSZ] = 0;
            CHECK(!nd_url_ok(big, cam, u, sizeof u) && !nd_url_ok("http://192.168.200.23/index.htm", cam, u, 10) && u[0] == 0, "one that does not fit is left out, never cut");
        }
        nd_said_add(tab, &tn, 4, cam, "P-example (192.168.200.23)", "Cameras", "CAM-0110W", "http://192.168.200.23/index.htm");
        nd_said_add(tab, &tn, 4, nas_ip, "Twonky NMC Queue Handler [Nas-Box]", "Other", "Twonky NMC Queue Handler", "");
        nd_said_add(tab, &tn, 4, nas_ip, "LAN DISK (Nas-Box)", "Storage.Network", "NAS-TA4", "http://192.168.200.19:10002/01234567-89ab/dev/");
        nd_said_add(tab, &tn, 4, nas_ip, "Nas-Box [NAS-TA]", "MediaDevices", "NAS-TA", "http://192.168.200.19/");
        nd_said_add(tab, &tn, 4, pc, "Microsoft Publication Service Device Host", "Computers", "Microsoft Publication Service", "http://www.microsoft.com");
        nd_said_add(tab, &tn, 4, ip4(192, 168, 200, 50), "x\ty\n", "Printers\x01", "<b>", "http://192.168.200.50/\"");
        nd_said_add(tab, &tn, 4, ip4(192, 168, 200, 51), "one too many", "Cameras", "", "");
        nd_said_add(tab, &tn, 4, 0, "no address", "Cameras", "", "");
        CHECK(tn == 4 && tab[0].ip == cam && strcmp(tab[0].kind, "Cameras") == 0 && strcmp(tab[0].model, "CAM-0110W") == 0 && strcmp(tab[0].url, "http://192.168.200.23/index.htm") == 0,
              "what a camera says: its kind, its model, its page");
        CHECK(tab[1].ip == nas_ip && strcmp(tab[1].kind, "MediaDevices") == 0 && strcmp(tab[1].url, "http://192.168.200.19/") == 0 && strcmp(tab[1].name, "Nas-Box [NAS-TA]") == 0,
              "a device that says three things: the fullest stays, of two as full the one with the shorter page: [%s] [%s]", tab[1].kind, tab[1].url);
        CHECK(tab[2].ip == pc && strcmp(tab[2].kind, "Computers") == 0 && tab[2].url[0] == 0, "a page somewhere else is not taken");
        CHECK(strcmp(tab[3].name, "x y") == 0 && strcmp(tab[3].kind, "Printers") == 0 && strcmp(tab[3].model, "<b>") == 0 && tab[3].url[0] == 0,
              "texts are cleaned (the page shows them as text), a page with a quote in it is none; more than the table holds is left out");
        nd_note(&q, qn, CAM, cam, T, 1, NULL);
        nd_note(&q, qn, NAS, nas_ip, T, 1, NULL);
        nd_note(&q, qn, PHONE, pc, T, 1, NULL);
        sd_copy(nd_find(&q, GW1, PHONE)->name, SD_NETDEV_NAMESZ, "PC-TANAKA");
        m[0] = 0x00; m[1] = 0x11; m[2] = 0x32; m[3] = 1; m[4] = 2; m[5] = 3;
        k = nd_note(&q, qn, m, ip4(192, 168, 200, 60), T, 1, NULL);
        strcpy(k->kind, "Cameras"); strcpy(k->url, "http://192.168.200.60/");
        q.dirty = 0;
        CHECK(nd_said_apply(&q, qn, tab, tn, 0) == 3, "what was heard is put to the devices that are here: three of four say something");
        k = nd_find(&q, GW1, CAM);
        CHECK(strcmp(k->kind, "Cameras") == 0 && strcmp(k->model, "CAM-0110W") == 0 && strcmp(k->url, "http://192.168.200.23/index.htm") == 0
              && strcmp(k->name, "P-example (192.168.200.23)") == 0 && q.dirty, "the camera: also the name its owner gave it");
        k = nd_find(&q, GW1, PHONE);
        CHECK(strcmp(k->kind, "Computers") == 0 && strcmp(k->name, "PC-TANAKA") == 0, "a PC keeps the name the network knows it by");
        k = nd_find(&q, GW1, m);
        CHECK(strcmp(k->kind, "Cameras") == 0, "while Windows has not finished, one it did not name keeps what it said before");
        nd_said_apply(&q, qn, tab, tn, 1);
        CHECK(k->kind[0] == 0 && k->url[0] == 0, "...and when Windows has finished, it says nothing any more");
        nd_find(&q, GW1, CAM)->here = 0;
        strcpy(nd_find(&q, GW1, CAM)->model, "old");
        nd_said_apply(&q, qn, tab, tn, 1);
        CHECK(strcmp(nd_find(&q, GW1, CAM)->model, "old") == 0, "a device that is not here is left as it was");
        free(q.dev);
    }

    /* --- a new device reaches the rules --- */
    {
        static SdRuleSet rs;
        SdSink sink;
        SdEngine eng;
        SdEvent* other = (SdEvent*)calloc(1, sizeof(SdEvent));
        char alerts[MAX_PATH];
        snprintf(alerts, sizeof alerts, "%s\\netdev-alerts.jsonl", scratch);
        DeleteFileA(alerts);
        CHECK(rules_load(rules, &rs) > 0, "the rules load (%d)", rs.rule_count);
        CHECK(sink_open(&sink, alerts, 0) == 0, "the alert file opens");
        eng.rs = &rs; eng.sink = &sink; eng.seen = 0; eng.hits = 0;
        k = nd_find(&s, GW1, NAS);
        strcpy(k->kind, "Storage.Network"); strcpy(k->model, "NAS-TA4"); strcpy(k->url, "http://192.168.200.77/");
        CHECK(nd_tell(k, ip4(192, 168, 200, 1)) && g_new_at > 0 && strstr(g_new_text, "192.168.200.77") && strstr(g_new_text, "NAS-BOX") && strstr(g_new_text, "00:a0:b0:0a:0b:0c"),
              "the new device is handed over, and said in one line: [%s]", g_new_text);
        CHECK(eng.hits == 0, "nothing is judged on the finder's thread");
        sd_copy(other->category, sizeof other->category, "process_creation");
        engine_on_event(other, &eng);
        sink_close(&sink);
        CHECK(eng.hits == 1 && eng.seen == 2, "the sensor's next event brings it along: one rule matched");
        CHECK(file_has(alerts, "\"rule_id\":\"net_new_device\"") && file_has(alerts, "\"category\":\"network_device\"") && file_has(alerts, "\"IpAddress\":\"192.168.200.77\"")
              && file_has(alerts, "\"MacAddress\":\"00:a0:b0:0a:0b:0c\"") && file_has(alerts, "\"DeviceName\":\"NAS-BOX\"") && file_has(alerts, "\"MadeUpAddress\":\"no\"")
              && file_has(alerts, "\"DeviceKind\":\"Storage.Network\"") && file_has(alerts, "\"Model\":\"NAS-TA4\"") && file_has(alerts, "\"PageUrl\":\"http://192.168.200.77/\""),
              "the detection says which device: its addresses, its name, what it says it is, and its page");
        for (i = 0; i < SD_INJECT_MAX + 3; i++) if (!nd_tell(k, ip4(192, 168, 200, 1))) break;
        CHECK(i == SD_INJECT_MAX, "while the rules are not listening, only so many wait (%d); the rest is told at a later look", i);
        sink_open(&sink, alerts, 0);
        engine_on_event(other, &eng);
        sink_close(&sink);
        CHECK(engine_waiting() == 0 && eng.hits == 1 + SD_INJECT_MAX, "...and all that waited are judged");
        free(other);
    }
    free(s.dev);

    /* --- one whole look at the network this machine is on --- */
    {
        NdIf f;
        static SdNetDevs out;
        SdNetDevs* none = NULL;
        (void)none;
        g_new_at = 0; g_new_text[0] = 0;
        g_set = new_set();
        snprintf(g_path, sizeof g_path, "%s\\netdev-look.tsv", scratch);
        DeleteFileA(g_path);
        CHECK(!netdev_read(&out), "before a monitoring process made it, there is no list");
        g_block = (SdNetDevs*)sd_shared_make(SD_NETDEV_NAME, (unsigned)sizeof(SdNetDevs));
        CHECK(g_block != NULL, "the block for the page is made");
        if (!nd_pick(&f)) SKIP("this machine has no network with a way out: the look itself is not tried");
        else {
            unsigned router = 0, self = 0, base = 0, here = 0, j;
            printf("  note  the adapter: /%u, Windows holds its network for %d (0 public, 1 private, 2 domain, -1 not said)\n", f.bits, nd_category(&f.id));
            nd_look(1, T);
            CHECK(netdev_read(&out) && out.state == SD_NS_OK && out.n >= 2 && out.at == T && out.since == T && out.gw == f.gw,
                  "a look: the list is there (%u devices), with the way out's address", out.n);
            for (j = 0; j < out.n; j++) {
                router += (out.dev[j].flags & SD_ND_ROUTER) != 0; self += (out.dev[j].flags & SD_ND_SELF) != 0;
                base += (out.dev[j].flags & SD_ND_BASE) != 0; here += (out.dev[j].flags & SD_ND_HERE) != 0;
            }
            CHECK(router == 1 && self == 1 && base == out.n && here == out.n && g_new_at == 0,
                  "the way out and this machine are marked; all that answered in the first look belong (nothing told)");
            CHECK(file_has(g_path, "N\t") && file_has(g_path, "D\t"), "the record is written");
            /* the way out forgotten: after the learning time it is a device not seen before */
            for (i = 0; i < g_set.ndev; i++) if (g_set.dev[i].ip == f.gw) { g_set.dev[i] = g_set.dev[--g_set.ndev]; break; }
            nd_look(0, T + SD_NETDEV_LEARN_SECS + 60);
            CHECK(netdev_read(&out) && out.new_at > 0 && out.new_text[0] && engine_waiting() >= 1, "a device that is not on record, after the first hour: told of [%s]", out.new_text);
            for (j = 0, base = 0; j < out.n; j++) if ((out.dev[j].flags & SD_ND_ROUTER) && !(out.dev[j].flags & SD_ND_BASE)) base = 1;
            CHECK(base == 1, "...and the page's list marks it as one that did not belong at first");
            i = engine_waiting();
            nd_look(0, T + SD_NETDEV_LEARN_SECS + 120);
            CHECK(engine_waiting() == i, "it is told once: the next look tells nothing more");
            {
                static NdSaid heard[SD_ND_SAID];
                int whole = 0, hn;
                DWORD t0 = GetTickCount();
                hn = nd_said_query(heard, SD_ND_SAID, &whole);
                CHECK(hn >= 0 && whole && GetTickCount() - t0 < SD_ND_SAID_WAIT + 3000, "Windows is asked what the devices say of themselves, and finishes (%d say something, %lu ms)", hn, (unsigned long)(GetTickCount() - t0));
                for (j = 0; (int)j < hn; j++) { ip_text(heard[j].ip, text, sizeof text); printf("  note  said: %s [%s] [%s] [%s] [%s]\n", text, heard[j].kind, heard[j].model, heard[j].name, heard[j].url); }
            }
            printf("  note  names found: ");
            for (j = 0; j < out.n; j++) printf("[%s] ", out.dev[j].name);
            printf("\n");
        }
        memset(&out, 0, sizeof out);
        out.magic = SD_NETDEV_MAGIC; out.size = sizeof out; out.state = 99; out.n = 70000;
        CHECK(nd_sane(&out) && out.n == 0 && out.state == SD_NS_NONE, "a block with marks the page does not know is read as no list");
        out.state = SD_NS_OK; out.n = 3; memset(out.dev[0].name, 'x', SD_NETDEV_NAMESZ); out.dev[0].flags = 0xff; strcpy(out.dev[0].vendor, "a\tb\n");
        memset(out.dev[0].kind, 'k', SD_NETDEV_KINDSZ); memset(out.dev[0].model, 'm', SD_NETDEV_MODELSZ); memset(out.dev[0].url, 'u', SD_NETDEV_URLSZ);
        out.dev[1].ip = ip4(192, 168, 200, 23); strcpy(out.dev[1].url, "http://192.168.200.23/index.htm"); strcpy(out.dev[1].kind, "Cameras\x02");
        out.dev[2].ip = ip4(192, 168, 200, 24); strcpy(out.dev[2].url, "http://192.168.200.23/index.htm");
        CHECK(nd_sane(&out) && strlen(out.dev[0].name) == SD_NETDEV_NAMESZ - 1 && out.dev[0].flags == 15 && strcmp(out.dev[0].vendor, "a b") == 0
              && strlen(out.dev[0].kind) == SD_NETDEV_KINDSZ - 1 && strlen(out.dev[0].model) == SD_NETDEV_MODELSZ - 1 && out.dev[0].url[0] == 0,
              "texts are ended and cleaned, marks are cut to the known ones");
        CHECK(strcmp(out.dev[1].url, "http://192.168.200.23/index.htm") == 0 && strcmp(out.dev[1].kind, "Cameras") == 0 && out.dev[2].url[0] == 0,
              "a page is passed on only when it is on that device's own address, whoever wrote the block");
    }
    return FINISH("netdev_test");
}
