/* netdev.c - the devices on the network this PC is on, and the day each was first seen.
 *
 * What for: somebody plugs a device into the office's network, or joins its Wi-Fi. Nothing on
 * this PC changes, so nothing the sensor sees tells of it. Here the PC asks, every few minutes,
 * who is on its network, and keeps a record. A device that was never there before is told to
 * the rules as an event (category network_device): it becomes a detection like any other, on
 * the PC's page and at the console.
 *
 * How it asks: one small packet to each address of its own network (nothing is in it; it only
 * makes Windows ask "who has this address?", which every device answers). Then it reads what
 * Windows learned. A device's name is asked of Windows (DNS, then the names Windows machines
 * give themselves). Nothing a device sends is read by this code: Windows parses all of it.
 *
 * What kind of device it is (a camera, a disk, a printer), its model and where its own page of
 * settings is: many devices say so themselves (UPnP, WS-Discovery), and Windows listens to that
 * for its "Network" folder. Here Windows is asked for what it heard (Function Discovery). The
 * devices' words are fetched and read by a service of Windows with few rights, not by this
 * process; what arrives are texts, and they are handled as texts from outside.
 *
 * Where it does not ask: on a network Windows holds for a public one (a cafe, a hotel), where
 * the other devices are other people's. And nowhere but the network the PC itself is on.
 *
 * A network is known by the hardware address of its way out (the router). The first time a
 * network is looked at, what answers in the first hour is taken for what belongs there. After
 * that hour, a device not on record is a new one.
 *
 * What leaves the PC: the detection of a new device (its address, its maker, its name), the
 * way every detection does. The list itself stays on the PC, and the log says counts only. */
#define _CRT_SECURE_NO_WARNINGS
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netlistmgr.h>
#include "sheepdog.h"
#include <initguid.h>
#include <propsys.h>
#include <functiondiscovery.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")

#ifndef SD_NETDEV_NAME
#define SD_NETDEV_NAME   "Global\\sheepdog-netdev"
#endif
#define SD_NETDEV_MAGIC  0x3344444Eu   /* "NDD3" */
#define SD_ND_NETS       8             /* networks on record (a laptop: the office, home, ...) */
#define SD_ND_KNOWN      1024          /* devices on record, all networks together */
#define SD_ND_FIRST_SECS 40            /* after the service starts */
#define SD_ND_SWEEP_SECS 600           /* every address is asked this often */
#define SD_ND_READ_SECS  60            /* ...and what Windows knows by itself is read this often */
#define SD_ND_MAX_BITS   22            /* a network larger than 1022 addresses: only the 254 around this PC */
#define SD_ND_NAMES      4             /* names asked for in one look (each can take seconds) */
#define SD_ND_NAME_AGAIN (24 * 3600)
#define SD_ND_TELL       5             /* new devices told of in one look */
#define SD_ND_FOUND      1024

/* ------------------------------ the record ------------------------------ */

typedef struct {
    unsigned char net[6], mac[6];
    unsigned int  ip;                  /* as on the wire */
    long long first, last, asked;      /* asked: when its name was last asked for */
    unsigned char base, told, here;    /* told: nothing (more) to tell about it */
    unsigned char ident;               /* it has said something of itself at some time: a name, a kind, a model */
    char name[SD_NETDEV_NAMESZ];
    char kind[SD_NETDEV_KINDSZ], model[SD_NETDEV_MODELSZ], url[SD_NETDEV_URLSZ];   /* what it says of itself; not kept in the record (asked anew) */
} NdKnown;
typedef struct { unsigned char gw[6]; long long since, last; } NdNet;
typedef struct {
    NdNet net[SD_ND_NETS];
    int nnet;
    NdKnown* dev;                      /* SD_ND_KNOWN of them */
    int ndev;
    int dirty;
} NdSet;

/* an address a single device can have: not empty, not "everybody", not a group */
static int mac_ok(const unsigned char* m) {
    static const unsigned char zero[6] = { 0, 0, 0, 0, 0, 0 };
    return memcmp(m, zero, 6) != 0 && !(m[0] & 1);
}

static void mac_hex(const unsigned char* m, char* out, int colons) {
    if (colons) sprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    else sprintf(out, "%02x%02x%02x%02x%02x%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static int hex_mac(const char* s, unsigned char* m) {
    int i;
    for (i = 0; i < 12; i++) {
        char c = s[i];
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (v < 0) return 0;
        if (i & 1) m[i / 2] = (unsigned char)(m[i / 2] | v); else m[i / 2] = (unsigned char)(v << 4);
    }
    return s[12] == 0;
}

static void ip_text(unsigned int ip, char* out, int n) {
    const unsigned char* b = (const unsigned char*)&ip;
    snprintf(out, (size_t)n, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static int text_ip(const char* s, unsigned int* ip) {
    unsigned a, b, c, d;
    char tail;
    unsigned char* o = (unsigned char*)ip;
    if (sscanf(s, "%3u.%3u.%3u.%3u%c", &a, &b, &c, &d, &tail) != 4 || a > 255 || b > 255 || c > 255 || d > 255) return 0;
    o[0] = (unsigned char)a; o[1] = (unsigned char)b; o[2] = (unsigned char)c; o[3] = (unsigned char)d;
    return 1;
}

static void nd_drop_net_devs(NdSet* s, const unsigned char* gw) {
    int i, n = 0;
    for (i = 0; i < s->ndev; i++)
        if (memcmp(s->dev[i].net, gw, 6) != 0) { if (n != i) s->dev[n] = s->dev[i]; n++; }
    s->ndev = n;
}

/* The network with this way out; made if it is not on record (the one not seen for the longest
 * time makes room, with its devices). *created = it was made now: its learning time begins. */
static NdNet* nd_net(NdSet* s, const unsigned char* gw, long long now, int* created) {
    int i, old = 0;
    if (created) *created = 0;
    for (i = 0; i < s->nnet; i++)
        if (memcmp(s->net[i].gw, gw, 6) == 0) { s->net[i].last = now; return &s->net[i]; }
    if (s->nnet == SD_ND_NETS) {
        for (i = 1; i < s->nnet; i++) if (s->net[i].last < s->net[old].last) old = i;
        nd_drop_net_devs(s, s->net[old].gw);
        s->net[old] = s->net[--s->nnet];
    }
    i = s->nnet++;
    memcpy(s->net[i].gw, gw, 6);
    s->net[i].since = s->net[i].last = now;
    s->dirty = 1;
    if (created) *created = 1;
    return &s->net[i];
}

static NdKnown* nd_find(NdSet* s, const unsigned char* gw, const unsigned char* mac) {
    int i;
    for (i = 0; i < s->ndev; i++)
        if (memcmp(s->dev[i].mac, mac, 6) == 0 && memcmp(s->dev[i].net, gw, 6) == 0) return &s->dev[i];
    return NULL;
}

/* A device that answered. On record: where it is now, and that it is here. Not on record: it is
 * put there; while the network is being learned it is one of those that belong (nothing to
 * tell), after that it is a new one (*fresh). NULL = no room and nothing could make any. */
static NdKnown* nd_note(NdSet* s, const NdNet* net, const unsigned char* mac, unsigned int ip, long long now, int learning, int* fresh) {
    NdKnown* k = nd_find(s, net->gw, mac);
    int i, old = -1;
    if (fresh) *fresh = 0;
    if (!mac_ok(mac)) return NULL;
    if (k) {
        if (k->ip != ip) { k->ip = ip; s->dirty = 1; }
        k->last = now;
        k->here = 1;
        return k;
    }
    if (s->ndev == SD_ND_KNOWN) {       /* the one not seen for the longest time goes, if it is not here now */
        for (i = 0; i < s->ndev; i++)
            if (!s->dev[i].here && (old < 0 || s->dev[i].last < s->dev[old].last)) old = i;
        if (old < 0) return NULL;
        s->dev[old] = s->dev[--s->ndev];
    }
    k = &s->dev[s->ndev++];
    memset(k, 0, sizeof *k);
    memcpy(k->net, net->gw, 6);
    memcpy(k->mac, mac, 6);
    k->ip = ip;
    k->first = k->last = now;
    k->here = 1;
    k->base = (unsigned char)(learning ? 1 : 0);
    k->told = k->base;
    s->dirty = 1;
    if (fresh) *fresh = !learning;
    return k;
}

/* The record as text, a line each, the parts apart by tabs (a name holds none: nd_name_clean):
 *   N <way out> <since> <last>
 *   D <way out> <address> <ip> <first> <last> <asked> <base> <told> <name> <ident>
 * (before 1.0.2.30 a line ended with the name) */
static int nd_line_net(const NdNet* n, char* out, int outsz) {
    char gw[13];
    mac_hex(n->gw, gw, 0);
    return snprintf(out, (size_t)outsz, "N\t%s\t%lld\t%lld\n", gw, n->since, n->last);
}

static int nd_line_dev(const NdKnown* k, char* out, int outsz) {
    char gw[13], mac[13], ip[16];
    mac_hex(k->net, gw, 0); mac_hex(k->mac, mac, 0); ip_text(k->ip, ip, sizeof ip);
    return snprintf(out, (size_t)outsz, "D\t%s\t%s\t%s\t%lld\t%lld\t%lld\t%d\t%d\t%s\t%d\n", gw, mac, ip, k->first, k->last, k->asked,
                    k->base ? 1 : 0, k->told ? 1 : 0, k->name, k->ident || k->name[0] ? 1 : 0);
}

/* the parts of a line, cut where the tabs are; the count of parts */
static int nd_split(char* line, char** part, int max) {
    int n = 0;
    char* p = line;
    while (n < max) {
        part[n++] = p;
        p = strchr(p, '\t');
        if (!p) break;
        *p++ = 0;
    }
    return n;
}

/* A text that came from outside (a device's name, a maker's name, a line of the record): valid
 * UTF-8, no control characters (so no tab and no line end), no longer than fits. `in` may be `out`. */
static void nd_name_clean(const char* in, char* out, int outsz) {
    char tmp[256], cut[256];
    int i, n = 0;
    if (outsz <= 0) return;
    if (outsz > (int)sizeof cut) outsz = (int)sizeof cut;
    sd_clean_utf8(in ? in : "", tmp, sizeof tmp);
    for (i = 0; tmp[i] && n < outsz - 1; i++) {
        unsigned char c = (unsigned char)tmp[i];
        if (c < 0x20 || c == 0x7f) continue;
        cut[n++] = (char)c;
    }
    cut[n] = 0;
    /* cut in the middle of a character: the half goes */
    while (n > 0 && ((unsigned char)cut[n - 1] & 0xC0) == 0x80) n--;
    if (n > 0 && ((unsigned char)cut[n - 1] & 0x80)) {
        unsigned char lead = (unsigned char)cut[n - 1];
        int want = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : 2, have = 1;
        while (cut[n - 1 + have] && ((unsigned char)cut[n - 1 + have] & 0xC0) == 0x80) have++;
        if (have < want) n--; else n = n - 1 + have;
    }
    cut[n] = 0;
    while (n > 0 && (cut[n - 1] == ' ' || cut[n - 1] == '.')) cut[--n] = 0;
    memcpy(out, cut, (size_t)n + 1);
}

/* A line of the record put into the set. 1 = it was one of ours. A line that is not (cut short,
 * edited, of a later version) is left out; the rest of the file still counts. */
static int nd_parse(NdSet* s, char* line) {
    char* part[12];
    int n;
    size_t len = strlen(line);
    while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
    n = nd_split(line, part, 12);
    if (n == 4 && strcmp(part[0], "N") == 0) {
        NdNet t;
        memset(&t, 0, sizeof t);
        if (!hex_mac(part[1], t.gw) || s->nnet >= SD_ND_NETS) return 0;
        t.since = _strtoi64(part[2], NULL, 10);
        t.last = _strtoi64(part[3], NULL, 10);
        if (t.since <= 0) return 0;
        s->net[s->nnet++] = t;
        return 1;
    }
    if ((n == 10 || n == 11) && strcmp(part[0], "D") == 0) {
        NdKnown k;
        memset(&k, 0, sizeof k);
        if (!hex_mac(part[1], k.net) || !hex_mac(part[2], k.mac) || !mac_ok(k.mac) || !text_ip(part[3], &k.ip)) return 0;
        if (s->ndev >= SD_ND_KNOWN || nd_find(s, k.net, k.mac)) return 0;
        k.first = _strtoi64(part[4], NULL, 10);
        k.last = _strtoi64(part[5], NULL, 10);
        k.asked = _strtoi64(part[6], NULL, 10);
        k.base = (unsigned char)(part[7][0] == '1');
        k.told = (unsigned char)(part[8][0] == '1');
        if (k.first <= 0) return 0;
        nd_name_clean(part[9], k.name, sizeof k.name);
        k.ident = (unsigned char)(k.name[0] || (n == 11 && part[10][0] == '1'));
        s->dev[s->ndev++] = k;
        return 1;
    }
    return 0;
}

static int nd_load(const char* path, NdSet* s) {
    char line[512];
    FILE* f = fopen(path, "rb");
    int i, n;
    s->nnet = s->ndev = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) nd_parse(s, line);
    fclose(f);
    /* a device whose network is not on record belongs to nothing */
    for (i = n = 0; i < s->ndev; i++) {
        int j, has = 0;
        for (j = 0; j < s->nnet; j++) if (memcmp(s->net[j].gw, s->dev[i].net, 6) == 0) has = 1;
        if (has) { if (n != i) s->dev[n] = s->dev[i]; n++; }
    }
    s->ndev = n;
    return 1;
}

static int nd_save(const char* path, NdSet* s) {
    char tmp[MAX_PATH + 8], line[512];
    FILE* f;
    int i;
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = fopen(tmp, "wb");
    if (!f) return 0;
    for (i = 0; i < s->nnet; i++) { int n = nd_line_net(&s->net[i], line, sizeof line); fwrite(line, 1, (size_t)n, f); }
    for (i = 0; i < s->ndev; i++) { int n = nd_line_dev(&s->dev[i], line, sizeof line); fwrite(line, 1, (size_t)n, f); }
    fclose(f);
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) { DeleteFileA(tmp); return 0; }
    s->dirty = 0;
    return 1;
}

/* ------------------------------ who made it ------------------------------
 * The first three bytes of a hardware address are given out to makers by a public registry
 * (IEEE). The table (tools/oui_build.py makes it from the registry's list) is part of the exe:
 *   "SDOUI1\0\0", count (4, little end first), size of the names (4),
 *   count x [3 bytes of address, 3 bytes: where the name begins], sorted by address,
 *   the names, each ended by a zero.
 * An address a device made up for itself (phones do, a different one per network) names no
 * maker: its second lowest bit of the first byte is set. */
int sd_oui_lookup(const unsigned char* tab, unsigned len, const unsigned char* mac, char* out, int outsz) {
    unsigned count, names, lo, hi;
    const unsigned char* rows;
    const char* pool;
    if (outsz > 0) out[0] = 0;
    if (!tab || !mac || outsz <= 1 || len < 16 || memcmp(tab, "SDOUI1\0\0", 8) != 0) return 0;
    if (mac[0] & 2) return 0;
    count = tab[8] | (unsigned)tab[9] << 8 | (unsigned)tab[10] << 16 | (unsigned)tab[11] << 24;
    names = tab[12] | (unsigned)tab[13] << 8 | (unsigned)tab[14] << 16 | (unsigned)tab[15] << 24;
    if (count > 0x100000 || names > 0x1000000 || 16 + count * 6 + names != len || !names) return 0;
    rows = tab + 16;
    pool = (const char*)rows + count * 6;
    if (pool[names - 1] != 0) return 0;
    lo = 0; hi = count;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        int c = memcmp(rows + mid * 6, mac, 3);
        if (c == 0) {
            unsigned at = rows[mid * 6 + 3] | (unsigned)rows[mid * 6 + 4] << 8 | (unsigned)rows[mid * 6 + 5] << 16;
            if (at >= names) return 0;
            nd_name_clean(pool + at, out, outsz);
            return out[0] != 0;
        }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return 0;
}

static void nd_vendor(const unsigned char* mac, char* out, int outsz) {
    static const unsigned char* tab;
    static unsigned len;
    static int looked;
    if (!looked) {
        HRSRC r = FindResourceW(NULL, MAKEINTRESOURCEW(SD_RES_OUI), (LPCWSTR)RT_RCDATA);
        HGLOBAL g = r ? LoadResource(NULL, r) : NULL;
        tab = g ? (const unsigned char*)LockResource(g) : NULL;
        len = tab ? SizeofResource(NULL, r) : 0;
        looked = 1;
    }
    sd_oui_lookup(tab, len, mac, out, outsz);
}

/* ------------------------------ the network ------------------------------ */

typedef struct {
    GUID id;
    NET_LUID luid;
    unsigned int ip, gw;               /* as on the wire */
    unsigned int bits;                 /* of the address that name the network */
    unsigned char mac[6];
} NdIf;
typedef struct { unsigned char mac[6]; unsigned int ip; } NdFound;

/* The adapter the PC reaches the world by: up, a cable or Wi-Fi, with an address and a way out.
 * Of several, the one Windows prefers. 0 = none (not connected, or only tunnels and the like). */
static int nd_pick(NdIf* out) {
    ULONG size = 32 * 1024, rc, best = 0xFFFFFFFFu;
    IP_ADAPTER_ADDRESSES* all = NULL;
    IP_ADAPTER_ADDRESSES* a;
    int tries, found = 0;
    for (tries = 0; tries < 3; tries++) {
        all = (IP_ADAPTER_ADDRESSES*)malloc(size);
        if (!all) return 0;
        rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                  NULL, all, &size);
        if (rc == NO_ERROR) break;
        free(all); all = NULL;
        if (rc != ERROR_BUFFER_OVERFLOW) return 0;
    }
    if (!all) return 0;
    for (a = all; a; a = a->Next) {
        const SOCKADDR_IN* ip;
        const SOCKADDR_IN* gw;
        wchar_t wid[64];
        NdIf f;
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
        if (a->PhysicalAddressLength != 6 || !a->FirstUnicastAddress || !a->FirstGatewayAddress) continue;
        if (a->FirstUnicastAddress->Address.lpSockaddr->sa_family != AF_INET) continue;
        if (a->FirstGatewayAddress->Address.lpSockaddr->sa_family != AF_INET) continue;
        ip = (const SOCKADDR_IN*)a->FirstUnicastAddress->Address.lpSockaddr;
        gw = (const SOCKADDR_IN*)a->FirstGatewayAddress->Address.lpSockaddr;
        memset(&f, 0, sizeof f);
        f.ip = ip->sin_addr.s_addr;
        f.gw = gw->sin_addr.s_addr;
        f.bits = a->FirstUnicastAddress->OnLinkPrefixLength;
        f.luid = a->Luid;
        memcpy(f.mac, a->PhysicalAddress, 6);
        if (!f.ip || !f.gw || f.bits < 8 || f.bits > 30) continue;
        if (!MultiByteToWideChar(CP_ACP, 0, a->AdapterName, -1, wid, 64) || FAILED(CLSIDFromString(wid, &f.id))) continue;
        if (found && a->Ipv4Metric >= best) continue;
        best = a->Ipv4Metric;
        *out = f;
        found = 1;
    }
    free(all);
    return found;
}

/* What Windows holds the adapter's network for: 0 = public, 1 = private, 2 = the organisation's
 * own (a domain), -1 = it would not say. Asked of the Network List Manager, the same answer the
 * Settings app shows. */
static const GUID SD_CLSID_NLM = { 0xDCB00C01, 0x570F, 0x4A9B, { 0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B } };
static const GUID SD_IID_NLM   = { 0xDCB00000, 0x570F, 0x4A9B, { 0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B } };

static int nd_category(const GUID* adapter) {
    INetworkListManager* m = NULL;
    IEnumNetworkConnections* en = NULL;
    INetworkConnection* c = NULL;
    ULONG got = 0;
    int cat = -1;
    if (FAILED(CoCreateInstance(&SD_CLSID_NLM, NULL, CLSCTX_ALL, &SD_IID_NLM, (void**)&m)) || !m) return -1;
    if (SUCCEEDED(INetworkListManager_GetNetworkConnections(m, &en)) && en) {
        while (cat < 0 && IEnumNetworkConnections_Next(en, 1, &c, &got) == S_OK && got == 1 && c) {
            GUID id;
            INetwork* n = NULL;
            NLM_NETWORK_CATEGORY k;
            if (SUCCEEDED(INetworkConnection_GetAdapterId(c, &id)) && IsEqualGUID(&id, adapter)
                && SUCCEEDED(INetworkConnection_GetNetwork(c, &n)) && n) {
                if (SUCCEEDED(INetwork_GetCategory(n, &k))) cat = (int)k;
                INetwork_Release(n);
            }
            INetworkConnection_Release(c);
            c = NULL;
        }
        IEnumNetworkConnections_Release(en);
    }
    INetworkListManager_Release(m);
    return cat < 0 || cat > 2 ? -1 : cat;
}

/* The addresses of the PC's own network, as numbers (first and last that a device can have). A
 * very large network is not asked whole: the 254 around the PC. */
static void nd_range(unsigned int ip_wire, unsigned int bits, unsigned int* first, unsigned int* last) {
    unsigned int me = ntohl(ip_wire), mask;
    if (bits < SD_ND_MAX_BITS) bits = 24;
    mask = 0xFFFFFFFFu << (32 - bits);
    *first = (me & mask) + 1;
    *last = (me | ~mask) - 1;
}

/* One empty packet to each address (to a port nothing listens on). It is not what is in it that
 * matters: to send it, Windows has to find the device, and what it finds is read afterwards. */
static void nd_sweep(const NdIf* f) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKADDR_IN from, to;
    unsigned int a, first, last, me = ntohl(f->ip), n = 0;
    if (s == INVALID_SOCKET) return;
    memset(&from, 0, sizeof from);
    from.sin_family = AF_INET;
    from.sin_addr.s_addr = f->ip;           /* out by this adapter and no other */
    if (bind(s, (const SOCKADDR*)&from, sizeof from) == 0) {
        nd_range(f->ip, f->bits, &first, &last);
        memset(&to, 0, sizeof to);
        to.sin_family = AF_INET;
        to.sin_port = htons(9);
        for (a = first; a <= last && a >= first; a++) {
            if (a == me) continue;
            to.sin_addr.s_addr = htonl(a);
            sendto(s, "", 1, 0, (const SOCKADDR*)&to, sizeof to);
            if (++n % 16 == 0) Sleep(10);   /* a trickle, not a burst */
        }
    }
    closesocket(s);
    Sleep(2500);                            /* the answers */
}

/* What Windows knows of the adapter's neighbours: address and hardware address of each one that
 * answered (now, or a short while ago). The count. *gw_mac = the way out's, if it is among them. */
static int nd_neighbours(const NdIf* f, NdFound* out, int max, unsigned char* gw_mac, int* have_gw) {
    MIB_IPNET_TABLE2* tab = NULL;
    unsigned int first, last;
    ULONG i;
    int n = 0;
    *have_gw = 0;
    if (GetIpNetTable2(AF_INET, &tab) != NO_ERROR || !tab) return 0;
    nd_range(f->ip, f->bits, &first, &last);
    for (i = 0; i < tab->NumEntries; i++) {
        const MIB_IPNET_ROW2* r = &tab->Table[i];
        unsigned int ip = r->Address.Ipv4.sin_addr.s_addr, host = ntohl(ip);
        if (r->InterfaceLuid.Value != f->luid.Value || r->PhysicalAddressLength != 6) continue;
        if (r->State != NlnsReachable && r->State != NlnsStale && r->State != NlnsDelay && r->State != NlnsProbe) continue;
        if (!mac_ok(r->PhysicalAddress)) continue;
        if (ip == f->gw) { memcpy(gw_mac, r->PhysicalAddress, 6); *have_gw = 1; }
        if (host < first || host > last) { if (ip != f->gw) continue; }
        if (n < max) { memcpy(out[n].mac, r->PhysicalAddress, 6); out[n].ip = ip; n++; }
    }
    FreeMibTable(tab);
    return n;
}

/* What the device calls itself, as far as Windows can find out (DNS, then the name a Windows
 * machine or a NAS gives itself). Can take seconds when nobody answers. */
static void nd_ask_name(unsigned int ip, char* out, int outsz) {
    SOCKADDR_IN sa;
    wchar_t host[NI_MAXHOST];
    char utf8[NI_MAXHOST * 3];
    out[0] = 0;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = ip;
    if (GetNameInfoW((const SOCKADDR*)&sa, sizeof sa, host, NI_MAXHOST, NULL, 0, NI_NAMEREQD) != 0) return;
    if (!WideCharToMultiByte(CP_UTF8, 0, host, -1, utf8, sizeof utf8, NULL, NULL)) return;
    nd_name_clean(utf8, out, outsz);
}

/* ------------------------------ the monitoring process ------------------------------ */

static NdSet g_set;
static SdNetDevs* g_block;
static char g_path[MAX_PATH];
static long long g_new_at;
static int g_new_blocked;
static char g_new_text[160];
static volatile LONG g_nd_stop;         /* never set today: the thread ends with the process */

/* ------------------------------ what a device says of itself ------------------------------
 * Windows (Function Discovery) is asked what it heard on the network: UPnP and WS-Discovery,
 * the two ways devices announce themselves. The fetching and the reading of what a device sends
 * happens in Windows' own service for this (fdPHost, an account with few rights). Here arrive
 * texts. They are cleaned and cut like any text from outside, and a page's address is kept only
 * when it is a web address on the device's own IP address: a device can name any address it
 * likes, and the page shows this one as a link. */
typedef struct {
    unsigned int ip;
    int score;
    char name[SD_NETDEV_NAMESZ], kind[SD_NETDEV_KINDSZ], model[SD_NETDEV_MODELSZ], url[SD_NETDEV_URLSZ];
} NdSaid;
#define SD_ND_SAID      256
#define SD_ND_SAID_WAIT 15000          /* Windows gives a search about ten seconds */

/* 1 = `url` is a web address on the device at `ip` itself: http or https, that IP address,
 * maybe a port, then nothing or a path of plain characters. `out` gets it, or "". */
static int nd_url_ok(const char* url, unsigned int ip, char* out, int outsz) {
    char want[16];
    const char* p;
    size_t n, w;
    int i;
    if (out && outsz > 0) out[0] = 0;
    if (!url || !ip) return 0;
    n = strlen(url);
    if (n == 0 || n >= SD_NETDEV_URLSZ || (out && (int)n >= outsz)) return 0;
    if (strncmp(url, "http://", 7) == 0) p = url + 7;
    else if (strncmp(url, "https://", 8) == 0) p = url + 8;
    else return 0;
    ip_text(ip, want, sizeof want);
    w = strlen(want);
    if (strncmp(p, want, w) != 0) return 0;
    p += w;
    if (*p == ':') {
        for (i = 0, p++; *p >= '0' && *p <= '9'; p++) i++;
        if (i < 1 || i > 5) return 0;
    }
    if (*p != 0 && *p != '/') return 0;
    for (; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c >= 0x7f || strchr("\"'<>\\`{}|^", c)) return 0;
    }
    if (out) memcpy(out, url, n + 1);
    return 1;
}

/* One thing Windows heard about an address, put with what is already known of that address.
 * A device can say several things (a disk that is also a media server): the fuller one stays,
 * and what it does not say is taken from the other. */
static void nd_said_add(NdSaid* tab, int* n, int max, unsigned int ip, const char* name, const char* kind, const char* model, const char* url) {
    NdSaid one, *t = NULL, *from, *to;
    int i;
    if (!ip) return;
    memset(&one, 0, sizeof one);
    one.ip = ip;
    nd_name_clean(name ? name : "", one.name, sizeof one.name);
    nd_name_clean(kind ? kind : "", one.kind, sizeof one.kind);
    nd_name_clean(model ? model : "", one.model, sizeof one.model);
    nd_url_ok(url, ip, one.url, sizeof one.url);
    if (_stricmp(one.kind, "Other") == 0) one.kind[0] = 0;       /* "something": as good as nothing */
    one.score = (one.kind[0] ? 4 : 0) + (one.url[0] ? 2 : 0) + (one.model[0] ? 1 : 0);
    for (i = 0; i < *n; i++) if (tab[i].ip == ip) { t = &tab[i]; break; }
    if (!t) { if (*n < max) tab[(*n)++] = one; return; }
    if (one.score > t->score || (one.score == t->score && one.url[0] && strlen(one.url) < strlen(t->url))) { NdSaid was = *t; *t = one; one = was; }
    to = t; from = &one;
    if (!to->name[0]) strcpy(to->name, from->name);
    if (!to->kind[0]) strcpy(to->kind, from->kind);
    if (!to->model[0]) strcpy(to->model, from->model);
    if (!to->url[0]) strcpy(to->url, from->url);
}

/* What was heard, put to the devices of this network that are here. whole = Windows finished
 * its search: a device it did not name says nothing (any more). Returns how many say something. */
static int nd_said_apply(NdSet* s, const NdNet* net, const NdSaid* tab, int n, int whole) {
    int i, j, hit = 0;
    for (i = 0; i < s->ndev; i++) {
        NdKnown* k = &s->dev[i];
        if (memcmp(k->net, net->gw, 6) != 0 || !k->here) continue;
        for (j = 0; j < n && tab[j].ip != k->ip; j++) { }
        if (j == n) { if (whole) k->kind[0] = k->model[0] = k->url[0] = 0; continue; }
        strcpy(k->kind, tab[j].kind); strcpy(k->model, tab[j].model); strcpy(k->url, tab[j].url);
        if (!k->ident && (k->kind[0] || k->model[0] || tab[j].name[0])) { k->ident = 1; s->dirty = 1; }
        /* its own name for itself ("Entrance camera"); a PC's is better asked of DNS */
        if (tab[j].name[0] && _strnicmp(tab[j].kind, "Computers", 9) != 0 && strcmp(k->name, tab[j].name) != 0) {
            strcpy(k->name, tab[j].name);
            s->dirty = 1;
        }
        hit++;
    }
    return hit;
}

static struct {
    CRITICAL_SECTION cs;
    int ready, open, n;
    volatile LONG ended;
    HANDLE done;
    NdSaid tab[SD_ND_SAID];
} g_fd;

static void nd_pv_text(IPropertyStore* ps, const PROPERTYKEY* key, char* out, int outsz) {
    PROPVARIANT v;
    const wchar_t* w = NULL;
    out[0] = 0;
    PropVariantInit(&v);
    if (FAILED(IPropertyStore_GetValue(ps, key, &v))) return;
    if (v.vt == VT_LPWSTR) w = v.pwszVal;
    else if (v.vt == (VT_VECTOR | VT_LPWSTR) && v.calpwstr.cElems > 0) w = v.calpwstr.pElems[0];
    if (!w || !WideCharToMultiByte(CP_UTF8, 0, w, -1, out, outsz, NULL, NULL)) out[0] = 0;      /* one that does not fit is left out, not cut */
    PropVariantClear(&v);
}

static HRESULT STDMETHODCALLTYPE fd_qi(IFunctionDiscoveryNotification* t, REFIID r, void** o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IFunctionDiscoveryNotification)) { *o = t; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fd_ref(IFunctionDiscoveryNotification* t) { (void)t; return 1; }    /* it is never freed */
static HRESULT STDMETHODCALLTYPE fd_update(IFunctionDiscoveryNotification* t, QueryUpdateAction a, FDQUERYCONTEXT c, IFunctionInstance* fi) {
    IPropertyStore* ps = NULL;
    char name[512], kind[256], model[256], url[512], one[64];
    PROPVARIANT v;
    ULONG i, cnt;
    (void)t; (void)c;
    if (a != QUA_ADD || !fi) return S_OK;
    if (FAILED(IFunctionInstance_OpenPropertyStore(fi, STGM_READ, &ps)) || !ps) return S_OK;
    nd_pv_text(ps, &PKEY_PNPX_FriendlyName, name, sizeof name);
    nd_pv_text(ps, &PKEY_PNPX_DeviceCategory, kind, sizeof kind);
    nd_pv_text(ps, &PKEY_PNPX_ModelName, model, sizeof model);
    nd_pv_text(ps, &PKEY_PNPX_PresentationUrl, url, sizeof url);
    PropVariantInit(&v);
    if (SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_PNPX_IpAddress, &v))) {
        cnt = v.vt == (VT_VECTOR | VT_LPWSTR) ? v.calpwstr.cElems : v.vt == VT_LPWSTR ? 1 : 0;
        EnterCriticalSection(&g_fd.cs);
        for (i = 0; g_fd.open && i < cnt && i < 8; i++) {
            const wchar_t* w = v.vt == VT_LPWSTR ? v.pwszVal : v.calpwstr.pElems[i];
            unsigned int ip = 0;
            if (w && WideCharToMultiByte(CP_UTF8, 0, w, -1, one, sizeof one, NULL, NULL) && text_ip(one, &ip))
                nd_said_add(g_fd.tab, &g_fd.n, SD_ND_SAID, ip, name, kind, model, url);
        }
        LeaveCriticalSection(&g_fd.cs);
        PropVariantClear(&v);
    }
    IPropertyStore_Release(ps);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fd_error(IFunctionDiscoveryNotification* t, HRESULT hr, FDQUERYCONTEXT c, const WCHAR* p) {
    (void)t; (void)hr; (void)c; (void)p;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fd_event(IFunctionDiscoveryNotification* t, DWORD id, FDQUERYCONTEXT c, const WCHAR* p) {
    (void)t; (void)c; (void)p;
    if (id == FD_EVENTID_SEARCHCOMPLETE) { InterlockedIncrement(&g_fd.ended); SetEvent(g_fd.done); }
    return S_OK;
}
static IFunctionDiscoveryNotificationVtbl g_fd_vt = { fd_qi, fd_ref, fd_ref, fd_update, fd_error, fd_event };
static struct { IFunctionDiscoveryNotificationVtbl* lpVtbl; } g_fd_sink = { &g_fd_vt };

/* Asks Windows; waits until it has finished searching (about ten seconds). Returns how many
 * addresses said something (into out), -1 = Windows could not be asked. *whole = it finished.
 * The calling thread has COM started. */
static int nd_said_query(NdSaid* out, int max, int* whole) {
    static const WCHAR* const who[2] = { L"Provider\\Microsoft.Networking.SSDP", L"Provider\\Microsoft.Networking.WSD" };
    IFunctionDiscovery* fd = NULL;
    IFunctionInstanceCollectionQuery* q[2] = { NULL, NULL };
    DWORD t0;
    int i, asked = 0, n;
    *whole = 0;
    if (!g_fd.ready) {
        InitializeCriticalSection(&g_fd.cs);
        g_fd.done = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (!g_fd.done) return -1;
        g_fd.ready = 1;
    }
    if (FAILED(CoCreateInstance(&CLSID_FunctionDiscovery, NULL, CLSCTX_INPROC_SERVER, &IID_IFunctionDiscovery, (void**)&fd)) || !fd) return -1;
    EnterCriticalSection(&g_fd.cs);
    g_fd.n = 0; g_fd.ended = 0; g_fd.open = 1;
    LeaveCriticalSection(&g_fd.cs);
    ResetEvent(g_fd.done);
    for (i = 0; i < 2; i++) {
        IFunctionInstanceCollection* coll = NULL;
        FDQUERYCONTEXT ctx = 0;
        HRESULT hr = IFunctionDiscovery_CreateInstanceCollectionQuery(fd, who[i], NULL, FALSE, (IFunctionDiscoveryNotification*)&g_fd_sink, &ctx, &q[i]);
        if (FAILED(hr) || !q[i]) { q[i] = NULL; continue; }
        hr = IFunctionInstanceCollectionQuery_Execute(q[i], &coll);
        if (coll) IFunctionInstanceCollection_Release(coll);
        if (hr == E_PENDING) asked++;                               /* the answer comes to fd_update, the end to fd_event */
    }
    t0 = GetTickCount();
    while (asked > 0 && g_fd.ended < asked && GetTickCount() - t0 < SD_ND_SAID_WAIT && !g_nd_stop) WaitForSingleObject(g_fd.done, 500);
    EnterCriticalSection(&g_fd.cs);
    g_fd.open = 0;                                                  /* what comes later is not taken */
    n = g_fd.n < max ? g_fd.n : max;
    memcpy(out, g_fd.tab, sizeof(NdSaid) * (size_t)n);
    *whole = asked > 0 && g_fd.ended >= asked;
    LeaveCriticalSection(&g_fd.cs);
    for (i = 0; i < 2; i++) if (q[i]) IFunctionInstanceCollectionQuery_Release(q[i]);
    IFunctionDiscovery_Release(fd);
    return asked > 0 ? n : -1;
}

static void nd_field(SdEvent* e, const char* name, const char* value) {
    if (e->field_count >= SD_MAX_FIELDS) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, value ? value : "");
    e->field_count++;
}

/* Which rules about unknown devices would block it (netpolicy.c). Known is what has said something
 * of itself at any time (it may be silent today), or whose maker is known. */
static unsigned char nd_cover(const NdKnown* k) {
    char vendor[SD_NETDEV_VENDSZ];
    nd_vendor(k->mac, vendor, sizeof vendor);
    return netpolicy_cover(k->base, k->ident || k->name[0] || vendor[0], k->asked != 0);
}

/* the device as one line: where it is, what it calls itself, who made it, its hardware address */
static void nd_summary(const NdKnown* k, char* out, int outsz) {
    char ip[16], mac[18], vendor[SD_NETDEV_VENDSZ];
    ip_text(k->ip, ip, sizeof ip);
    mac_hex(k->mac, mac, 1);
    nd_vendor(k->mac, vendor, sizeof vendor);
    snprintf(out, (size_t)outsz, "%s%s%s%s%s%s  %s", ip, k->name[0] ? "  " : "", k->name,
             vendor[0] ? "  (" : "", vendor, vendor[0] ? ")" : "", mac);
}

/* A device not seen before on a network that is known: told to the rules, as an event. 1 = taken. */
static int nd_tell(const NdKnown* k, unsigned int gw) {
    SdEvent* e = (SdEvent*)calloc(1, sizeof *e);
    char text[160], vendor[SD_NETDEV_VENDSZ];
    int ok, stopped = netpolicy_blocks(k->mac, nd_cover(k));
    if (stopped) {      /* what this PC needs is not blocked */
        unsigned char need = 0;
        netblock_needed((const unsigned char(*)[6])k->mac, 1, &need);
        if (need) stopped = 0;
    }
    if (!e) return 0;
    sd_copy(e->category, sizeof e->category, "network_device");
    sd_computer_name(e->host, sizeof e->host);
    sd_now_iso8601(e->time, sizeof e->time);
    nd_field(e, "State", "new");
    ip_text(k->ip, text, sizeof text);  nd_field(e, "IpAddress", text);
    mac_hex(k->mac, text, 1);           nd_field(e, "MacAddress", text);
    nd_vendor(k->mac, vendor, sizeof vendor);
    nd_field(e, "Vendor", vendor);
    nd_field(e, "DeviceName", k->name);
    nd_field(e, "MadeUpAddress", (k->mac[0] & 2) ? "yes" : "no");
    nd_field(e, "DeviceKind", k->kind);
    nd_field(e, "Model", k->model);
    nd_field(e, "PageUrl", k->url);
    ip_text(gw, text, sizeof text);     nd_field(e, "Gateway", text);
    /* only when it is the organisation's rule: what the person's own choice blocks is not sent */
    if (stopped && netpolicy_by_org()) nd_field(e, "Blocked", "yes");
    nd_summary(k, text, sizeof text);   nd_field(e, "Summary", text);
    ok = engine_inject(e);
    if (ok) { g_new_blocked = stopped; g_new_at = sd_unix_now(); sd_copy(g_new_text, sizeof g_new_text, text); }
    free(e);
    return ok;
}

static void nd_publish(int state, const NdIf* f, const NdNet* net, long long now) {
    static SdNetDev rows[SD_NETDEV_MAX];
    int i, n = 0, pass;
    if (!g_block) return;
    /* the ones that are here first; then the ones of the last days, while there is room */
    for (pass = 0; net && pass < 2; pass++) {
        for (i = 0; i < g_set.ndev && n < SD_NETDEV_MAX; i++) {
            const NdKnown* k = &g_set.dev[i];
            SdNetDev* r;
            if (memcmp(k->net, net->gw, 6) != 0 || (pass == 0) != (k->here != 0)) continue;
            if (pass == 1 && now - k->last > (long long)SD_NETDEV_NEW_DAYS * 86400) continue;
            r = &rows[n++];
            memset(r, 0, sizeof *r);
            memcpy(r->mac, k->mac, 6);
            r->ip = k->ip;
            r->first = k->first;
            r->last = k->last;
            r->cover = nd_cover(k);
            r->flags = (unsigned char)((k->here ? SD_ND_HERE : 0) | (k->base ? SD_ND_BASE : 0)
                       | (f && k->ip == f->gw ? SD_ND_ROUTER : 0) | (f && memcmp(k->mac, f->mac, 6) == 0 ? SD_ND_SELF : 0));
            sd_copy(r->name, sizeof r->name, k->name);
            nd_vendor(k->mac, r->vendor, sizeof r->vendor);
            sd_copy(r->kind, sizeof r->kind, k->kind);
            sd_copy(r->model, sizeof r->model, k->model);
            nd_url_ok(k->url, k->ip, r->url, sizeof r->url);          /* its address may have changed since it said so */
        }
    }
    {   /* no rule is held against what this PC needs */
        static unsigned char macs[SD_NETDEV_MAX][6], need[SD_NETDEV_MAX];
        for (i = 0; i < n; i++) memcpy(macs[i], rows[i].mac, 6);
        if (n) netblock_needed((const unsigned char(*)[6])macs, n, need);
        for (i = 0; i < n; i++) if (need[i] || (rows[i].flags & (SD_ND_ROUTER | SD_ND_SELF))) rows[i].cover = 0;
    }
    InterlockedIncrement(&g_block->seq);            /* odd: a reader waits */
    memcpy(g_block->dev, rows, sizeof(SdNetDev) * (size_t)n);
    g_block->n = (unsigned)n;
    g_block->state = state;
    g_block->gw = f && net ? f->gw : 0;
    g_block->at = now;
    g_block->since = net ? net->since : 0;
    g_block->new_at = g_new_at;
    g_block->new_blocked = g_new_blocked;
    memcpy(g_block->new_text, g_new_text, sizeof g_block->new_text);
    g_block->size = (unsigned int)sizeof(SdNetDevs);
    g_block->magic = SD_NETDEV_MAGIC;
    InterlockedIncrement(&g_block->seq);
    netpolicy_apply(NULL);                          /* what of it is to be blocked */
}

/* One look. sweep = every address is asked first (otherwise only what Windows knows by itself). */
static void nd_look(int sweep, long long now) {
    static NdFound found[SD_ND_FOUND];
    static int last_state = -1;
    NdIf f;
    NdNet* net;
    unsigned char gw_mac[6];
    static int last_said = -2;
    int i, n, have_gw = 0, created = 0, learning, fresh_n = 0, asked = 0, told = 0, here = 0, state, said = -2;

    if (!nd_pick(&f)) state = SD_NS_NO_NET;
#ifndef SD_NETDEV_ANY_NETWORK   /* defined by the test only (its VM's network is a public one to Windows) */
    else if (nd_category(&f.id) < 1) state = SD_NS_PUBLIC;      /* public, or Windows would not say: do not ask around */
#endif
    else state = SD_NS_OK;
    if (state != SD_NS_OK) {
        if (state != last_state) sd_log("netdev: %s", state == SD_NS_PUBLIC ? "a public network: its devices are not asked" : "no network to look at");
        last_state = state;
        nd_publish(state, NULL, NULL, now);
        return;
    }
    if (sweep) nd_sweep(&f);
    n = nd_neighbours(&f, found, SD_ND_FOUND, gw_mac, &have_gw);
    if (!have_gw) {                                            /* the way out did not answer: which network this is cannot be told */
        if (last_state != SD_NS_NO_NET) sd_log("netdev: the way out of the network does not answer");
        last_state = SD_NS_NO_NET;
        nd_publish(SD_NS_NO_NET, NULL, NULL, now);
        return;
    }
    net = nd_net(&g_set, gw_mac, now, &created);
    learning = now - net->since < SD_NETDEV_LEARN_SECS;
    for (i = 0; i < g_set.ndev; i++) if (memcmp(g_set.dev[i].net, net->gw, 6) == 0) g_set.dev[i].here = 0;
    nd_note(&g_set, net, f.mac, f.ip, now, 1, NULL);            /* this PC: never a new device */
    for (i = 0; i < n; i++) {
        int fresh = 0;
        if (memcmp(found[i].mac, f.mac, 6) == 0) continue;
        if (nd_note(&g_set, net, found[i].mac, found[i].ip, now, learning, &fresh)) { here++; fresh_n += fresh; }
    }
    /* what the devices say of themselves: with every sweep, and when a new one has turned up
     * (the telling should say what it is) */
    if (sweep || fresh_n) {
        static NdSaid heard[SD_ND_SAID];
        int whole = 0, hn = nd_said_query(heard, SD_ND_SAID, &whole);
        said = hn < 0 ? -1 : nd_said_apply(&g_set, net, heard, hn, whole);
        if (said != last_said) {
            if (said < 0) sd_log("netdev: Windows could not be asked what the devices say of themselves");
            else sd_log("netdev: %d device(s) say what they are", said);
            last_said = said;
        }
    }
    /* names: the ones not told of yet first (the telling should have the name), then the rest */
    for (n = 0; n < 2 && asked < SD_ND_NAMES; n++) {
        for (i = 0; i < g_set.ndev && asked < SD_ND_NAMES; i++) {
            NdKnown* k = &g_set.dev[i];
            if (memcmp(k->net, net->gw, 6) != 0 || !k->here || k->name[0] || memcmp(k->mac, f.mac, 6) == 0) continue;
            if ((n == 0) != (k->told == 0)) continue;
            if (k->asked && now - k->asked < SD_ND_NAME_AGAIN) continue;
            nd_ask_name(k->ip, k->name, sizeof k->name);
            k->asked = now;
            if (k->name[0]) k->ident = 1;
            g_set.dirty = 1;
            asked++;
        }
    }
    for (i = 0; i < g_set.ndev && told < SD_ND_TELL; i++) {
        NdKnown* k = &g_set.dev[i];
        if (k->told || memcmp(k->net, net->gw, 6) != 0) continue;
        if (k->here && !k->asked && !k->name[0]) continue;      /* its name has not been asked for yet: the next look tells */
        if (!nd_tell(k, f.gw)) break;                           /* no room just now: the next look */
        k->told = 1;
        g_set.dirty = 1;
        told++;
    }
    if (created || state != last_state || fresh_n || told)
        sd_log("netdev: %d device(s) on this network%s, %d seen for the first time, %d told of", here + 1,
               created ? " (a network not looked at before: what answers in the first hour is taken for what belongs here)" : "",
               fresh_n, told);
    last_state = state;
    nd_publish(SD_NS_OK, &f, net, now);
    if (sweep) g_set.dirty = 1;                                 /* "last seen", once a sweep */
    if (g_set.dirty && g_path[0]) nd_save(g_path, &g_set);
}

static DWORD WINAPI nd_thread(LPVOID arg) {
    WSADATA wsa;
    int i, since_sweep = SD_ND_SWEEP_SECS, since_read = 0, com;
    (void)arg;
    for (i = 0; i < SD_ND_FIRST_SECS && !g_nd_stop; i++) Sleep(1000);
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 0;
    com = SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    g_set.dev = (NdKnown*)calloc(SD_ND_KNOWN, sizeof(NdKnown));
    if (!g_set.dev) return 0;
    if (g_path[0]) nd_load(g_path, &g_set);
    sd_log("netdev: %d device(s) of %d network(s) on record", g_set.ndev, g_set.nnet);
    g_block = (SdNetDevs*)sd_shared_make(SD_NETDEV_NAME, (unsigned)sizeof(SdNetDevs));
    if (!g_block) sd_log("netdev: the page shows no list of devices");

    while (!g_nd_stop) {
        if (status_monitoring()) {
            if (since_sweep >= SD_ND_SWEEP_SECS) { since_sweep = since_read = 0; nd_look(1, sd_unix_now()); }
            else if (since_read >= SD_ND_READ_SECS) { since_read = 0; nd_look(0, sd_unix_now()); }
        }
        for (i = 0; i < 10 && !g_nd_stop; i++) Sleep(1000);
        since_sweep += 10; since_read += 10;
    }
    if (com) CoUninitialize();
    return 0;
}

void netdev_start(void) {
    static volatile LONG once;
    HANDLE t;
    char* slash;
    if (!g_spool_path[0]) return;
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    sd_copy(g_path, sizeof g_path, g_spool_path);
    slash = strrchr(g_path, '\\');
    if (!slash || (int)(slash - g_path) + 12 >= (int)sizeof g_path) g_path[0] = 0;
    else strcpy(slash + 1, "netdev.tsv");
    t = CreateThread(NULL, 0, nd_thread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

/* ------------------------------ the reader ------------------------------ */

/* What a reader makes of a block, whoever wrote it: its count within bounds, its texts ended
 * and clean, its marks among the ones the page knows. */
static int nd_sane(SdNetDevs* out) {
    unsigned i;
    if (out->magic != SD_NETDEV_MAGIC || out->size != sizeof(SdNetDevs)) return 0;
    if (out->n > SD_NETDEV_MAX) out->n = SD_NETDEV_MAX;
    if (out->state < SD_NS_NONE || out->state > SD_NS_PUBLIC) out->state = SD_NS_NONE;
    if (out->state != SD_NS_OK) out->n = 0;
    out->new_text[sizeof out->new_text - 1] = 0;
    nd_name_clean(out->new_text, out->new_text, sizeof out->new_text);
    for (i = 0; i < out->n; i++) {
        SdNetDev* d = &out->dev[i];
        char url[SD_NETDEV_URLSZ];
        d->name[SD_NETDEV_NAMESZ - 1] = 0; d->vendor[SD_NETDEV_VENDSZ - 1] = 0;
        d->kind[SD_NETDEV_KINDSZ - 1] = 0; d->model[SD_NETDEV_MODELSZ - 1] = 0; d->url[SD_NETDEV_URLSZ - 1] = 0;
        nd_name_clean(d->name, d->name, sizeof d->name);
        nd_name_clean(d->vendor, d->vendor, sizeof d->vendor);
        nd_name_clean(d->kind, d->kind, sizeof d->kind);
        nd_name_clean(d->model, d->model, sizeof d->model);
        memcpy(url, d->url, sizeof url);
        nd_url_ok(url, d->ip, d->url, sizeof d->url);                 /* a link on the page: nothing but the device's own address */
        d->flags &= (SD_ND_ROUTER | SD_ND_SELF | SD_ND_BASE | SD_ND_HERE);
        d->cover &= 7;
    }
    return 1;
}

/* 1 = a monitoring process is there and `out` holds what it found in its last look. As the
 * other blocks (live.c, apps.c): opened and closed each time, a copy counts only when the
 * writer was not at it. The block can be read by whoever is signed in on this PC: it holds
 * what anyone on the network can find out by asking, as this process did. */
int netdev_read(SdNetDevs* out) {
    HANDLE h = OpenFileMappingA(FILE_MAP_READ, FALSE, SD_NETDEV_NAME);
    const SdNetDevs* v;
    int ok = 0, tries;
    if (!h) return 0;
    v = (const SdNetDevs*)MapViewOfFile(h, FILE_MAP_READ, 0, 0, sizeof(SdNetDevs));
    if (v) {
        for (tries = 0; tries < 20 && !ok; tries++) {
            LONG a = v->seq;
            if (!(a & 1)) {
                memcpy(out, v, sizeof *out);
                ok = v->seq == a;
            }
            if (!ok) Sleep(5);
        }
        UnmapViewOfFile(v);
    }
    CloseHandle(h);
    return ok && nd_sane(out);
}

/* ---- as a part (modules.c) ---- */
const SdModule sd_mod_netdev = { "netdev", netdev_start };
