/* netblock.c - devices on the PC's network that this PC is not to talk with.
 *
 * A device is named by its hardware address (it keeps that one when its IP address changes).
 * For each device on the list, the addresses Windows knows it by - IPv4 and IPv6, as the table
 * of neighbours says - are filtered: no new connection to them and none from them (filters of
 * the Windows Filtering Platform, in a session of this process, as the isolation of isolate.c:
 * they exist only while the monitoring process runs, and are gone when it stops or sheepdog is
 * removed). What is cut is the talk between THIS PC and that device: other PCs, and the
 * Internet, are as before. It is no wall around the network - a device that gives itself a new
 * hardware address is another device to this list (and a new one to netdev.c).
 *
 * Following a device's addresses. The table is read every few seconds; an address the device
 * takes later is filtered from the next look on (until then - a few seconds - it is open). An
 * address that is filtered stays filtered when its line leaves the table: with the filter in
 * place this PC no longer asks who has that address, so the line would go, the filter with it,
 * and the device would be let through until it is seen again. It is let go only when the table
 * says another device has the address now. So that the table does say so, the network is asked
 * now and then who has each filtered address (ARP and its IPv6 counterpart: they pass under the
 * filters). After a start the address netdev.c last saw the device at is filtered at once.
 *
 * Never filtered, whoever asks: this PC's own adapters, the way out of the network (the
 * gateways), the name servers and the servers that hand out addresses. A device that is one of
 * them cannot be put on the list by a person; on the contact's list it is kept and left
 * unfiltered for as long as it is one of them. While the network cannot be read, nothing is
 * changed.
 *
 * Three kinds of entries (the first two as in stops.c):
 *   a person's   made at the page of the PC (ask.c: "block <mac>"), only for a device netdev.c
 *                has seen; taken off by that person ("unblock <id>") or by the contact
 *   the contact's (SD_STOP_ALL in the place of a SID) is not made here at all: the management
 *                server says with every heartbeat which devices the organisation blocks on
 *                this PC, and this list is made to match it. Nobody at the PC takes one off.
 *   the rule's   (NB_AUTO in the place of a SID) what netpolicy.c says is to be blocked now: devices
 *                nobody has vouched for. Nobody takes one off here; allowing the device does.
 * All hold for the whole PC - a filter cannot tell who is signed in - so the page shows every
 * entry to everybody at the PC, and the contact's page shows them too (which devices, never
 * who of the PC's people made an entry).
 *
 * <data>\netblock.tsv, one entry a line:  sid  added  mac  name
 * The log never names a device or an address: it says how many, and an entry's id. */
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "sheepdog.h"
#include <initguid.h>
#include <fwpmu.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "fwpuclnt.lib")

#ifdef SD_NETBLOCK_HOOKS
#include SD_NETBLOCK_HOOKS  /* a test replaces the Fwpm* calls here: it must never reach the real ones */
#endif

/* its own provider and sublayer: nothing here hangs on the session of isolate.c */
DEFINE_GUID(NB_PROVIDER_GUID, 0x6b0d3a52, 0x41c7, 0x4f0e, 0x9d, 0x1a, 0x53, 0x8e, 0x27, 0xc4, 0x90, 0x6f);
DEFINE_GUID(NB_SUBLAYER_GUID, 0xc2e8f4a1, 0x7b35, 0x4d69, 0x8a, 0x02, 0x1f, 0x6d, 0xb3, 0x58, 0xe7, 0x24);

#define NB_ADDRS      512       /* addresses filtered at once, all devices together */
#define NB_FILTERS    (NB_ADDRS * 2)
#define NB_NEIGH      512       /* neighbours read */
#ifndef NB_PROBE_MS
#define NB_PROBE_MS   30000     /* who has each filtered address is asked this often */
#endif
#define NB_KEEP       48        /* addresses that are never filtered */
#define NB_OWN        16        /* this PC's adapters */
#ifndef NB_TICK_MS
#define NB_TICK_MS    4000      /* the neighbours are read again this often while something is on the list */
#endif

typedef struct { unsigned char family; unsigned char a[16]; } NbAddr;      /* family 4: a[0..3], as on the wire; 6: all sixteen */
typedef struct { NbAddr at; unsigned char mac[6]; unsigned long ifidx; } NbNeigh;
typedef struct {
    NbNeigh neigh[NB_NEIGH]; int n_neigh;
    NbAddr keep[NB_KEEP];    int n_keep;       /* the ways out, the name servers, the servers that hand out addresses */
    unsigned char own[NB_OWN][6]; int n_own;
} NbEnv;

typedef struct {
    char id[17];
    char sid[SD_SID_SZ];
    unsigned char mac[6];
    long long added;
    char name[SD_NETDEV_NAMESZ];        /* what the device was called when it was put on the list */
    int kept;                           /* 1 = not filtered now: it is something this PC needs (or is this PC) */
    int seeded;                         /* 1 = the address netdev.c last saw it at has been tried */
    NbAddr addr[SD_NB_ADDRS];           /* what is filtered for it now */
    unsigned long ifidx[SD_NB_ADDRS];   /* ...and on which adapter each was seen (0 = not known) */
    int n_addr;
} NbEntry;

static NbEntry  g_nb[SD_NB_MAX];
static int      g_nb_n;
static SRWLOCK  g_nb_lock = SRWLOCK_INIT;       /* the list */
static SRWLOCK  g_nb_apply = SRWLOCK_INIT;      /* the filters: one at a time puts them in place */
static char     g_nb_file[MAX_PATH];
static int      g_nb_loaded, g_nb_owner;
static HANDLE   g_nb_eng;                       /* the dynamic session; NULL = no filters of ours */
static UINT64   g_nb_ids[NB_FILTERS];
static unsigned g_nb_nids;
static NbAddr   g_nb_applied[NB_ADDRS];
static int      g_nb_napplied;
static HANDLE   g_nb_thread, g_nb_evt;
static DWORD    g_nb_last_err;

static void say(char* why, int whysz, const char* fmt, ...) {
    va_list ap;
    if (!why || whysz <= 0) return;
    va_start(ap, fmt);
    vsnprintf(why, (size_t)whysz, fmt, ap);
    va_end(ap);
    why[whysz - 1] = 0;
}

/* in the place of a person's SID: put there by the rule about unknown devices (netpolicy.c) */
#define NB_AUTO "S-1-0-0"

static int for_all(const char* sid) { return strcmp(sid, SD_STOP_ALL) == 0; }
static int by_rule(const char* sid) { return strcmp(sid, NB_AUTO) == 0; }

static int sid_ok(const char* sid) {
    size_t n = sid ? strlen(sid) : 0;
    return n >= 6 && n < SD_SID_SZ && strncmp(sid, "S-1-", 4) == 0 && strspn(sid + 4, "0123456789-") == n - 4;
}

/* "aa:bb:cc:dd:ee:ff", "aa-bb-...", or twelve digits: 1 = a hardware address one device can have */
static int mac_parse(const char* s, unsigned char* mac) {
    int n = 0, half = 0;
    unsigned v = 0;
    for (; *s; s++) {
        int d = (*s >= '0' && *s <= '9') ? *s - '0' : (*s >= 'a' && *s <= 'f') ? *s - 'a' + 10 : (*s >= 'A' && *s <= 'F') ? *s - 'A' + 10 : -1;
        if (d < 0) {
            if ((*s == ':' || *s == '-') && !half && n > 0 && n < 6) continue;
            return 0;
        }
        v = v * 16 + (unsigned)d;
        if (++half == 2) {
            if (n >= 6) return 0;
            mac[n++] = (unsigned char)v;
            v = 0; half = 0;
        }
    }
    if (n != 6 || half) return 0;
    if (mac[0] & 1) return 0;                                           /* an address for many (broadcast, multicast) */
    return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
}

static void make_id(const char* sid, const unsigned char* mac, char* id) {
    unsigned long long h = 1469598103934665603ULL;      /* FNV-1a over who and which device */
    const unsigned char* p;
    int i;
    for (p = (const unsigned char*)sid; *p; p++) { h ^= *p; h *= 1099511628211ULL; }
    h ^= '|'; h *= 1099511628211ULL;
    for (i = 0; i < 6; i++) { h ^= mac[i]; h *= 1099511628211ULL; }
    snprintf(id, 17, "%016llx", h);
}

/* ------------------------------ what the network is like now ------------------------------ */

static int addr_same(const NbAddr* a, const NbAddr* b) {
    return a->family == b->family && memcmp(a->a, b->a, a->family == 4 ? 4 : 16) == 0;
}

/* 1 = a filter for this address is in place now (the caller holds g_nb_apply) */
static int in_place(const NbAddr* a) {
    int i;
    for (i = 0; i < g_nb_napplied; i++) if (addr_same(&g_nb_applied[i], a)) return 1;
    return 0;
}

static void addr_of(const SOCKADDR* sa, NbAddr* out) {
    memset(out, 0, sizeof *out);
    if (sa && sa->sa_family == AF_INET) {
        out->family = 4;
        memcpy(out->a, &((const SOCKADDR_IN*)sa)->sin_addr, 4);
    } else if (sa && sa->sa_family == AF_INET6) {
        out->family = 6;
        memcpy(out->a, &((const SOCKADDR_IN6*)sa)->sin6_addr, 16);
    }
}

static void keep_add(NbEnv* e, const SOCKADDR* sa) {
    NbAddr a;
    int i;
    addr_of(sa, &a);
    if (!a.family) return;
    for (i = 0; i < e->n_keep; i++) if (addr_same(&e->keep[i], &a)) return;
    if (e->n_keep < NB_KEEP) e->keep[e->n_keep++] = a;
}

/* 1 = read: the neighbours Windows knows (each address with the hardware address behind it),
 * what must stay reachable, and this PC's own adapters. 0 = it could not be read. */
static int nb_env_read(NbEnv* e) {
    ULONG size = 48 * 1024, rc = ERROR_BUFFER_OVERFLOW;
    IP_ADAPTER_ADDRESSES* all = NULL;
    IP_ADAPTER_ADDRESSES* a;
    MIB_IPNET_TABLE2* tab = NULL;
    ULONG i;
    int tries;
    memset(e, 0, sizeof *e);
    for (tries = 0; tries < 3 && rc == ERROR_BUFFER_OVERFLOW; tries++) {
        free(all);
        all = (IP_ADAPTER_ADDRESSES*)malloc(size);
        if (!all) return 0;
        rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, NULL, all, &size);
    }
    if (rc != NO_ERROR) { free(all); return 0; }
    for (a = all; a; a = a->Next) {
        IP_ADAPTER_GATEWAY_ADDRESS_LH* g;
        IP_ADAPTER_DNS_SERVER_ADDRESS* d;
        if (a->PhysicalAddressLength == 6 && e->n_own < NB_OWN) memcpy(e->own[e->n_own++], a->PhysicalAddress, 6);
        if (a->OperStatus != IfOperStatusUp) continue;
        for (g = a->FirstGatewayAddress; g; g = g->Next) keep_add(e, g->Address.lpSockaddr);
        for (d = a->FirstDnsServerAddress; d; d = d->Next) keep_add(e, d->Address.lpSockaddr);
        if (a->Dhcpv4Server.lpSockaddr && a->Dhcpv4Server.iSockaddrLength > 0) keep_add(e, a->Dhcpv4Server.lpSockaddr);
        if (a->Dhcpv6Server.lpSockaddr && a->Dhcpv6Server.iSockaddrLength > 0) keep_add(e, a->Dhcpv6Server.lpSockaddr);
    }
    free(all);
    if (GetIpNetTable2(AF_UNSPEC, &tab) != NO_ERROR || !tab) return 0;
    for (i = 0; i < tab->NumEntries && e->n_neigh < NB_NEIGH; i++) {
        const MIB_IPNET_ROW2* r = &tab->Table[i];
        NbNeigh* n;
        if (r->PhysicalAddressLength != 6 || (r->PhysicalAddress[0] & 1)) continue;
        if (!(r->PhysicalAddress[0] | r->PhysicalAddress[1] | r->PhysicalAddress[2] | r->PhysicalAddress[3] | r->PhysicalAddress[4] | r->PhysicalAddress[5])) continue;
        if (r->State != NlnsReachable && r->State != NlnsStale && r->State != NlnsDelay && r->State != NlnsProbe && r->State != NlnsPermanent) continue;
        n = &e->neigh[e->n_neigh];
        addr_of((const SOCKADDR*)&r->Address, &n->at);
        if (!n->at.family) continue;
        memcpy(n->mac, r->PhysicalAddress, 6);
        n->ifidx = r->InterfaceIndex;
        e->n_neigh++;
    }
    FreeMibTable(tab);
    return 1;
}

/* 1 = netdev.c has seen a device with this hardware address on a network of this PC; what it
 * is called, the address it was last seen at (family 0 = none), and *fixed = 1 when it is the
 * way out of the network or this PC itself */
static int nb_known(const unsigned char* mac, char* name, int namesz, NbAddr* last, int* fixed) {
    SdNetDevs* nd = (SdNetDevs*)malloc(sizeof(SdNetDevs));
    unsigned i;
    int found = 0;
    if (name && namesz > 0) name[0] = 0;
    if (last) memset(last, 0, sizeof *last);
    if (fixed) *fixed = 0;
    if (!nd) return 0;
    if (netdev_read(nd)) {
        for (i = 0; i < nd->n && i < SD_NETDEV_MAX && !found; i++) {
            if (memcmp(nd->dev[i].mac, mac, 6) != 0) continue;
            found = 1;
            if (name && namesz > 0) sd_copy(name, namesz, nd->dev[i].name[0] ? nd->dev[i].name : nd->dev[i].vendor);
            if (last && nd->dev[i].ip) { last->family = 4; memcpy(last->a, &nd->dev[i].ip, 4); }
            if (fixed) *fixed = (nd->dev[i].flags & (SD_ND_ROUTER | SD_ND_SELF)) != 0;
        }
    }
    free(nd);
    return found;
}

/* Ask the network who has this address now (ARP, or its IPv6 counterpart). Windows puts the
 * answer into its table of neighbours - that is all this is for: the next look at the table
 * sees whose the address is. It can take a few seconds when nobody answers. */
static void nb_probe(const NbAddr* a, unsigned long ifidx) {
    MIB_IPNET_ROW2 row;
    memset(&row, 0, sizeof row);
    if (a->family == 4) {
        row.Address.Ipv4.sin_family = AF_INET;
        memcpy(&row.Address.Ipv4.sin_addr, a->a, 4);
        if (!ifidx) { DWORD best = 0; if (GetBestInterface(row.Address.Ipv4.sin_addr.s_addr, &best) == NO_ERROR) ifidx = best; }
    } else {
        row.Address.Ipv6.sin6_family = AF_INET6;
        memcpy(&row.Address.Ipv6.sin6_addr, a->a, 16);
    }
    if (!ifidx) return;
    row.InterfaceIndex = ifidx;
    (void)ResolveIpNetEntry2(&row, NULL);
}

/* a test puts its own network in */
#ifdef SD_NB_ENV
static int SD_NB_ENV(NbEnv* e);
#else
#define SD_NB_ENV nb_env_read
#endif
#ifdef SD_NB_KNOWN
static int SD_NB_KNOWN(const unsigned char* mac, char* name, int namesz, NbAddr* last, int* fixed);
#else
#define SD_NB_KNOWN nb_known
#endif
#ifdef SD_NB_PROBE
static void SD_NB_PROBE(const NbAddr* a, unsigned long ifidx);
#else
#define SD_NB_PROBE nb_probe
#endif

static int keep_addr(const NbEnv* e, const NbAddr* a) {
    int i;
    for (i = 0; i < e->n_keep; i++) if (addr_same(&e->keep[i], a)) return 1;
    return 0;
}
static int own_mac(const NbEnv* e, const unsigned char* mac) {
    int i;
    for (i = 0; i < e->n_own; i++) if (memcmp(e->own[i], mac, 6) == 0) return 1;
    return 0;
}
/* the device behind an address this PC needs: the way out, a name server, a server of addresses */
static int keep_mac(const NbEnv* e, const unsigned char* mac) {
    int i;
    for (i = 0; i < e->n_neigh; i++)
        if (memcmp(e->neigh[i].mac, mac, 6) == 0 && keep_addr(e, &e->neigh[i].at)) return 1;
    return 0;
}
/* whose an address is, as the table of neighbours says it now; NULL = it does not say */
static const NbNeigh* owner_of(const NbEnv* e, const NbAddr* a) {
    int i;
    for (i = 0; i < e->n_neigh; i++) if (addr_same(&e->neigh[i].at, a)) return &e->neigh[i];
    return NULL;
}

/* ------------------------------ the file ------------------------------ */

static void save_locked(void) {
    char tmp[MAX_PATH + 8];
    FILE* f;
    int i;
    if (!g_nb_file[0]) return;
    snprintf(tmp, sizeof tmp, "%s.tmp", g_nb_file);
    f = fopen(tmp, "wb");
    if (!f) { sd_log("netblock: the list could not be written (err %lu)", GetLastError()); return; }
    for (i = 0; i < g_nb_n; i++) {
        const NbEntry* e = &g_nb[i];
        fprintf(f, "%s\t%lld\t%02x%02x%02x%02x%02x%02x\t%s\n", e->sid, e->added,
                e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5], e->name);
    }
    fclose(f);
    if (!MoveFileExA(tmp, g_nb_file, MOVEFILE_REPLACE_EXISTING)) sd_log("netblock: the list could not be replaced (err %lu)", GetLastError());
}

static void clean_name(char* s) {      /* one line, no tabs: it is a field of the file */
    for (; *s; s++) if ((unsigned char)*s < 0x20 || *s == 0x7f) *s = ' ';
}

static void load_locked(void) {
    FILE* f;
    char line[SD_SID_SZ + SD_NETDEV_NAMESZ + 96];
    int n = 0, own = 0, org = 0, rule = 0;
    g_nb_loaded = 1;
    g_nb_n = 0;
    if (!g_nb_file[0]) return;
    f = fopen(g_nb_file, "rb");
    if (!f) return;
    while (n < SD_NB_MAX && fgets(line, sizeof line, f)) {
        NbEntry* e = &g_nb[n];
        char* part[4];
        char* p = line;
        size_t l = strlen(line);
        int k, i, dup = 0;
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        for (k = 0; k < 4; k++) {
            part[k] = p;
            if (k < 3) { p = strchr(p, '\t'); if (!p) break; *p++ = 0; }
        }
        if (k < 4) continue;
        memset(e, 0, sizeof *e);
        if (!sid_ok(part[0]) || strlen(part[2]) != 12 || !mac_parse(part[2], e->mac)) continue;
        if (for_all(part[0]) ? org >= SD_NB_ORG : by_rule(part[0]) ? rule >= SD_NB_AUTO : own >= SD_NB_OWN) continue;
        sd_copy(e->sid, sizeof e->sid, part[0]);
        make_id(e->sid, e->mac, e->id);             /* made again: the file's own word for it is not taken */
        for (i = 0; i < n; i++) if (strcmp(g_nb[i].id, e->id) == 0) dup = 1;
        if (dup) continue;
        e->added = _strtoi64(part[1], NULL, 10);
        sd_copy(e->name, sizeof e->name, part[3]);
        clean_name(e->name);
        if (for_all(e->sid)) org++; else if (by_rule(e->sid)) rule++; else own++;
        n++;
    }
    fclose(f);
    g_nb_n = n;
}

/* ------------------------------ the filters ------------------------------ */

static DWORD nb_filter(HANDLE eng, UINT64* ids, unsigned* n, const GUID* layer, const NbAddr* a) {
    FWPM_FILTER0 f;
    FWPM_FILTER_CONDITION0 c;
    FWP_BYTE_ARRAY16 a6;
    UINT64 id = 0;
    DWORD s;
    if (*n >= NB_FILTERS) return ERROR_NOT_ENOUGH_MEMORY;
    memset(&c, 0, sizeof c);
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_EQUAL;
    if (a->family == 4) {
        c.conditionValue.type = FWP_UINT32;             /* host byte order */
        c.conditionValue.uint32 = ((UINT32)a->a[0] << 24) | ((UINT32)a->a[1] << 16) | ((UINT32)a->a[2] << 8) | (UINT32)a->a[3];
    } else {
        memcpy(a6.byteArray16, a->a, sizeof a6.byteArray16);
        c.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        c.conditionValue.byteArray16 = &a6;
    }
    memset(&f, 0, sizeof f);
    f.displayData.name = (wchar_t*)L"sheepdog blocked device";
    f.providerKey = (GUID*)&NB_PROVIDER_GUID;
    f.subLayerKey = NB_SUBLAYER_GUID;
    f.layerKey = *layer;
    f.action.type = FWP_ACTION_BLOCK;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = 8;
    f.numFilterConditions = 1;
    f.filterCondition = &c;
    s = FwpmFilterAdd0(eng, &f, NULL, &id);
    if (s == ERROR_SUCCESS) ids[(*n)++] = id;
    return s;
}

static void nb_close_locked(void) {
    if (g_nb_eng) { FwpmEngineClose0(g_nb_eng); g_nb_eng = NULL; }     /* the session goes, and every filter with it */
    g_nb_nids = 0;
    g_nb_napplied = 0;
}

/* Put the filters for these addresses in place. A set that is in place is replaced inside one
 * transaction: on failure the previous set stays as it was. */
static DWORD nb_install_locked(const NbAddr* want, int n) {
    HANDLE eng = g_nb_eng;
    UINT64 ids[NB_FILTERS];
    unsigned nids = 0, i;
    int fresh = 0, k;
    DWORD s;
    if (n <= 0) { nb_close_locked(); return ERROR_SUCCESS; }
    if (!eng) {
        FWPM_SESSION0 sess;
        memset(&sess, 0, sizeof sess);
        sess.displayData.name = (wchar_t*)L"sheepdog blocked devices";
        sess.flags = FWPM_SESSION_FLAG_DYNAMIC;     /* everything of ours goes when this process does */
        s = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &sess, &eng);
        if (s != ERROR_SUCCESS) return s;
        fresh = 1;
    }
    s = FwpmTransactionBegin0(eng, 0);
    if (s == ERROR_SUCCESS) {
        if (fresh) {
            FWPM_PROVIDER0 prov;
            FWPM_SUBLAYER0 sub;
            memset(&prov, 0, sizeof prov);
            prov.providerKey = NB_PROVIDER_GUID;
            prov.displayData.name = (wchar_t*)L"sheepdog blocked devices";
            s = FwpmProviderAdd0(eng, &prov, NULL);
            if (s == (DWORD)FWP_E_ALREADY_EXISTS) s = ERROR_SUCCESS;
            if (s == ERROR_SUCCESS) {
                memset(&sub, 0, sizeof sub);
                sub.subLayerKey = NB_SUBLAYER_GUID;
                sub.providerKey = (GUID*)&NB_PROVIDER_GUID;
                sub.displayData.name = (wchar_t*)L"sheepdog blocked devices sublayer";
                sub.weight = 0xfffe;
                s = FwpmSubLayerAdd0(eng, &sub, NULL);
                if (s == (DWORD)FWP_E_ALREADY_EXISTS) s = ERROR_SUCCESS;
            }
        } else {
            for (i = 0; i < g_nb_nids && s == ERROR_SUCCESS; i++) {
                s = FwpmFilterDeleteById0(eng, g_nb_ids[i]);
                if (s == (DWORD)FWP_E_FILTER_NOT_FOUND) s = ERROR_SUCCESS;
            }
        }
        /* each address: no connection to it, none from it */
        for (k = 0; k < n && s == ERROR_SUCCESS; k++) {
            s = nb_filter(eng, ids, &nids, want[k].family == 4 ? &FWPM_LAYER_ALE_AUTH_CONNECT_V4 : &FWPM_LAYER_ALE_AUTH_CONNECT_V6, &want[k]);
            if (s == ERROR_SUCCESS)
                s = nb_filter(eng, ids, &nids, want[k].family == 4 ? &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, &want[k]);
        }
        if (s == ERROR_SUCCESS) {
            s = FwpmTransactionCommit0(eng);
            if (s != ERROR_SUCCESS) (void)FwpmTransactionAbort0(eng);
        } else {
            (void)FwpmTransactionAbort0(eng);
        }
    }
    if (s != ERROR_SUCCESS) {
        if (fresh) FwpmEngineClose0(eng);       /* nothing of ours is left behind */
        return s;                               /* not fresh: the old set is intact */
    }
    g_nb_eng = eng;
    g_nb_nids = nids;
    memcpy(g_nb_ids, ids, sizeof g_nb_ids);
    g_nb_napplied = n;
    memcpy(g_nb_applied, want, (size_t)n * sizeof *want);
    return ERROR_SUCCESS;
}

/* The filter engine was restarted, or someone removed our filters: 1 = they are still there. */
static int nb_alive_locked(void) {
    FWPM_FILTER0* f = NULL;
    DWORD s;
    if (!g_nb_eng || !g_nb_nids) return 0;
    s = FwpmFilterGetById0(g_nb_eng, g_nb_ids[0], &f);
    if (s == ERROR_SUCCESS) { if (f) FwpmFreeMemory0((void**)&f); return 1; }
    return 0;
}

static int addr_order(const void* p, const void* q) { return memcmp(p, q, sizeof(NbAddr)); }

/* Look at the network and make the filters match the list. Returns a Windows error, 0 = in
 * place (or nothing to do). */
static DWORD nb_reconcile(void) {
    NbEnv* env;
    NbAddr want[NB_ADDRS];
    int n = 0, entries, i, j, k, changed = 0, kept = 0, pass;
    DWORD s = ERROR_SUCCESS;
    if (!g_nb_owner) return ERROR_SUCCESS;
    env = (NbEnv*)malloc(sizeof *env);
    if (!env) return ERROR_NOT_ENOUGH_MEMORY;
    AcquireSRWLockExclusive(&g_nb_apply);
    AcquireSRWLockShared(&g_nb_lock);
    entries = g_nb_n;
    ReleaseSRWLockShared(&g_nb_lock);
    if (!entries) {
        if (g_nb_eng) { nb_close_locked(); changed = 1; }
    } else if (!SD_NB_ENV(env)) {
        s = ERROR_NOT_READY;            /* the network cannot be read: what is in place stays, nothing is added */
    } else {
        memset(want, 0, sizeof want);
        AcquireSRWLockExclusive(&g_nb_lock);
        for (i = 0; i < g_nb_n; i++) {
            NbEntry* e = &g_nb[i];
            NbAddr was[SD_NB_ADDRS];
            unsigned long was_if[SD_NB_ADDRS];
            int n_was = e->n_addr;
            memcpy(was, e->addr, sizeof was);
            memcpy(was_if, e->ifidx, sizeof was_if);
            e->n_addr = 0;
            e->kept = own_mac(env, e->mac) || keep_mac(env, e->mac);
            if (e->kept) { kept++; continue; }
            /* where the table says the device is now */
            for (j = 0; j < env->n_neigh && e->n_addr < SD_NB_ADDRS; j++) {
                const NbNeigh* nb = &env->neigh[j];
                int have = 0;
                if (memcmp(nb->mac, e->mac, 6) != 0 || keep_addr(env, &nb->at)) continue;
                for (k = 0; k < e->n_addr; k++) if (addr_same(&e->addr[k], &nb->at)) have = 1;
                if (have) continue;
                e->ifidx[e->n_addr] = nb->ifidx;
                e->addr[e->n_addr++] = nb->at;
            }
            /* ...and where it was: an address stays until the table says another device has it */
            for (j = 0; j < n_was && e->n_addr < SD_NB_ADDRS; j++) {
                const NbNeigh* who = owner_of(env, &was[j]);
                int have = 0;
                if (who || keep_addr(env, &was[j])) continue;      /* its own line was taken above; somebody else's lets it go */
                for (k = 0; k < e->n_addr; k++) if (addr_same(&e->addr[k], &was[j])) have = 1;
                if (have) continue;
                e->ifidx[e->n_addr] = was_if[j];
                e->addr[e->n_addr++] = was[j];
            }
            /* nothing yet (the monitoring process has just started): where netdev.c last saw it */
            if (!e->n_addr && !e->seeded) {
                NbAddr last;
                int fixed = 0;
                e->seeded = 1;
                if (SD_NB_KNOWN(e->mac, NULL, 0, &last, &fixed) && last.family && !fixed && !keep_addr(env, &last) && !owner_of(env, &last)) {
                    e->ifidx[0] = 0;
                    e->addr[e->n_addr++] = last;
                }
            }
        }
        /* what somebody put on the list first, then the rule's, while there is room */
        for (pass = 0; pass < 2; pass++) {
            for (i = 0; i < g_nb_n; i++) {
                const NbEntry* e = &g_nb[i];
                if (e->kept || by_rule(e->sid) != pass) continue;
                for (j = 0; j < e->n_addr; j++) {
                    int have = 0;
                    for (k = 0; k < n; k++) if (addr_same(&want[k], &e->addr[j])) have = 1;
                    if (!have && n < NB_ADDRS) want[n++] = e->addr[j];
                }
            }
        }
        ReleaseSRWLockExclusive(&g_nb_lock);
        qsort(want, (size_t)n, sizeof want[0], addr_order);
        if (n != g_nb_napplied || memcmp(want, g_nb_applied, (size_t)n * sizeof want[0]) != 0 || (n && !nb_alive_locked())) {
            if (n && g_nb_eng && !nb_alive_locked()) nb_close_locked();     /* the engine was restarted: begin again */
            s = nb_install_locked(want, n);
            changed = s == ERROR_SUCCESS;
        }
    }
    if (s != ERROR_SUCCESS && s != g_nb_last_err) sd_log("netblock: the filters could not be put in place (Windows error 0x%08lx); trying again", s);
    else if (changed) sd_log("netblock: %d device(s) on the list, %d address(es) filtered%s", entries, g_nb_napplied, kept ? " (a device this PC needs is left alone)" : "");
    g_nb_last_err = s;
    ReleaseSRWLockExclusive(&g_nb_apply);
    free(env);
    return s;
}

static void nb_wake(void) { if (g_nb_evt) SetEvent(g_nb_evt); }

/* Ask the network who has each address that is filtered now (no lock is held meanwhile: an
 * address nobody answers for takes seconds). How many were asked about. */
static int nb_probe_round(void) {
    NbAddr at[NB_ADDRS];
    unsigned long on[NB_ADDRS];
    int n = 0, i, j;
    ULONGLONG looked = GetTickCount64();
    AcquireSRWLockShared(&g_nb_lock);
    for (i = 0; i < g_nb_n; i++)
        for (j = 0; j < g_nb[i].n_addr && n < NB_ADDRS; j++) { at[n] = g_nb[i].addr[j]; on[n++] = g_nb[i].ifidx[j]; }
    ReleaseSRWLockShared(&g_nb_lock);
    for (i = 0; i < n; i++) {
        SD_NB_PROBE(&at[i], on[i]);
        /* many that are away take minutes: a device that moves meanwhile is followed all the same */
        if (GetTickCount64() - looked >= NB_TICK_MS) { nb_reconcile(); looked = GetTickCount64(); }
    }
    return n;
}

static DWORD WINAPI nb_thread(LPVOID arg) {
    ULONGLONG asked = 0;
    int woken = 1;
    (void)arg;
    for (;;) {
        int entries;
        nb_reconcile();
        AcquireSRWLockShared(&g_nb_lock);
        entries = g_nb_n;
        ReleaseSRWLockShared(&g_nb_lock);
        if (entries && (woken || GetTickCount64() - asked >= NB_PROBE_MS)) {
            if (nb_probe_round()) nb_reconcile();
            asked = GetTickCount64();
        }
        woken = WaitForSingleObject(g_nb_evt, entries ? NB_TICK_MS : INFINITE) == WAIT_OBJECT_0;
    }
}

/* tests: the list lives in this file, and this process holds the filters */
void netblock_begin(const char* file) {
    AcquireSRWLockExclusive(&g_nb_lock);
    sd_copy(g_nb_file, sizeof g_nb_file, file);
    load_locked();
    g_nb_owner = 1;
    ReleaseSRWLockExclusive(&g_nb_lock);
}

/* the monitoring process: <data>\netblock.tsv, beside the upload queue */
void netblock_start(void) {
    char file[MAX_PATH], *slash;
    if (g_nb_loaded || !g_spool_path[0]) return;
    sd_copy(file, sizeof file, g_spool_path);
    slash = strrchr(file, '\\');
    if (!slash || (int)(slash - file) + 16 >= (int)sizeof file) return;
    strcpy(slash + 1, "netblock.tsv");
    netblock_begin(file);
    if (g_nb_n) sd_log("netblock: %d device(s) on the list", g_nb_n);
    g_nb_evt = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (g_nb_evt && !g_nb_thread) g_nb_thread = CreateThread(NULL, 0, nb_thread, NULL, 0, NULL);
}

/* ------------------------------ the list ------------------------------ */

static int count_own(void) {
    int i, n = 0;
    for (i = 0; i < g_nb_n; i++) if (!for_all(g_nb[i].sid) && !by_rule(g_nb[i].sid)) n++;
    return n;
}

/* a person at the PC puts a device on the list. 0 = on it. */
int netblock_add(const char* sid, const char* mac_text, char* why, int whysz) {
    unsigned char mac[6];
    char name[SD_NETDEV_NAMESZ], id[17];
    NbEnv* env;
    int i, refuse = 0, addrs = 0, fixed = 0;
    DWORD s;
    if (!g_nb_owner || !sid_ok(sid) || for_all(sid) || by_rule(sid) || !mac_text || !mac_parse(mac_text, mac)) { say(why, whysz, "netblock: bad request"); return -1; }
    if (!SD_NB_KNOWN(mac, name, sizeof name, NULL, &fixed)) { say(why, whysz, "netblock: not a device of this network"); return -1; }
    env = (NbEnv*)malloc(sizeof *env);
    if (!env) { say(why, whysz, "netblock: out of memory"); return -1; }
    if (!SD_NB_ENV(env)) refuse = 3;                    /* which devices this PC needs cannot be told now */
    else if (own_mac(env, mac)) refuse = 1;
    else if (fixed || keep_mac(env, mac)) refuse = 2;
    free(env);
    if (refuse) {
        say(why, whysz, refuse == 1 ? "netblock: this PC itself" : refuse == 2 ? "netblock: the way out of the network" : "netblock: the network cannot be read now");
        return -1;
    }
    make_id(sid, mac, id);
    clean_name(name);
    AcquireSRWLockExclusive(&g_nb_lock);
    for (i = 0; i < g_nb_n; i++) if (strcmp(g_nb[i].id, id) == 0) break;
    if (i < g_nb_n) refuse = 1;
    else if (count_own() >= SD_NB_OWN || g_nb_n >= SD_NB_MAX) refuse = 2;
    else {
        NbEntry* e = &g_nb[g_nb_n];
        memset(e, 0, sizeof *e);
        sd_copy(e->id, sizeof e->id, id);
        sd_copy(e->sid, sizeof e->sid, sid);
        memcpy(e->mac, mac, 6);
        e->added = sd_unix_now();
        sd_copy(e->name, sizeof e->name, name);
        g_nb_n++;
        save_locked();
    }
    ReleaseSRWLockExclusive(&g_nb_lock);
    if (refuse) { say(why, whysz, refuse == 1 ? "netblock: already on the list" : "netblock: list is full"); return -1; }
    s = nb_reconcile();
    nb_wake();
    AcquireSRWLockShared(&g_nb_apply);
    AcquireSRWLockShared(&g_nb_lock);
    for (i = 0; i < g_nb_n; i++) {
        int k;
        if (strcmp(g_nb[i].id, id) != 0) continue;
        for (k = 0; k < g_nb[i].n_addr; k++) addrs += in_place(&g_nb[i].addr[k]);
    }
    ReleaseSRWLockShared(&g_nb_lock);
    ReleaseSRWLockShared(&g_nb_apply);
    if (s != ERROR_SUCCESS) say(why, whysz, "netblock: on %s addrs=%d err=0x%08lx", id, addrs, s);      /* on the list: it is tried again */
    else say(why, whysz, "netblock: on %s addrs=%d", id, addrs);
    return 0;
}

/* an entry comes off: only its own maker takes it off. The contact's entries are not taken off
 * here (the server's list is what counts for them), and the contact does not take a person's
 * off either: what a person of this PC blocked is not told to the server at all. */
int netblock_remove(const char* by, const char* id, char* why, int whysz) {
    int i, refuse = 0;
    if (!g_nb_owner || !sid_ok(by) || !id || strlen(id) != 16 || strspn(id, "0123456789abcdef") != 16) { say(why, whysz, "netblock: bad request"); return -1; }
    AcquireSRWLockExclusive(&g_nb_lock);
    for (i = 0; i < g_nb_n; i++) if (strcmp(g_nb[i].id, id) == 0) break;
    if (i >= g_nb_n) refuse = 1;
    else if (for_all(g_nb[i].sid)) refuse = 2;
    else if (by_rule(g_nb[i].sid)) refuse = 3;
    else if (strcmp(g_nb[i].sid, by) != 0) refuse = 3;
    else {
        memmove(&g_nb[i], &g_nb[i + 1], (size_t)(g_nb_n - i - 1) * sizeof g_nb[0]);
        g_nb_n--;
        save_locked();
    }
    ReleaseSRWLockExclusive(&g_nb_lock);
    if (refuse) {
        say(why, whysz, refuse == 1 ? "netblock: not on the list" : refuse == 2 ? "netblock: the contact's entry" : "netblock: not yours to take off");
        return -1;
    }
    nb_reconcile();
    nb_wake();
    say(why, whysz, "netblock: off %s", id);
    return 0;
}

/* The contact's list as the management server has it for this PC: hardware addresses, twelve
 * digits each, with spaces between ("" = none). This PC's copy is made to match. The count of
 * entries that came or went. */
int netblock_sync_org(const char* macs) {
    unsigned char want[SD_NB_ORG][6];
    int n = 0, i, j, changed = 0;
    const char* p = macs ? macs : "";
    if (!g_nb_owner) return 0;
    while (*p) {
        char one[16];
        int k = 0;
        while (*p == ' ') p++;
        while (*p && *p != ' ' && k < (int)sizeof one - 1) one[k++] = *p++;
        one[k] = 0;
        while (*p && *p != ' ') p++;                    /* a word too long to be one: skipped whole */
        if (k == 12 && n < SD_NB_ORG && mac_parse(one, want[n])) {
            for (j = 0; j < n; j++) if (memcmp(want[j], want[n], 6) == 0) break;
            if (j == n) n++;
        }
    }
    AcquireSRWLockExclusive(&g_nb_lock);
    for (i = 0; i < g_nb_n; ) {
        if (!for_all(g_nb[i].sid)) { i++; continue; }
        for (j = 0; j < n; j++) if (memcmp(want[j], g_nb[i].mac, 6) == 0) break;
        if (j < n) { i++; continue; }
        memmove(&g_nb[i], &g_nb[i + 1], (size_t)(g_nb_n - i - 1) * sizeof g_nb[0]);
        g_nb_n--;
        changed++;
    }
    for (j = 0; j < n; j++) {
        NbEntry* e;
        for (i = 0; i < g_nb_n; i++) if (for_all(g_nb[i].sid) && memcmp(g_nb[i].mac, want[j], 6) == 0) break;
        if (i < g_nb_n || g_nb_n >= SD_NB_MAX) continue;
        e = &g_nb[g_nb_n];
        memset(e, 0, sizeof *e);
        sd_copy(e->sid, sizeof e->sid, SD_STOP_ALL);
        memcpy(e->mac, want[j], 6);
        make_id(e->sid, e->mac, e->id);
        e->added = sd_unix_now();
        g_nb_n++;
        changed++;
    }
    if (changed) save_locked();
    ReleaseSRWLockExclusive(&g_nb_lock);
    if (changed) {
        /* what a device is called, when netdev.c has seen it (asked outside the lock: it reads another block) */
        for (j = 0; j < n; j++) {
            char name[SD_NETDEV_NAMESZ];
            if (!SD_NB_KNOWN(want[j], name, sizeof name, NULL, NULL) || !name[0]) continue;
            clean_name(name);
            AcquireSRWLockExclusive(&g_nb_lock);
            for (i = 0; i < g_nb_n; i++)
                if (for_all(g_nb[i].sid) && memcmp(g_nb[i].mac, want[j], 6) == 0 && !g_nb[i].name[0]) sd_copy(g_nb[i].name, sizeof g_nb[i].name, name);
            ReleaseSRWLockExclusive(&g_nb_lock);
        }
        AcquireSRWLockExclusive(&g_nb_lock);
        save_locked();
        ReleaseSRWLockExclusive(&g_nb_lock);
        sd_log("netblock: the contact's list changed (%d entr%s came or went)", changed, changed == 1 ? "y" : "ies");
        nb_reconcile();
        nb_wake();
    }
    return changed;
}

/* What the rule about unknown devices blocks now (netpolicy.c): the rule's entries are made to
 * match, everybody else's stay. The count of entries that came or went. */
int netblock_sync_auto(const unsigned char (*macs)[6], int n) {
    int i, j, k, changed = 0;
    if (!g_nb_owner) return 0;
    if (n > SD_NB_AUTO) n = SD_NB_AUTO;
    AcquireSRWLockExclusive(&g_nb_lock);
    for (i = 0; i < g_nb_n; ) {
        for (j = 0; j < n; j++) if (memcmp(macs[j], g_nb[i].mac, 6) == 0) break;
        if (!by_rule(g_nb[i].sid) || j < n) { i++; continue; }
        memmove(&g_nb[i], &g_nb[i + 1], (size_t)(g_nb_n - i - 1) * sizeof g_nb[0]);
        g_nb_n--;
        changed++;
    }
    for (j = 0; j < n; j++) {
        NbEntry* e;
        for (i = 0; i < g_nb_n; i++) if (by_rule(g_nb[i].sid) && memcmp(g_nb[i].mac, macs[j], 6) == 0) break;
        if (i < g_nb_n || g_nb_n >= SD_NB_MAX) continue;
        for (k = 0; k < j; k++) if (memcmp(macs[k], macs[j], 6) == 0) break;
        if (k < j) continue;
        e = &g_nb[g_nb_n++];
        memset(e, 0, sizeof *e);
        sd_copy(e->sid, sizeof e->sid, NB_AUTO);
        memcpy(e->mac, macs[j], 6);
        make_id(e->sid, e->mac, e->id);
        e->added = sd_unix_now();
        changed++;
    }
    if (changed) save_locked();
    ReleaseSRWLockExclusive(&g_nb_lock);
    if (changed) { nb_reconcile(); nb_wake(); }
    return changed;
}

/* Which of these devices this PC needs (itself, the way out, a name server, a server of
 * addresses): no rule is held against them. While the network cannot be read: none is marked -
 * the filters leave them alone all the same. */
void netblock_needed(const unsigned char (*macs)[6], int n, unsigned char* out) {
    NbEnv* env = (NbEnv*)malloc(sizeof *env);
    int i;
    memset(out, 0, (size_t)n);
    if (env && SD_NB_ENV(env)) for (i = 0; i < n; i++) out[i] = (unsigned char)(own_mac(env, macs[i]) || keep_mac(env, macs[i]));
    free(env);
}

static int addr_text(const NbAddr* a, char* out, int outsz) {
    if (a->family == 4) return snprintf(out, (size_t)outsz, "%u.%u.%u.%u", a->a[0], a->a[1], a->a[2], a->a[3]);
    out[0] = 0;
    if (!inet_ntop(AF_INET6, (void*)a->a, out, (size_t)outsz)) out[0] = 0;
    return (int)strlen(out);
}

/* Every entry of this PC, as JSON, for the one who looks: w = 0 theirs, 1 the contact's, 2
 * somebody else's of this PC, 3 the rule's about unknown devices (viewer SD_STOP_ALL - the
 * contact's page - sees 1, and 3 while the rule is the contact's own). x = 1: not filtered now,
 * the PC needs that device. a = the addresses that have a filter in place now. Its length. */
int netblock_json_for(const char* viewer, char* out, int cap) {
    int i, k, len = 0, contact = viewer && for_all(viewer), rule_too = !contact || netpolicy_by_org();
    if (cap < 3) { if (cap > 0) out[0] = 0; return 0; }
    out[len++] = '[';
    AcquireSRWLockShared(&g_nb_apply);
    AcquireSRWLockShared(&g_nb_lock);
    for (i = 0; i < g_nb_n; i++) {
        const NbEntry* e = &g_nb[i];
        char esc[SD_NETDEV_NAMESZ * 6 + 8], one[64];
        int w = for_all(e->sid) ? 1 : by_rule(e->sid) ? 3 : (viewer && strcmp(e->sid, viewer) == 0) ? 0 : 2;
        if (w == 3 ? !rule_too || e->kept : w != 1 && contact) continue;      /* for the contact (the management server): what is the contact's own */
        if (cap - len < (int)sizeof esc + SD_NB_ADDRS * 50 + 160) break;       /* always room to close the list */
        sd_json_escape(esc, sizeof esc, e->name);
        len += snprintf(out + len, (size_t)(cap - len), "%s{\"i\":\"%s\",\"m\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"n\":\"%s\",\"t\":%lld,\"w\":%d,\"x\":%d,\"a\":[",
                        len > 1 ? "," : "", e->id, e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5], esc, e->added, w, e->kept ? 1 : 0);
        {
            int shown = 0;
            for (k = 0; k < e->n_addr; k++) {
                if (!in_place(&e->addr[k])) continue;           /* found, but the filter is not there (yet) */
                addr_text(&e->addr[k], one, sizeof one);
                len += snprintf(out + len, (size_t)(cap - len), "%s\"%s\"", shown++ ? "," : "", one);
            }
        }
        len += snprintf(out + len, (size_t)(cap - len), "]}");
    }
    ReleaseSRWLockShared(&g_nb_lock);
    ReleaseSRWLockShared(&g_nb_apply);
    out[len++] = ']';
    out[len] = 0;
    return len;
}

/* ------------------------------ as a part (modules.c) ------------------------------ */

/* the server's answer to a heartbeat carries the contact's list for this PC ("netblock":"<mac> <mac> ...").
 * A server that does not know of it says nothing, and nothing is changed. */
static void netblock_on_heartbeat(const char* answer, const char* server, const char* key) {
    char macs[SD_NB_ORG * 13 + 16];
    size_t n = answer ? strlen(answer) : 0;
    (void)server; (void)key;
    while (n && (answer[n - 1] == ' ' || answer[n - 1] == '\r' || answer[n - 1] == '\n' || answer[n - 1] == '\t')) n--;
    if (!n || answer[n - 1] != '}') return;             /* an answer that was cut short is no list: half of one would take entries off */
    if (sd_json_str(answer, "netblock", macs, sizeof macs)) netblock_sync_org(macs);
}

/* the person at the PC, from its page (ask.c) */
static int netblock_ask_block(const SdAsk* a, char* why, int cap) {
    char no[80];
    int rc = netblock_add(a->sid, a->what, why, cap);
    if (rc == 0) (void)netpolicy_unallow(a->what, no, sizeof no);     /* what is blocked is not allowed as well */
    return rc;
}
static int netblock_ask_unblock(const SdAsk* a, char* why, int cap) {
    char mac[13] = "", no[80];
    int i, rc;
    AcquireSRWLockShared(&g_nb_lock);
    for (i = 0; i < g_nb_n; i++)
        if (strcmp(g_nb[i].id, a->what) == 0)
            snprintf(mac, sizeof mac, "%02x%02x%02x%02x%02x%02x", g_nb[i].mac[0], g_nb[i].mac[1], g_nb[i].mac[2], g_nb[i].mac[3], g_nb[i].mac[4], g_nb[i].mac[5]);
    ReleaseSRWLockShared(&g_nb_lock);
    rc = netblock_remove(a->sid, a->what, why, cap);
    /* "unblock" means "let it through": the rule about unknown devices is not to block it again */
    if (rc == 0 && mac[0]) (void)netpolicy_allow(mac, no, sizeof no);
    return rc;
}
/* "blocks": the list as this person sees it, one line of JSON (the page asks with its list of devices) */
static int netblock_ask_blocks(const SdAsk* a, char* out, int cap) {
    int len = netblock_json_for(a->sid, out, cap - 2);
    out[len++] = '\n';
    out[len] = 0;
    return len;
}

static const SdAskVerb NETBLOCK_ASKS[] = {
    { "blocks", SD_ASK_SAY, netblock_ask_blocks },
    { "block", SD_ASK_DO, netblock_ask_block },
    { "unblock", SD_ASK_DO, netblock_ask_unblock },
    { NULL, 0, NULL }
};
const SdModule sd_mod_netblock = { "netblock", netblock_start, NULL, NULL, netblock_on_heartbeat, NULL, NETBLOCK_ASKS };
