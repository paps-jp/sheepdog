/* Host isolation, done by the agent service itself with filters of the Windows
 * Filtering Platform (WFP). No kernel driver is involved.
 *
 * Who holds the filters
 *   One dynamic WFP session of the service process holds everything. When the
 *   service stops, crashes or is removed, Windows deletes every filter with the
 *   session: the failure mode is "network open", never "network stuck closed",
 *   and removing sheepdog always gives the network back.
 *
 * What survives a restart
 *   The wish to be isolated is a number in the registry ("Isolate", beside the
 *   server address; only SYSTEM and Administrators can write there). The
 *   service reads it when it starts and puts the filters back. Between the
 *   start of Windows and the start of the service the network is open.
 *
 * The filter set, in our own sublayer:
 *   weight ISO_W_BLOCK   block every new flow, in and out, IPv4 and IPv6
 *   weight ISO_W_PERMIT  loopback; DHCP and IPv6 neighbor discovery; DNS;
 *                        the management server's addresses (TCP, its port)
 *   A permit here only wins over OUR block: a block from another sublayer
 *   (Windows Firewall) still applies. Adding filters at the ALE authorize
 *   layers is a policy change, so existing flows are re-authorized on their
 *   next packet and hit the block as well.
 *
 * Other processes ("sheepdog isolate on|off") never touch WFP: they write the
 * record and wait for the service to act on it. The service looks at the record
 * every couple of seconds; a named event only makes it look sooner. Nothing
 * depends on that event: any user can create an object of that name first, so
 * a signal on it means "look at the record" and nothing else.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <sddl.h>
#include <initguid.h>
#include <fwpmu.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "fwpuclnt.lib")

#ifdef SD_ISOLATE_HOOKS
#include SD_ISOLATE_HOOKS   /* a test replaces the Fwpm* and name lookup calls here: it must never reach the real ones */
#endif

/* Not the driver's GUIDs: an older driver build may hold a sublayer of its own. */
DEFINE_GUID(ISO_PROVIDER_GUID, 0xfa20a87f, 0x0aa0, 0x4528, 0xaa, 0xe7, 0xaa, 0x4b, 0x1d, 0xf0, 0xfe, 0xc1);
DEFINE_GUID(ISO_SUBLAYER_GUID, 0x13186d0c, 0x637a, 0x4b89, 0x9b, 0xb6, 0x47, 0xbb, 0xcc, 0x3c, 0xad, 0x34);

#define ISO_MAX_EP      16
#define ISO_MAX_FILTERS 40
#define ISO_W_BLOCK     1   /* weight range of the catch-all block */
#define ISO_W_PERMIT    8   /* weight range of the exceptions (wins inside our sublayer) */
#ifndef ISO_EVENT_NAME
#define ISO_EVENT_NAME  "Global\\sheepdog-isolate"
#define ISO_EVENT_SDDL  "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
#endif
#ifndef ISO_TICK_MS
#define ISO_TICK_MS     60000   /* look at the server's addresses and at the filters this often */
#endif
#ifndef ISO_RETRY_MS
#define ISO_RETRY_MS    5000    /* wanted but not in place (the filter engine is not up yet): try again */
#endif
#ifndef ISO_POLL_MS
#define ISO_POLL_MS     2000    /* how often the service looks at the record */
#endif
#ifndef ISO_STOP_WAIT_MS
#define ISO_STOP_WAIT_MS 10000  /* how long stopping waits for the watching thread */
#endif
#ifndef ISO_ANSWER_MS
#define ISO_ANSWER_MS   20000   /* how long another process waits for the service to act */
#endif

/* the record, under HKLM\SOFTWARE\sheepdog */
#define REG_WANTED  "Isolate"          /* 1 = this PC is to be isolated */
#define REG_SEQ     "IsolateSeq"       /* written by whoever asks */
#define REG_ACK     "IsolateAck"       /* the service: the request it has acted on */
#define REG_APPLIED "IsolateApplied"   /* the service: 1 = the filters are in place */
#define REG_ERROR   "IsolateError"     /* the service: Windows error of the last attempt, 0 = none */

typedef struct {
    unsigned char  family;      /* 4 or 6 */
    unsigned char  protocol;    /* 6 = TCP */
    unsigned short port;        /* host byte order */
    unsigned char  addr[16];    /* network byte order; IPv4 in the first 4 bytes */
} IsoEp;

static CRITICAL_SECTION g_cs;
static int     g_cs_ready;
static int     g_owner;                  /* this process holds the filters (the service) */
static HANDLE  g_eng;                    /* the dynamic session; NULL = no filters of ours */
static UINT64  g_ids[ISO_MAX_FILTERS];
static unsigned g_nids;
static IsoEp   g_eps[ISO_MAX_EP];        /* the allow list in place */
static unsigned g_neps;
static int     g_shown = -1;             /* what status.json was last told */
static int     g_pending;                /* wanted, but not in place */
static int     g_soon;                   /* look again in seconds: not in place, or no server address yet */
static int     g_stopping;               /* isolate_stop has begun */
static DWORD   g_last_err;               /* the failure last written to the log */
static unsigned g_err_repeats;
static HANDLE  g_thread, g_stop_evt, g_changed_evt;

/* ------------------------------ the filter set ------------------------------ */

static void cond_u8(FWPM_FILTER_CONDITION0* c, const GUID* field, UINT8 v) {
    c->fieldKey = *field;
    c->matchType = FWP_MATCH_EQUAL;
    c->conditionValue.type = FWP_UINT8;
    c->conditionValue.uint8 = v;
}

static void cond_u16(FWPM_FILTER_CONDITION0* c, const GUID* field, UINT16 v) {
    c->fieldKey = *field;
    c->matchType = FWP_MATCH_EQUAL;
    c->conditionValue.type = FWP_UINT16;
    c->conditionValue.uint16 = v;
}

static DWORD wfp_add(HANDLE eng, UINT64* ids, unsigned* n, const GUID* layer, FWP_ACTION_TYPE action,
                     UINT8 weight, FWPM_FILTER_CONDITION0* conds, UINT32 nconds) {
    FWPM_FILTER0 f;
    UINT64 id = 0;
    DWORD s;
    if (*n >= ISO_MAX_FILTERS) return ERROR_NOT_ENOUGH_MEMORY;
    memset(&f, 0, sizeof f);
    f.displayData.name = (wchar_t*)L"sheepdog isolate";
    f.providerKey = (GUID*)&ISO_PROVIDER_GUID;
    f.subLayerKey = ISO_SUBLAYER_GUID;
    f.layerKey = *layer;
    f.action.type = action;
    f.weight.type = FWP_UINT8;      /* weight range; the engine orders inside it */
    f.weight.uint8 = weight;
    f.numFilterConditions = nconds;
    f.filterCondition = nconds ? conds : NULL;
    s = FwpmFilterAdd0(eng, &f, NULL, &id);
    if (s == ERROR_SUCCESS) ids[(*n)++] = id;
    return s;
}

/* add the whole set (inside the caller's transaction) */
static DWORD wfp_add_set(HANDLE eng, UINT64* ids, unsigned* n, const IsoEp* ep, unsigned nep) {
    const GUID* const C4 = &FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    const GUID* const R4 = &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    const GUID* const C6 = &FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    const GUID* const R6 = &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    const GUID* all[4];
    FWPM_FILTER_CONDITION0 c[3];
    FWP_RANGE0 nd;
    DWORD s;
    unsigned i;

    all[0] = C4; all[1] = R4; all[2] = C6; all[3] = R6;

    /* 1) block everything */
    for (i = 0; i < 4; i++) {
        s = wfp_add(eng, ids, n, all[i], FWP_ACTION_BLOCK, ISO_W_BLOCK, NULL, 0);
        if (s != ERROR_SUCCESS) return s;
    }

    /* 2) loopback: the local status page and other same-machine traffic */
    memset(c, 0, sizeof c);
    c[0].fieldKey = FWPM_CONDITION_FLAGS;
    c[0].matchType = FWP_MATCH_FLAGS_ALL_SET;
    c[0].conditionValue.type = FWP_UINT32;
    c[0].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    for (i = 0; i < 4; i++) {
        s = wfp_add(eng, ids, n, all[i], FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 1);
        if (s != ERROR_SUCCESS) return s;
    }

    /* 3) address configuration: without it the lease runs out during a long
     *    isolation and the machine cannot come back even after the release.
     *    DHCPv4: client 68 <-> server 67 */
    memset(c, 0, sizeof c);
    cond_u8 (&c[0], &FWPM_CONDITION_IP_PROTOCOL, 17);
    cond_u16(&c[1], &FWPM_CONDITION_IP_LOCAL_PORT, 68);
    cond_u16(&c[2], &FWPM_CONDITION_IP_REMOTE_PORT, 67);
    s = wfp_add(eng, ids, n, C4, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 3);
    if (s != ERROR_SUCCESS) return s;
    s = wfp_add(eng, ids, n, R4, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 3);
    if (s != ERROR_SUCCESS) return s;

    /* DHCPv6: client 546 <-> server 547 */
    cond_u16(&c[1], &FWPM_CONDITION_IP_LOCAL_PORT, 546);
    cond_u16(&c[2], &FWPM_CONDITION_IP_REMOTE_PORT, 547);
    s = wfp_add(eng, ids, n, C6, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 3);
    if (s != ERROR_SUCCESS) return s;
    s = wfp_add(eng, ids, n, R6, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 3);
    if (s != ERROR_SUCCESS) return s;

    /* IPv6 router / neighbor discovery: ICMPv6 types 133-136. At the ALE
     * layers the ICMP type is carried in the local-port field. */
    memset(c, 0, sizeof c);
    memset(&nd, 0, sizeof nd);
    nd.valueLow.type = FWP_UINT16;  nd.valueLow.uint16 = 133;
    nd.valueHigh.type = FWP_UINT16; nd.valueHigh.uint16 = 136;
    cond_u8(&c[0], &FWPM_CONDITION_IP_PROTOCOL, 58);
    c[1].fieldKey = FWPM_CONDITION_ICMP_TYPE;
    c[1].matchType = FWP_MATCH_RANGE;
    c[1].conditionValue.type = FWP_RANGE_TYPE;
    c[1].conditionValue.rangeValue = &nd;
    s = wfp_add(eng, ids, n, C6, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 2);
    if (s != ERROR_SUCCESS) return s;
    s = wfp_add(eng, ids, n, R6, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 2);
    if (s != ERROR_SUCCESS) return s;

    /* 4) DNS: (UDP or TCP) to remote port 53, so the server's name can still be
     *    looked up. Two conditions on the same field are OR-ed by the engine. */
    memset(c, 0, sizeof c);
    cond_u8 (&c[0], &FWPM_CONDITION_IP_PROTOCOL, 17);
    cond_u8 (&c[1], &FWPM_CONDITION_IP_PROTOCOL, 6);
    cond_u16(&c[2], &FWPM_CONDITION_IP_REMOTE_PORT, 53);
    s = wfp_add(eng, ids, n, C4, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 3);
    if (s != ERROR_SUCCESS) return s;
    s = wfp_add(eng, ids, n, C6, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, 3);
    if (s != ERROR_SUCCESS) return s;

    /* 5) the management server: outbound only */
    for (i = 0; i < nep && i < ISO_MAX_EP; i++) {
        FWP_BYTE_ARRAY16 a6;
        UINT32 k = 0;

        memset(c, 0, sizeof c);
        c[k].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        c[k].matchType = FWP_MATCH_EQUAL;
        if (ep[i].family == 4) {
            c[k].conditionValue.type = FWP_UINT32;   /* host byte order */
            c[k].conditionValue.uint32 = ((UINT32)ep[i].addr[0] << 24) | ((UINT32)ep[i].addr[1] << 16) |
                                         ((UINT32)ep[i].addr[2] << 8)  |  (UINT32)ep[i].addr[3];
        } else {
            memcpy(a6.byteArray16, ep[i].addr, sizeof a6.byteArray16);
            c[k].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
            c[k].conditionValue.byteArray16 = &a6;
        }
        k++;
        if (ep[i].protocol) cond_u8(&c[k++], &FWPM_CONDITION_IP_PROTOCOL, ep[i].protocol);
        if (ep[i].port)     cond_u16(&c[k++], &FWPM_CONDITION_IP_REMOTE_PORT, ep[i].port);
        s = wfp_add(eng, ids, n, ep[i].family == 4 ? C4 : C6, FWP_ACTION_PERMIT, ISO_W_PERMIT, c, k);
        if (s != ERROR_SUCCESS) return s;
    }
    return ERROR_SUCCESS;
}

/* drop the session: every filter goes with it */
static void iso_remove_locked(void) {
    if (g_eng) {
        FwpmEngineClose0(g_eng);
        g_eng = NULL;
    }
    g_nids = 0;
    g_neps = 0;
}

/* Put the filter set for `ep` in place. If a set is already in place it is
 * replaced inside one transaction: there is no moment without the block, and
 * on failure the previous set stays as it was. */
static DWORD iso_install_locked(const IsoEp* ep, unsigned nep) {
    HANDLE eng = g_eng;
    int fresh = 0;
    UINT64 ids[ISO_MAX_FILTERS];
    unsigned n = 0, i;
    DWORD s;

    if (!eng) {
        FWPM_SESSION0 sess;
        memset(&sess, 0, sizeof sess);
        sess.displayData.name = (wchar_t*)L"sheepdog isolate";
        sess.flags = FWPM_SESSION_FLAG_DYNAMIC;   /* everything of ours goes when this process does */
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
            prov.providerKey = ISO_PROVIDER_GUID;
            prov.displayData.name = (wchar_t*)L"sheepdog";
            s = FwpmProviderAdd0(eng, &prov, NULL);
            if (s == (DWORD)FWP_E_ALREADY_EXISTS) s = ERROR_SUCCESS;
            if (s == ERROR_SUCCESS) {
                memset(&sub, 0, sizeof sub);
                sub.subLayerKey = ISO_SUBLAYER_GUID;
                sub.providerKey = (GUID*)&ISO_PROVIDER_GUID;
                sub.displayData.name = (wchar_t*)L"sheepdog isolate sublayer";
                sub.weight = 0xffff;               /* evaluated first */
                s = FwpmSubLayerAdd0(eng, &sub, NULL);
                if (s == (DWORD)FWP_E_ALREADY_EXISTS) s = ERROR_SUCCESS;
            }
        } else {
            /* replace: the old set goes in the same transaction the new one arrives in */
            for (i = 0; i < g_nids && s == ERROR_SUCCESS; i++) {
                s = FwpmFilterDeleteById0(eng, g_ids[i]);
                if (s == (DWORD)FWP_E_FILTER_NOT_FOUND) s = ERROR_SUCCESS;
            }
        }
        if (s == ERROR_SUCCESS) s = wfp_add_set(eng, ids, &n, ep, nep);
        if (s == ERROR_SUCCESS) {
            s = FwpmTransactionCommit0(eng);
            /* whether a failed commit leaves the transaction open is not documented; aborting is harmless either way */
            if (s != ERROR_SUCCESS) (void)FwpmTransactionAbort0(eng);
        } else {
            (void)FwpmTransactionAbort0(eng);
        }
    }

    if (s != ERROR_SUCCESS) {
        if (fresh) FwpmEngineClose0(eng);           /* nothing of ours is left behind */
        return s;                                   /* not fresh: the old set is intact */
    }
    g_eng = eng;
    g_nids = n;
    memcpy(g_ids, ids, sizeof g_ids);
    g_neps = nep > ISO_MAX_EP ? ISO_MAX_EP : nep;
    if (g_neps) memcpy(g_eps, ep, g_neps * sizeof *ep);
    return ERROR_SUCCESS;
}

/* The filter engine was restarted, or someone removed our filters: the handle
 * we hold no longer stands for an isolation. 1 = still in place. */
static int iso_alive_locked(void) {
    FWPM_FILTER0* f = NULL;
    DWORD s;
    if (!g_eng || !g_nids) return 0;
    s = FwpmFilterGetById0(g_eng, g_ids[0], &f);
    if (f) FwpmFreeMemory0((void**)&f);
    return s == ERROR_SUCCESS;
}

/* ------------------------- the management server ------------------------- */

/* "https://console.example.org:8443/x" -> host "console.example.org", port 8443.
 * Returns 1 when a host was found. */
static int split_server_url(const char* url, char* host, int hostsz, unsigned short* port) {
    const char* p = strstr(url, "://");
    const char* end;
    const char* at;
    int n;

    *port = 443;
    if (p) {
        if (p - url == 4 && _strnicmp(url, "http", 4) == 0) *port = 80;
        p += 3;
    } else {
        p = url;
    }
    end = p + strcspn(p, "/?#");
    for (at = p; at < end; at++)                 /* skip "user@" */
        if (*at == '@') { p = at + 1; break; }

    if (*p == '[') {                             /* [IPv6 literal] */
        const char* close = memchr(p, ']', (size_t)(end - p));
        if (!close) return 0;
        n = (int)(close - (p + 1));
        if (n <= 0 || n >= hostsz) return 0;
        memcpy(host, p + 1, (size_t)n);
        host[n] = 0;
        p = close + 1;
    } else {
        const char* colon = memchr(p, ':', (size_t)(end - p));
        const char* hend = colon ? colon : end;
        n = (int)(hend - p);
        if (n <= 0 || n >= hostsz) return 0;
        memcpy(host, p, (size_t)n);
        host[n] = 0;
        p = hend;
    }
    if (p < end && *p == ':') {
        long v = strtol(p + 1, NULL, 10);
        if (v > 0 && v < 65536) *port = (unsigned short)v;
    }
    return 1;
}

/* The addresses the management server resolves to right now. Returns the
 * count; 0 when this PC is not enrolled or the name does not resolve. */
static unsigned server_endpoints(IsoEp* ep, unsigned max) {
    char url[512], host[256];
    unsigned short port;
    struct addrinfo hints, *res = NULL, *ai;
    unsigned n = 0;
    WSADATA w;

    if (state_load_server(url, sizeof url) != 0 || !url[0]) return 0;
    if (!split_server_url(url, host, sizeof host, &port)) return 0;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return 0;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) == 0) {
        for (ai = res; ai && n < max; ai = ai->ai_next) {
            IsoEp* e = &ep[n];
            memset(e, 0, sizeof *e);
            if (ai->ai_family == AF_INET && ai->ai_addrlen >= sizeof(struct sockaddr_in)) {
                e->family = 4;
                memcpy(e->addr, &((struct sockaddr_in*)ai->ai_addr)->sin_addr, 4);
            } else if (ai->ai_family == AF_INET6 && ai->ai_addrlen >= sizeof(struct sockaddr_in6)) {
                e->family = 6;
                memcpy(e->addr, &((struct sockaddr_in6*)ai->ai_addr)->sin6_addr, 16);
            } else {
                continue;
            }
            e->protocol = 6;   /* TCP */
            e->port = port;
            n++;
        }
        freeaddrinfo(res);
    }
    WSACleanup();
    return n;
}

/* the same addresses, in any order */
static int same_endpoints(const IsoEp* a, unsigned na, const IsoEp* b, unsigned nb) {
    unsigned i, j;
    if (na != nb) return 0;
    for (i = 0; i < na; i++) {
        for (j = 0; j < nb; j++)
            if (memcmp(&a[i], &b[j], sizeof a[i]) == 0) break;
        if (j == nb) return 0;
    }
    return 1;
}

/* ------------------------------ the service ------------------------------ */

static void show_locked(int applied) {
    char at[32];
    if (applied == g_shown) return;
    g_shown = applied;
    snprintf(at, sizeof at, "%lld", sd_unix_now());
    status_setv("isolated", applied ? "1" : "0", "isolated_at", at, NULL);
}

/* what the service last wrote, so that an unchanged state is not written again every minute */
static unsigned long g_reg_applied = 0xffffffffUL, g_reg_error = 0xffffffffUL;

static void record_result_locked(DWORD err) {
    unsigned long applied = g_eng ? 1UL : 0UL;
    if (applied != g_reg_applied && state_set_dword(REG_APPLIED, applied, 0) == 0) g_reg_applied = applied;
    if (err != g_reg_error && state_set_dword(REG_ERROR, err, 0) == 0) g_reg_error = err;
}

/* Make the filters match the record. Returns the Windows error of an attempt
 * that failed (the PC is then NOT isolated, unless a set was already in place).
 * Takes the lock itself. The name lookup can take many seconds when the network
 * is down, so it is done before the lock: stopping the service and an order
 * from the console do not wait for it. */
static DWORD reconcile(void) {
    unsigned long want = 0;
    IsoEp ep[ISO_MAX_EP];
    unsigned n = 0;
    int looked_up = 0;
    DWORD err = ERROR_SUCCESS;
    int rr;

    if (state_get_dword(REG_WANTED, &want) == 0 && want) {
        n = server_endpoints(ep, ISO_MAX_EP);
        looked_up = 1;
    }

    EnterCriticalSection(&g_cs);
    if (g_stopping) {                       /* the service is on its way down: no filter goes in any more */
        LeaveCriticalSection(&g_cs);
        return ERROR_SHUTDOWN_IN_PROGRESS;
    }
    rr = state_get_dword(REG_WANTED, &want);    /* again: this is the value acted on */
    if (rr > 0) {
        /* The record is there but cannot be read. That is no reason to open the
         * network, and none to close it: leave everything as it is. */
        if ((DWORD)rr != g_last_err) {
            g_last_err = (DWORD)rr;
            sd_log("isolate: the record cannot be read (err %d); leaving the network as it is", rr);
        }
        g_soon = 1;
        LeaveCriticalSection(&g_cs);
        return (DWORD)rr;
    }
    if (want) {
        if (g_eng && !iso_alive_locked()) {
            sd_log("isolate: the filters are gone (the filter engine was restarted?); putting them back");
            iso_remove_locked();
        }
        if (!g_eng) {
            /* with no address yet (n = 0) the PC is cut off first; the server's address follows */
            err = iso_install_locked(ep, n);
            if (err == ERROR_SUCCESS) {
                sd_log("isolate: this PC is cut off from the network (%u server address(es) stay reachable)", n);
                if (n == 0)
                    sd_log("isolate: no server address to keep reachable yet; until the server's name can be "
                           "looked up, the release only works on this PC (sheepdog isolate off)");
                g_last_err = ERROR_SUCCESS;
            } else if (err != g_last_err || ++g_err_repeats % 60 == 0) {
                /* it is tried again every few seconds: say it once, then now and then */
                g_last_err = err;
                sd_log("isolate: could not put the filters in place (err 0x%08lx); this PC is NOT isolated. "
                       "Trying again until it works or the isolation is called off", err);
            }
        } else if (looked_up && n && !same_endpoints(ep, n, g_eps, g_neps)) {
            /* a lookup that fails keeps the addresses we have */
            DWORD r = iso_install_locked(ep, n);
            if (r == ERROR_SUCCESS) sd_log("isolate: the server's addresses changed; %u stay reachable", n);
            else sd_log("isolate: could not update the server's addresses (err 0x%08lx); the previous ones stay", r);
        }
    } else if (g_eng) {
        iso_remove_locked();
        sd_log("isolate: the network is restored");
    }
    g_pending = want && !g_eng;
    /* come back in seconds, not a minute, while it is not in place or the server cannot be reached */
    g_soon = want && (!g_eng || g_neps == 0);
    show_locked(g_eng != NULL);
    record_result_locked(err);
    LeaveCriticalSection(&g_cs);
    return err;
}

static DWORD WINAPI iso_thread(LPVOID arg) {
    HANDLE h[2];
    unsigned long seen_seq = 0, seen_want = 0, acked = 0;
    ULONGLONG next_full = 0;
    int first = 1;
    (void)arg;
    h[0] = g_stop_evt;
    h[1] = g_changed_evt;
    (void)state_get_dword(REG_ACK, &acked);
    for (;;) {
        unsigned long seq = 0, want = 0;
        ULONGLONG now = GetTickCount64();
        DWORD w;
        /* the request number is read before acting: a later request gets an answer of its own */
        (void)state_get_dword(REG_SEQ, &seq);
        (void)state_get_dword(REG_WANTED, &want);
        if (first || seq != seen_seq || want != seen_want || now >= next_full) {
            (void)reconcile();
            if (seq != acked && state_set_dword(REG_ACK, seq, 0) == 0) acked = seq;
            next_full = GetTickCount64() + (g_soon ? ISO_RETRY_MS : ISO_TICK_MS);
            seen_seq = seq; seen_want = want; first = 0;
        }
        w = WaitForMultipleObjects(h[1] ? 2 : 1, h, FALSE, ISO_POLL_MS);
        if (w == WAIT_OBJECT_0) break;
        if (w == WAIT_FAILED) {
            /* This thread is what keeps an isolation in place: it must not end
             * because a handle went bad. Go on without the hint. */
            if (h[1]) { sd_log("isolate: the wake-up event is unusable (err %lu); going on without it", GetLastError()); h[1] = NULL; }
            else if (WaitForSingleObject(h[0], ISO_POLL_MS) != WAIT_TIMEOUT) break;
        }
    }
    return 0;
}

void isolate_start(void) {
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;

    if (g_owner) return;
    if (!g_cs_ready) { InitializeCriticalSection(&g_cs); g_cs_ready = 1; }
    g_stop_evt = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!g_stop_evt) { sd_log("isolate: could not start (err %lu)", GetLastError()); return; }

    /* Only a hint to look at the record sooner; without it the record is still
     * read every ISO_POLL_MS. Other processes signal it; only an administrator may. */
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorA(ISO_EVENT_SDDL, SDDL_REVISION_1, &sd, NULL))
        sa.lpSecurityDescriptor = sd;
    g_changed_evt = CreateEventA(sd ? &sa : NULL, FALSE, FALSE, ISO_EVENT_NAME);
    if (g_changed_evt && GetLastError() == ERROR_ALREADY_EXISTS) {
        /* Someone made an object of this name before us (any user can). It is
         * not ours: a manual-reset event left signalled would keep this thread
         * spinning. Do without. */
        sd_log("isolate: an object named %s existed already; not using it", ISO_EVENT_NAME);
        CloseHandle(g_changed_evt);
        g_changed_evt = NULL;
    }
    if (sd) LocalFree(sd);

    g_stopping = 0;
    g_soon = 0;
    g_shown = -1;
    g_reg_applied = g_reg_error = 0xffffffffUL;
    g_owner = 1;
    g_thread = CreateThread(NULL, 0, iso_thread, NULL, 0, NULL);
    if (!g_thread) {
        sd_log("isolate: could not start (err %lu)", GetLastError());
        g_owner = 0;
        CloseHandle(g_stop_evt); g_stop_evt = NULL;
        if (g_changed_evt) { CloseHandle(g_changed_evt); g_changed_evt = NULL; }
    }
}

/* The record stays: the next start of the service isolates again. */
void isolate_stop(void) {
    int thread_done;
    if (!g_owner) return;
    EnterCriticalSection(&g_cs);
    g_stopping = 1;                         /* from here on nothing puts a filter in */
    LeaveCriticalSection(&g_cs);
    SetEvent(g_stop_evt);
    /* it may sit in a name lookup; the filters are removed below either way */
    thread_done = WaitForSingleObject(g_thread, ISO_STOP_WAIT_MS) == WAIT_OBJECT_0;
    if (!thread_done) sd_log("isolate: the watching thread is still busy; going on without it");
    CloseHandle(g_thread); g_thread = NULL;
    EnterCriticalSection(&g_cs);
    if (g_eng) sd_log("isolate: the service is stopping; the network is open until it starts again");
    iso_remove_locked();
    show_locked(0);
    (void)state_set_dword(REG_APPLIED, 0, 0);
    g_owner = 0;
    LeaveCriticalSection(&g_cs);
    if (thread_done) {                      /* a thread that is still there keeps its handles */
        CloseHandle(g_stop_evt);
        if (g_changed_evt) CloseHandle(g_changed_evt);
    }
    g_stop_evt = NULL;
    g_changed_evt = NULL;
}

/* 1 = the record says this PC is to be isolated (whether or not it is right now) */
int isolate_wanted(void) {
    unsigned long want = 0;
    return state_get_dword(REG_WANTED, &want) == 0 && want != 0;
}

/* 1 = this process (the service) holds the filters right now. The heartbeat
 * tells the server, so the console shows a PC that is cut off as cut off even
 * though it still talks to the server. */
int isolate_applied(void) {
    return g_owner && g_eng != NULL;
}

/* ------------------------------ asking for it ------------------------------ */

/* Callers get 0 or a negative number. Windows errors are negated; the filter
 * engine's own codes (0x8032....) are negative as they are. */
static int iso_rc(unsigned long e) {
    if (e == 0) return 0;
    return (e & 0x80000000UL) ? (int)e : -(int)e;
}

/* ...and back, for a message */
unsigned long isolate_error_code(int rc) {
    if (rc >= 0) return (unsigned long)rc;
    return rc <= -0x10000 ? (unsigned long)rc : (unsigned long)-rc;
}

#ifndef ISO_SERVICE_RUNNING
/* 1 = the agent service is running, 0 = it is not, -(Windows error) = cannot tell */
static int service_running(void) {
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    SERVICE_STATUS st;
    int r;
    if (!scm) return -(int)GetLastError();
    svc = OpenServiceA(scm, SD_SERVICE_NAME, SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        return e == ERROR_SERVICE_DOES_NOT_EXIST ? 0 : -(int)e;
    }
    if (QueryServiceStatus(svc, &st)) r = (st.dwCurrentState == SERVICE_RUNNING);
    else r = -(int)GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return r;
}
#define ISO_SERVICE_RUNNING() service_running()
#endif

/* another process: write the record and wait for the service's answer */
static int ask_service(int on) {
    HANDLE ev;
    unsigned long seq, ack = 0, err = 0, applied = 0;
    DWORD waited;
    long r;
    int running = ISO_SERVICE_RUNNING();

    if (running < 0) return running;
    if (!running) {
        /* The service is not running, so no filter of ours exists. */
        if (on) {
            sd_log("isolate: the sheepdog service is not running; nothing was changed");
            return -(int)ERROR_SERVICE_NOT_ACTIVE;
        }
        r = state_set_dword(REG_WANTED, 0, 0);      /* or its next start would isolate this PC */
        if (r != ERROR_SUCCESS) return -(int)r;
        (void)state_set_dword(REG_APPLIED, 0, 0);
        {
            char at[32];
            snprintf(at, sizeof at, "%lld", sd_unix_now());
            status_setv("isolated", "0", "isolated_at", at, NULL);
        }
        sd_log("isolate: the sheepdog service is not running, so nothing is blocking the network; "
               "cleared the record so that it does not isolate this PC when it starts");
        return 0;
    }

    /* never the number the service has already answered */
    (void)state_get_dword(REG_ACK, &ack);
    seq = (unsigned long)GetTickCount() ^ ((unsigned long)GetCurrentProcessId() << 16);
    if (!seq || seq == ack) seq += 2;
    r = state_set_dword(REG_WANTED, on ? 1UL : 0UL, 1);
    if (r == ERROR_SUCCESS) r = state_set_dword(REG_SEQ, seq, 1);
    if (r != ERROR_SUCCESS) return -(int)r;
    ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ISO_EVENT_NAME);     /* sooner than its next look */
    if (ev) { SetEvent(ev); CloseHandle(ev); }

    ack = seq + 1;
    for (waited = 0; waited < ISO_ANSWER_MS; waited += 100) {
        if (state_get_dword(REG_ACK, &ack) == 0 && ack == seq) break;
        Sleep(100);
    }
    if (ack != seq) {
        sd_log("isolate: the service did not answer in time; it will act on the record when it can");
        return -(int)WAIT_TIMEOUT;
    }
    (void)state_get_dword(REG_ERROR, &err);
    (void)state_get_dword(REG_APPLIED, &applied);
    if (on && !applied) return iso_rc(err ? err : ERROR_NOT_READY);
    if (!on && applied) return -(int)ERROR_BUSY;
    return 0;
}

int isolate_set(int on) {
    long r;
    DWORD err;

    /* An isolation an older driver still holds is not ours to see: lift it too. */
    if (!on) response_legacy_isolate_off();

    if (!g_owner) return ask_service(on);

    r = state_set_dword(REG_WANTED, on ? 1UL : 0UL, 1);
    if (r != ERROR_SUCCESS) {
        sd_log("isolate: could not store the record (err %ld); nothing was changed", r);
        return -(int)r;
    }
    err = reconcile();
    if (on && err == ERROR_SUCCESS && !isolate_applied()) err = ERROR_NOT_READY;
    if (!on && err == ERROR_SUCCESS && isolate_applied()) err = ERROR_BUSY;
    return iso_rc(err);
}
