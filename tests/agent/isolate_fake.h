/* Stand-ins for the Windows Filtering Platform and for the name lookup, pulled
 * into src/isolate.c by isolate_test.c. With these in place the test cannot
 * reach the real filter engine: nothing it does can cut this PC off.
 *
 * The stand-in engine keeps what a real one would: filters live inside one
 * dynamic session, a transaction either lands whole or not at all, and closing
 * the session removes everything. */
#ifndef SD_ISOLATE_FAKE_H
#define SD_ISOLATE_FAKE_H

#define FK_MAX 256
typedef struct {
    UINT64 id;
    GUID   layer, sub;
    int    block;       /* 1 = block, 0 = permit */
    int    weight;
    int    nconds;
    char   desc[200];   /* the conditions, e.g. "p=17 l=68 r=67" */
} FkFilter;
typedef struct { FkFilter f[FK_MAX]; int n; int providers, sublayers; } FkStore;

static FkStore fk_live, fk_saved;
static int     fk_open_now, fk_in_tx;
static int     fk_opens, fk_closes, fk_begins, fk_commits, fk_aborts, fk_adds, fk_deletes;
static int     fk_fail_open;        /* error the next opens return, 0 = succeed */
static int     fk_fail_add_at;      /* fail the Nth FilterAdd from now (1-based), 0 = never */
static int     fk_fail_commit;      /* fail the next commit */
static int     fk_add_counter;
static int     fk_min_blocks = 999; /* fewest block filters in place after any commit */
static UINT64  fk_next_id = 100;
static const char* fk_addrs[8];     /* what the name resolves to */
static int     fk_naddrs;
static int     fk_dns_fail;
static char    fk_last_host[256];
#define FK_HANDLE ((HANDLE)(ULONG_PTR)0x5d5d)

static int fk_blocks(void) { int i, b = 0; for (i = 0; i < fk_live.n; i++) b += fk_live.f[i].block; return b; }

static DWORD fk_EngineOpen(const wchar_t* server, UINT32 authn, SEC_WINNT_AUTH_IDENTITY_W* id,
                           const FWPM_SESSION0* sess, HANDLE* out) {
    (void)server; (void)authn; (void)id;
    if (fk_fail_open) return (DWORD)fk_fail_open;
    if (fk_open_now) return ERROR_ALREADY_EXISTS;                   /* the code under test keeps one session */
    if (!sess || !(sess->flags & FWPM_SESSION_FLAG_DYNAMIC)) return ERROR_INVALID_PARAMETER;
    fk_open_now = 1; fk_opens++;
    *out = FK_HANDLE;
    return ERROR_SUCCESS;
}
static DWORD fk_EngineClose(HANDLE h) {
    if (h != FK_HANDLE || !fk_open_now) return ERROR_INVALID_HANDLE;
    fk_open_now = 0; fk_in_tx = 0; fk_closes++;
    memset(&fk_live, 0, sizeof fk_live);                            /* dynamic session: everything goes */
    return ERROR_SUCCESS;
}
static DWORD fk_TxBegin(HANDLE h, UINT32 flags) {
    (void)flags;
    if (h != FK_HANDLE || !fk_open_now || fk_in_tx) return ERROR_INVALID_HANDLE;
    fk_saved = fk_live; fk_in_tx = 1; fk_begins++;
    return ERROR_SUCCESS;
}
static DWORD fk_TxCommit(HANDLE h) {
    if (h != FK_HANDLE || !fk_in_tx) return ERROR_INVALID_HANDLE;
    if (fk_fail_commit) { fk_fail_commit = 0; return ERROR_TIMEOUT; }   /* the transaction stays open, as an abort expects */
    fk_in_tx = 0; fk_commits++;
    if (fk_blocks() < fk_min_blocks) fk_min_blocks = fk_blocks();
    return ERROR_SUCCESS;
}
static DWORD fk_TxAbort(HANDLE h) {
    if (h != FK_HANDLE || !fk_in_tx) return ERROR_INVALID_HANDLE;
    fk_live = fk_saved; fk_in_tx = 0; fk_aborts++;
    return ERROR_SUCCESS;
}
static DWORD fk_ProviderAdd(HANDLE h, const FWPM_PROVIDER0* p, PSECURITY_DESCRIPTOR sd) {
    (void)p; (void)sd;
    if (h != FK_HANDLE || !fk_in_tx) return ERROR_INVALID_HANDLE;
    fk_live.providers++;
    return ERROR_SUCCESS;
}
static DWORD fk_SubLayerAdd(HANDLE h, const FWPM_SUBLAYER0* s, PSECURITY_DESCRIPTOR sd) {
    (void)s; (void)sd;
    if (h != FK_HANDLE || !fk_in_tx) return ERROR_INVALID_HANDLE;
    fk_live.sublayers++;
    return ERROR_SUCCESS;
}
static DWORD fk_FilterAdd(HANDLE h, const FWPM_FILTER0* f, PSECURITY_DESCRIPTOR sd, UINT64* id) {
    FkFilter* o;
    UINT32 i;
    size_t at = 0;
    (void)sd;
    if (h != FK_HANDLE || !fk_in_tx) return ERROR_INVALID_HANDLE;   /* a filter outside a transaction is a bug */
    fk_adds++;
    if (fk_fail_add_at && ++fk_add_counter == fk_fail_add_at) { fk_fail_add_at = 0; return ERROR_NOT_ENOUGH_MEMORY; }
    if (fk_live.n >= FK_MAX) return ERROR_NOT_ENOUGH_MEMORY;
    if (!fk_live.sublayers) return (DWORD)FWP_E_SUBLAYER_NOT_FOUND;
    o = &fk_live.f[fk_live.n++];
    memset(o, 0, sizeof *o);
    o->id = *id = fk_next_id++;
    o->layer = f->layerKey;
    o->sub = f->subLayerKey;
    o->block = f->action.type == FWP_ACTION_BLOCK;
    o->weight = f->weight.type == FWP_UINT8 ? f->weight.uint8 : -1;
    o->nconds = (int)f->numFilterConditions;
    for (i = 0; i < f->numFilterConditions; i++) {
        const FWPM_FILTER_CONDITION0* c = &f->filterCondition[i];
        const char* k = "?";
        char v[80];
        if      (IsEqualGUID(&c->fieldKey, &FWPM_CONDITION_IP_PROTOCOL))       k = "p";
        else if (IsEqualGUID(&c->fieldKey, &FWPM_CONDITION_IP_LOCAL_PORT))     k = "l";   /* also the ICMP type */
        else if (IsEqualGUID(&c->fieldKey, &FWPM_CONDITION_IP_REMOTE_PORT))    k = "r";
        else if (IsEqualGUID(&c->fieldKey, &FWPM_CONDITION_IP_REMOTE_ADDRESS)) k = "a";
        else if (IsEqualGUID(&c->fieldKey, &FWPM_CONDITION_FLAGS))             k = "f";
        switch (c->conditionValue.type) {
        case FWP_UINT8:  snprintf(v, sizeof v, "%u", c->conditionValue.uint8); break;
        case FWP_UINT16: snprintf(v, sizeof v, "%u", c->conditionValue.uint16); break;
        case FWP_UINT32: snprintf(v, sizeof v, "0x%08x", c->conditionValue.uint32); break;
        case FWP_RANGE_TYPE:
            snprintf(v, sizeof v, "%u-%u", c->conditionValue.rangeValue->valueLow.uint16,
                     c->conditionValue.rangeValue->valueHigh.uint16);
            break;
        case FWP_BYTE_ARRAY16_TYPE: {
            int b;
            for (b = 0; b < 16; b++) snprintf(v + b * 2, 3, "%02x", c->conditionValue.byteArray16->byteArray16[b]);
            break;
        }
        default: snprintf(v, sizeof v, "type%d", (int)c->conditionValue.type); break;
        }
        at += (size_t)snprintf(o->desc + at, sizeof o->desc - at, "%s%s=%s%s", i ? " " : "", k,
                               c->matchType == FWP_MATCH_FLAGS_ALL_SET ? "all:" :
                               c->matchType == FWP_MATCH_EQUAL || c->matchType == FWP_MATCH_RANGE ? "" : "match?:", v);
        if (at >= sizeof o->desc) at = sizeof o->desc - 1;
    }
    return ERROR_SUCCESS;
}
static DWORD fk_FilterDelete(HANDLE h, UINT64 id) {
    int i;
    if (h != FK_HANDLE || !fk_in_tx) return ERROR_INVALID_HANDLE;
    fk_deletes++;
    for (i = 0; i < fk_live.n; i++)
        if (fk_live.f[i].id == id) {
            memmove(&fk_live.f[i], &fk_live.f[i + 1], (size_t)(fk_live.n - i - 1) * sizeof fk_live.f[0]);
            fk_live.n--;
            return ERROR_SUCCESS;
        }
    return (DWORD)FWP_E_FILTER_NOT_FOUND;
}
static DWORD fk_FilterGet(HANDLE h, UINT64 id, FWPM_FILTER0** out) {
    int i;
    *out = NULL;
    if (h != FK_HANDLE || !fk_open_now) return ERROR_INVALID_HANDLE;
    for (i = 0; i < fk_live.n; i++) if (fk_live.f[i].id == id) return ERROR_SUCCESS;
    return (DWORD)FWP_E_FILTER_NOT_FOUND;
}
static void fk_Free(void** p) { (void)p; }

static INT fk_getaddrinfo(PCSTR node, PCSTR service, const ADDRINFOA* hints, PADDRINFOA* res) {
    ADDRINFOA* head = NULL;
    ADDRINFOA** tail = &head;
    int i;
    (void)service; (void)hints;
    snprintf(fk_last_host, sizeof fk_last_host, "%s", node ? node : "");
    *res = NULL;
    if (fk_dns_fail) return WSAHOST_NOT_FOUND;
    for (i = 0; i < fk_naddrs; i++) {
        ADDRINFOA* ai = (ADDRINFOA*)calloc(1, sizeof *ai);
        if (strchr(fk_addrs[i], ':')) {
            struct sockaddr_in6* sa = (struct sockaddr_in6*)calloc(1, sizeof *sa);
            sa->sin6_family = AF_INET6;
            inet_pton(AF_INET6, fk_addrs[i], &sa->sin6_addr);
            ai->ai_family = AF_INET6; ai->ai_addrlen = sizeof *sa; ai->ai_addr = (struct sockaddr*)sa;
        } else {
            struct sockaddr_in* sa = (struct sockaddr_in*)calloc(1, sizeof *sa);
            sa->sin_family = AF_INET;
            inet_pton(AF_INET, fk_addrs[i], &sa->sin_addr);
            ai->ai_family = AF_INET; ai->ai_addrlen = sizeof *sa; ai->ai_addr = (struct sockaddr*)sa;
        }
        *tail = ai;
        tail = &ai->ai_next;
    }
    *res = head;
    return head ? 0 : WSAHOST_NOT_FOUND;
}
static void fk_freeaddrinfo(PADDRINFOA ai) {
    while (ai) { PADDRINFOA next = ai->ai_next; free(ai->ai_addr); free(ai); ai = next; }
}

#define FwpmEngineOpen0        fk_EngineOpen
#define FwpmEngineClose0       fk_EngineClose
#define FwpmTransactionBegin0  fk_TxBegin
#define FwpmTransactionCommit0 fk_TxCommit
#define FwpmTransactionAbort0  fk_TxAbort
#define FwpmProviderAdd0       fk_ProviderAdd
#define FwpmSubLayerAdd0       fk_SubLayerAdd
#define FwpmFilterAdd0         fk_FilterAdd
#define FwpmFilterDeleteById0  fk_FilterDelete
#define FwpmFilterGetById0     fk_FilterGet
#define FwpmFreeMemory0        fk_Free
#define getaddrinfo            fk_getaddrinfo
#define freeaddrinfo           fk_freeaddrinfo

#endif
