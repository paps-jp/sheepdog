/* netpolicy.c - what to do about devices of the network nobody has vouched for.
 *
 * netdev.c finds the devices, netblock.c keeps this PC from talking with one. Until now a device
 * was blocked only when somebody pressed the button at it. Here is the rule for the ones nobody
 * has looked at yet, and the list of the ones somebody said are fine. One of four:
 *
 *   0  tell       a device seen for the first time is told of, nothing is blocked (the default)
 *   1  unknown    ...and blocked, when nothing at all is known of it: no name, no kind, no model,
 *                 no maker
 *   2  new        ...and blocked, whatever it is (only what is allowed gets through)
 *   3  unknown, also the ones that were here from the start
 *
 * What a device says of itself (its name, its kind) can be made up, so it is never what lets one
 * through for good: a person's "allow" does. Under 1 and 3 it does spare a device from being
 * blocked, and that is all these two promise: they stop what gives no account of itself.
 *
 * Who decides. The organisation (the management server says with every heartbeat what holds for
 * this PC) or, where it says nothing, the person at the PC. While the organisation's holds, the
 * person cannot change it; they can still allow a device for this PC if the organisation lets
 * them. In order: what this PC needs is never blocked (netblock.c); then the contact's block, a
 * person's block, "allowed", and last this rule.
 *
 * What is told to the server. The person's own choice and what it blocks: nothing. While the
 * organisation's rule holds, its page sees which devices the rule blocks here and which ones
 * somebody at the PC allowed - and only while that page is open (localui.c, "view net").
 *
 * <data>\netpolicy.tsv:  P own <rule> | P org <rule> <1 = people may allow>
 *                        A own <mac> <added> <name> | A org <mac>
 * The log says how many, never which. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* a test puts its own list of devices and its own netblock in */
#ifndef SD_NP_DEVS
#define SD_NP_DEVS netdev_read
#endif
#ifndef SD_NP_SYNC
#define SD_NP_SYNC netblock_sync_auto
#endif

typedef struct { unsigned char mac[6]; long long added; char name[SD_NETDEV_NAMESZ]; } NpAllow;

static struct {
    int own;                                /* the person's: 0..3 */
    int org;                                /* the organisation's: 0..3, -1 = it leaves it to the PC */
    int release;                            /* 1 = people at the PC may allow a device under the organisation's rule */
    NpAllow mine[SD_NP_OWN];  int n_mine;
    unsigned char theirs[SD_NP_ORG][6]; int n_theirs;
} g_np = { 0, -1, 1 };
static SRWLOCK g_np_lock = SRWLOCK_INIT;    /* the above */
static SRWLOCK g_np_apply = SRWLOCK_INIT;   /* one at a time hands netblock.c its list */
static char    g_np_file[MAX_PATH];
static int     g_np_owner;

static int np_mac(const char* s, unsigned char* mac) {          /* twelve digits: a hardware address one device can have */
    int i;
    unsigned char any = 0;
    if (strlen(s) != 12 || strspn(s, "0123456789abcdef") != 12) return 0;
    for (i = 0; i < 6; i++) {
        char two[3] = { s[i * 2], s[i * 2 + 1], 0 };
        mac[i] = (unsigned char)strtoul(two, NULL, 16);
        any |= mac[i];
    }
    return any && !(mac[0] & 1);
}

static int np_mine(const unsigned char* mac) {
    int i;
    for (i = 0; i < g_np.n_mine; i++) if (memcmp(g_np.mine[i].mac, mac, 6) == 0) return i;
    return -1;
}
static int np_theirs(const unsigned char* mac) {
    int i;
    for (i = 0; i < g_np.n_theirs; i++) if (memcmp(g_np.theirs[i], mac, 6) == 0) return 1;
    return 0;
}

/* ------------------------------ the file ------------------------------ */

static void np_save_locked(void) {
    char tmp[MAX_PATH + 8];
    FILE* f;
    int i;
    if (!g_np_file[0]) return;
    snprintf(tmp, sizeof tmp, "%s.tmp", g_np_file);
    f = fopen(tmp, "wb");
    if (!f) { sd_log("netpolicy: the choice could not be written (err %lu)", GetLastError()); return; }
    fprintf(f, "P\town\t%d\n", g_np.own);
    if (g_np.org >= 0) fprintf(f, "P\torg\t%d\t%d\n", g_np.org, g_np.release);
    for (i = 0; i < g_np.n_mine; i++) {
        const NpAllow* a = &g_np.mine[i];
        fprintf(f, "A\town\t%02x%02x%02x%02x%02x%02x\t%lld\t%s\n", a->mac[0], a->mac[1], a->mac[2], a->mac[3], a->mac[4], a->mac[5], a->added, a->name);
    }
    for (i = 0; i < g_np.n_theirs; i++) {
        const unsigned char* m = g_np.theirs[i];
        fprintf(f, "A\torg\t%02x%02x%02x%02x%02x%02x\n", m[0], m[1], m[2], m[3], m[4], m[5]);
    }
    fclose(f);
    if (!MoveFileExA(tmp, g_np_file, MOVEFILE_REPLACE_EXISTING)) sd_log("netpolicy: the choice could not be replaced (err %lu)", GetLastError());
}

static void np_clean(char* s) { for (; *s; s++) if ((unsigned char)*s < 0x20 || *s == 0x7f) *s = ' '; }

static void np_load_locked(void) {
    char line[SD_NETDEV_NAMESZ + 96];
    FILE* f = g_np_file[0] ? fopen(g_np_file, "rb") : NULL;
    g_np.own = 0; g_np.org = -1; g_np.release = 1; g_np.n_mine = g_np.n_theirs = 0;
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        char* part[5];
        char* p = line;
        size_t l = strlen(line);
        int n = 0, org;
        unsigned char mac[6];
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        while (n < 5) { part[n++] = p; p = strchr(p, '\t'); if (!p) break; *p++ = 0; }
        if (n < 3) continue;
        org = strcmp(part[1], "org") == 0;
        if (!org && strcmp(part[1], "own") != 0) continue;
        if (strcmp(part[0], "P") == 0 && part[2][0] >= '0' && part[2][0] <= '3' && !part[2][1]) {
            if (org) { g_np.org = part[2][0] - '0'; g_np.release = n > 3 ? part[3][0] == '1' : 1; }
            else g_np.own = part[2][0] - '0';
        } else if (strcmp(part[0], "A") == 0 && np_mac(part[2], mac)) {
            if (org) {
                if (g_np.n_theirs < SD_NP_ORG && !np_theirs(mac)) memcpy(g_np.theirs[g_np.n_theirs++], mac, 6);
            } else if (n == 5 && g_np.n_mine < SD_NP_OWN && np_mine(mac) < 0) {
                NpAllow* a = &g_np.mine[g_np.n_mine++];
                memcpy(a->mac, mac, 6);
                a->added = _strtoi64(part[3], NULL, 10);
                sd_copy(a->name, sizeof a->name, part[4]);
                np_clean(a->name);
            }
        }
    }
    fclose(f);
}

/* tests: the choice lives in this file */
void netpolicy_begin(const char* file) {
    AcquireSRWLockExclusive(&g_np_lock);
    sd_copy(g_np_file, sizeof g_np_file, file);
    np_load_locked();
    g_np_owner = 1;
    ReleaseSRWLockExclusive(&g_np_lock);
}

static void netpolicy_start(void) {         /* the monitoring process: beside the upload queue */
    char file[MAX_PATH], *slash;
    if (g_np_owner || !g_spool_path[0]) return;
    sd_copy(file, sizeof file, g_spool_path);
    slash = strrchr(file, '\\');
    if (!slash || (int)(slash - file) + 16 >= (int)sizeof file) return;
    strcpy(slash + 1, "netpolicy.tsv");
    netpolicy_begin(file);
}

/* ------------------------------ the rule ------------------------------ */

static int np_rule(void) { return g_np.org >= 0 ? g_np.org : g_np.own; }

/* 1 = the rule in force is the organisation's */
int netpolicy_by_org(void) {
    int r;
    AcquireSRWLockShared(&g_np_lock);
    r = g_np.org >= 0;
    ReleaseSRWLockShared(&g_np_lock);
    return r;
}

/* Which of the rules would block a device: bit 0 = rule 1, bit 1 = rule 2, bit 2 = rule 3.
 * base = it was here while the network was being learned; known = something is known of it;
 * asked = its name has been asked for: before that "nothing is known" only means "not looked yet" */
unsigned char netpolicy_cover(int base, int known, int asked) {
    int blank = !known && asked;
    return (unsigned char)((!base && blank ? 1 : 0) | (!base ? 2 : 0) | (blank ? 4 : 0));
}

static int np_allowed(const unsigned char* mac) {
    return np_theirs(mac) || ((g_np.org < 0 || g_np.release) && np_mine(mac) >= 0);
}

/* 1 = the rule in force blocks this device */
int netpolicy_blocks(const unsigned char* mac, unsigned char cover) {
    int rule, r;
    AcquireSRWLockShared(&g_np_lock);
    rule = np_rule();
    r = g_np_owner && rule > 0 && (cover >> (rule - 1) & 1) && !np_allowed(mac);
    ReleaseSRWLockShared(&g_np_lock);
    return r;
}

/* Hold the devices against the rule and hand netblock.c what is to be blocked. After every look
 * at the network (netdev.c), and when the rule or a list has changed. `nd` = NULL: read it. While
 * there is no list of devices (the network cannot be looked at now) what is blocked stays. */
void netpolicy_apply(const SdNetDevs* nd) {
    unsigned char (*macs)[6];
    SdNetDevs* own = NULL;
    int rule, n = 0, changed;
    unsigned i;
    if (!g_np_owner) return;
    macs = (unsigned char(*)[6])malloc(SD_NB_AUTO * 6);
    if (!macs) return;
    AcquireSRWLockExclusive(&g_np_apply);
    AcquireSRWLockShared(&g_np_lock);
    rule = np_rule();
    ReleaseSRWLockShared(&g_np_lock);
    if (rule > 0) {
        if (!nd) {
            own = (SdNetDevs*)malloc(sizeof *own);
            if (own && SD_NP_DEVS(own)) nd = own;
        }
        if (!nd || nd->state != SD_NS_OK) { ReleaseSRWLockExclusive(&g_np_apply); free(own); free(macs); return; }
        for (i = 0; i < nd->n && i < SD_NETDEV_MAX && n < SD_NB_AUTO; i++) {      /* the ones that are here come first */
            const SdNetDev* d = &nd->dev[i];
            if (d->flags & (SD_ND_ROUTER | SD_ND_SELF)) continue;
            if (netpolicy_blocks(d->mac, d->cover)) memcpy(macs[n++], d->mac, 6);
        }
    }
    changed = SD_NP_SYNC((const unsigned char(*)[6])macs, n);
    ReleaseSRWLockExclusive(&g_np_apply);
    if (changed) sd_log("netpolicy: rule %d (%s): %d device(s) blocked by it now", rule, netpolicy_by_org() ? "the contact's" : "this PC's", n);
    free(own); free(macs);
}

/* ------------------------------ what people say ------------------------------ */

static int np_find_name(const unsigned char* mac, char* name, int namesz, int* fixed) {
    SdNetDevs* nd = (SdNetDevs*)malloc(sizeof *nd);
    unsigned i;
    int found = 0;
    name[0] = 0; *fixed = 0;
    if (nd && SD_NP_DEVS(nd))
        for (i = 0; i < nd->n && i < SD_NETDEV_MAX && !found; i++) {
            const SdNetDev* d = &nd->dev[i];
            if (memcmp(d->mac, mac, 6) != 0) continue;
            found = 1;
            *fixed = (d->flags & (SD_ND_ROUTER | SD_ND_SELF)) != 0;
            sd_copy(name, namesz, d->name[0] ? d->name : d->vendor);
        }
    free(nd);
    return found;
}

/* "allow <mac>": this PC may talk with the device whatever the rule says. 0 = done. */
int netpolicy_allow(const char* mac_text, char* why, int whysz) {
    unsigned char mac[6];
    char name[SD_NETDEV_NAMESZ];
    int refuse = 0, fixed;
    if (!g_np_owner || !np_mac(mac_text, mac)) { snprintf(why, whysz, "netpolicy: bad request"); return -1; }
    if (!np_find_name(mac, name, sizeof name, &fixed) || fixed) { snprintf(why, whysz, "netpolicy: not a device of this network"); return -1; }
    np_clean(name);
    AcquireSRWLockExclusive(&g_np_lock);
    if (g_np.org >= 0 && !g_np.release) refuse = 1;
    else if (np_mine(mac) < 0) {
        if (g_np.n_mine >= SD_NP_OWN) refuse = 2;
        else {
            NpAllow* a = &g_np.mine[g_np.n_mine++];
            memcpy(a->mac, mac, 6);
            a->added = sd_unix_now();
            sd_copy(a->name, sizeof a->name, name);
            np_save_locked();
        }
    }
    ReleaseSRWLockExclusive(&g_np_lock);
    if (refuse) { snprintf(why, whysz, refuse == 1 ? "netpolicy: only the contact allows devices" : "netpolicy: list is full"); return -1; }
    netpolicy_apply(NULL);
    snprintf(why, whysz, "netpolicy: allowed");
    return 0;
}

/* "unallow <mac>": the rule holds for it again. 0 = done. */
int netpolicy_unallow(const char* mac_text, char* why, int whysz) {
    unsigned char mac[6];
    int at;
    if (!g_np_owner || !np_mac(mac_text, mac)) { snprintf(why, whysz, "netpolicy: bad request"); return -1; }
    AcquireSRWLockExclusive(&g_np_lock);
    at = np_mine(mac);
    if (at >= 0) {
        memmove(&g_np.mine[at], &g_np.mine[at + 1], (size_t)(g_np.n_mine - at - 1) * sizeof g_np.mine[0]);
        g_np.n_mine--;
        np_save_locked();
    }
    ReleaseSRWLockExclusive(&g_np_lock);
    if (at < 0) { snprintf(why, whysz, "netpolicy: not on the list"); return -1; }
    netpolicy_apply(NULL);
    snprintf(why, whysz, "netpolicy: no longer allowed");
    return 0;
}

/* "policy <0..3>": the person's choice for this PC. 0 = done. */
int netpolicy_choose(const char* rule, char* why, int whysz) {
    int refuse;
    if (!g_np_owner || !rule || rule[0] < '0' || rule[0] > '3' || rule[1]) { snprintf(why, whysz, "netpolicy: bad request"); return -1; }
    AcquireSRWLockExclusive(&g_np_lock);
    refuse = g_np.org >= 0;
    if (!refuse && g_np.own != rule[0] - '0') { g_np.own = rule[0] - '0'; np_save_locked(); }
    ReleaseSRWLockExclusive(&g_np_lock);
    if (refuse) { snprintf(why, whysz, "netpolicy: the contact decides"); return -1; }
    netpolicy_apply(NULL);
    snprintf(why, whysz, "netpolicy: rule %c", rule[0]);
    return 0;
}

/* The organisation's word, as the server has it for this PC: rule "" = it leaves it to the PC,
 * "<0..3>r" = people here may allow a device, "<0..3>-" = they may not; and the devices it allows,
 * twelve digits each, with spaces between. 1 = something changed. */
int netpolicy_sync(const char* rule, const char* macs) {
    static unsigned char list[SD_NP_ORG][6];            /* the heartbeat's thread only */
    int org = -1, rel = 1, n = 0, changed;
    const char* p = macs ? macs : "";
    if (!g_np_owner || !rule) return 0;
    if (rule[0]) {
        if (rule[0] < '0' || rule[0] > '3' || (rule[1] != 'r' && rule[1] != '-') || rule[2]) return 0;     /* a word of a later server: what holds stays */
        org = rule[0] - '0';
        rel = rule[1] == 'r';
    }
    while (*p) {
        char one[16];
        int k = 0, j;
        while (*p == ' ') p++;
        while (*p && *p != ' ' && k < (int)sizeof one - 1) one[k++] = *p++;
        one[k] = 0;
        while (*p && *p != ' ') p++;
        if (n < SD_NP_ORG && np_mac(one, list[n])) {
            for (j = 0; j < n; j++) if (memcmp(list[j], list[n], 6) == 0) break;
            if (j == n) n++;
        }
    }
    AcquireSRWLockExclusive(&g_np_lock);
    changed = g_np.org != org || g_np.release != rel || g_np.n_theirs != n || memcmp(g_np.theirs, list, (size_t)n * 6) != 0;
    if (changed) {
        g_np.org = org; g_np.release = rel; g_np.n_theirs = n;
        memcpy(g_np.theirs, list, (size_t)n * 6);
        np_save_locked();
    }
    ReleaseSRWLockExclusive(&g_np_lock);
    if (!changed) return 0;
    sd_log("netpolicy: the contact's word: rule %s, %d device(s) allowed", rule[0] ? rule : "(left to this PC)", n);
    netpolicy_apply(NULL);
    return 1;
}

/* What holds, as JSON: m = the rule in force, w = whose (1 = the organisation's), o = the person's
 * own choice, r = 1: people here may allow a device, a = the devices allowed [{m, n, w: 0 = by
 * somebody at this PC, 1 = by the organisation}]. For the contact's page: only what is theirs to
 * know (above) - under the organisation's rule; otherwise w = 0 and nothing else. Its length. */
int netpolicy_json(int contact, char* out, int cap) {
    int i, len;
    if (cap < 128) { if (cap > 0) out[0] = 0; return 0; }
    AcquireSRWLockShared(&g_np_lock);
    if (contact && g_np.org < 0) len = snprintf(out, (size_t)cap, "{\"m\":0,\"w\":0,\"r\":1,\"a\":[");
    else if (contact) len = snprintf(out, (size_t)cap, "{\"m\":%d,\"w\":1,\"r\":%d,\"a\":[", np_rule(), g_np.release);
    else len = snprintf(out, (size_t)cap, "{\"m\":%d,\"w\":%d,\"o\":%d,\"r\":%d,\"a\":[", np_rule(), g_np.org >= 0, g_np.own, g_np.org < 0 || g_np.release);
    for (i = 0; i < g_np.n_theirs + g_np.n_mine; i++) {
        int mine = i >= g_np.n_theirs;
        const NpAllow* a = mine ? &g_np.mine[i - g_np.n_theirs] : NULL;
        const unsigned char* m = mine ? a->mac : g_np.theirs[i];
        char esc[SD_NETDEV_NAMESZ * 6 + 8] = "";
        if (mine && contact && g_np.org < 0) break;
        if (cap - len < (int)sizeof esc + 80) break;            /* always room to close the list */
        if (mine) sd_json_escape(esc, sizeof esc, a->name);
        len += snprintf(out + len, (size_t)(cap - len), "%s{\"m\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"n\":\"%s\",\"w\":%d}",
                        out[len - 1] == '[' ? "" : ",", m[0], m[1], m[2], m[3], m[4], m[5], esc, !mine);
    }
    ReleaseSRWLockShared(&g_np_lock);
    len += snprintf(out + len, (size_t)(cap - len), "]}");
    return len;
}

/* ------------------------------ as a part (modules.c) ------------------------------ */

/* The answer to a heartbeat carries both ("netpol", "netpass"). A server that does not know of
 * them says neither, and nothing is changed; an answer that was cut short is no word at all. */
static void netpolicy_on_heartbeat(const char* answer, const char* server, const char* key) {
    static char macs[SD_NP_ORG * 13 + 16];
    char rule[8];
    size_t n = answer ? strlen(answer) : 0;
    (void)server; (void)key;
    while (n && (answer[n - 1] == ' ' || answer[n - 1] == '\r' || answer[n - 1] == '\n' || answer[n - 1] == '\t')) n--;
    if (!n || answer[n - 1] != '}') return;
    if (sd_json_str(answer, "netpol", rule, sizeof rule) && sd_json_str(answer, "netpass", macs, sizeof macs)) netpolicy_sync(rule, macs);
}

static int np_ask_allow(const SdAsk* a, char* why, int cap)   { return netpolicy_allow(a->what, why, cap); }
static int np_ask_unallow(const SdAsk* a, char* why, int cap) { return netpolicy_unallow(a->what, why, cap); }
static int np_ask_choose(const SdAsk* a, char* why, int cap)  { return netpolicy_choose(a->what, why, cap); }
static int np_ask_say(const SdAsk* a, char* out, int cap) {
    int len = netpolicy_json(0, out, cap - 2);
    (void)a;
    out[len++] = '\n';
    out[len] = 0;
    return len;
}
static const SdAskVerb NETPOLICY_ASKS[] = {
    { "netpol", SD_ASK_SAY, np_ask_say },
    { "allow", SD_ASK_DO, np_ask_allow },
    { "unallow", SD_ASK_DO, np_ask_unallow },
    { "policy", SD_ASK_DO, np_ask_choose },
    { NULL, 0, NULL }
};
const SdModule sd_mod_netpolicy = { "netpolicy", netpolicy_start, NULL, NULL, netpolicy_on_heartbeat, NULL, NETPOLICY_ASKS };
