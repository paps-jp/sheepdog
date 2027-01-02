#include "sheepdog.h"
#include <stdlib.h>
#include <string.h>

static int one_value_matches(SdOp op, const char* fv, const char* val) {
    switch (op) {
        case SD_OP_EQUALS:     return sd_striequals(fv, val);
        case SD_OP_CONTAINS:   return sd_stristr(fv, val);
        case SD_OP_STARTSWITH: return sd_stristarts(fv, val);
        case SD_OP_ENDSWITH:   return sd_striends(fv, val);
    }
    return 0;
}

/* a condition holds N values; val_all => AND (all must match), else OR (any). */
static const char* m_get(const SdEvent* e, const char* name);
static int cond_matches(const SdCond* c, const SdEvent* e) {
    const char* fv = m_get(e, c->field);
    int i, hit = 0;
    if (c->val_count == 0) return 0;
    if (!fv) return c->negate;          /* an absent field cannot match, so "matchnot" holds */
    if (c->val_all) {
        hit = 1;
        for (i = 0; i < c->val_count; i++)
            if (!one_value_matches(c->op, fv, c->values[i])) { hit = 0; break; }
    } else {
        for (i = 0; i < c->val_count; i++)
            if (one_value_matches(c->op, fv, c->values[i])) { hit = 1; break; }
    }
    return c->negate ? !hit : hit;
}

int rule_matches(const SdRule* r, const SdEvent* e) {
    int i, positive = 0;
    if (r->category[0] && !sd_striequals(r->category, e->category)) return 0;
    if (r->cond_count == 0) return 0;
    for (i = 0; i < r->cond_count; i++) {
        if (!cond_matches(&r->conds[i], e)) return 0;
        if (!r->conds[i].negate) positive = 1;
    }
    return positive;   /* only "matchnot" lines would fire on everything: never a match */
}

/* ---- the same, for one event against a whole set ----
 * With a thousand rules, finding each field by name and folding case at every comparison is
 * most of the work. Here the event's fields are looked up once (by the number the set gave the
 * name when it was read) and folded to lower case once; a rule's values are in lower case
 * already (rules.c), so the comparisons are plain ones. The answer is the one rule_matches gives.
 * One event at a time, one thread: the thread the sensor's events come on. */
static const SdRuleSet* g_m_rs;
static const SdEvent*   g_m_ev;
static int              g_m_cat;                       /* the event's category in the set; -1 = none of them */
static unsigned char    g_m_state[SD_RULE_FIELDS];     /* 0 = not looked up yet, 1 = absent, 2 = in g_m_val */
static unsigned         g_m_len[SD_RULE_FIELDS];
static const char*      g_m_ptr[SD_RULE_FIELDS];
static char             g_m_val[SD_RULE_FIELDS][SD_MAX_VALUE];
/* The command of a process can be longer than the event has room for (a sensor hands over its
 * first 511 letters). Where more of it was read (who.c, sd_whole_read), the rules are asked
 * about all of it: what stands behind a long run of padding is seen like the rest. */
#define M_WIDE_FIELD "CommandLine"
static const char*      g_m_wide;                      /* NULL = the event's own text */
static char             g_m_big[SD_WHOLE_MAX];
static const char*      g_m_text;                      /* ...the same for a text of any length, in lower case already */
static const char*      g_m_text_field;

void sd_match_wide(const char* text) { g_m_wide = text; }
void sd_match_text(const char* field, const char* lower) { g_m_text = lower; g_m_text_field = field; }

/* a field of the event as the rules see it */
static const char* m_get(const SdEvent* e, const char* name) {
    const char* v = sd_event_get(e, name);
    if (v && g_m_text && e == g_m_ev && _stricmp(name, g_m_text_field) == 0) return g_m_text;
    return (v && g_m_wide && e == g_m_ev && _stricmp(name, M_WIDE_FIELD) == 0) ? g_m_wide : v;
}

void sd_match_begin(const SdRuleSet* rs, const SdEvent* e) {
    int i;
    g_m_rs = rs;
    g_m_ev = e;
    g_m_wide = g_m_text = NULL;
    g_m_cat = -1;
    for (i = 0; i < rs->cat_count; i++)
        if (sd_striequals(rs->cats[i], e->category)) { g_m_cat = i; break; }
    memset(g_m_state, 0, sizeof g_m_state);
}

static const char* m_field(int id, unsigned* len) {
    if (!g_m_state[id]) {
        const char* v = m_get(g_m_ev, g_m_rs->fields[id]);
        if (!v) g_m_state[id] = 1;
        else if (v == g_m_text) {
            g_m_len[id] = (unsigned)strlen(v);
            g_m_ptr[id] = v;
            g_m_state[id] = 2;
        } else {
            int wide = v == g_m_wide;
            char* d = wide ? g_m_big : g_m_val[id];
            unsigned cap = wide ? (unsigned)sizeof g_m_big : SD_MAX_VALUE, n = 0;
            for (; v[n] && n < cap - 1; n++) d[n] = (v[n] >= 'A' && v[n] <= 'Z') ? (char)(v[n] + 32) : v[n];
            d[n] = 0;
            g_m_len[id] = n;
            g_m_ptr[id] = d;
            g_m_state[id] = 2;
        }
    }
    *len = g_m_len[id];
    return g_m_state[id] == 2 ? g_m_ptr[id] : NULL;
}

static int m_value(SdOp op, const char* fv, unsigned fl, const char* val, unsigned vl) {
    switch (op) {
        case SD_OP_EQUALS:     return fl == vl && memcmp(fv, val, vl) == 0;
        case SD_OP_CONTAINS:   return vl == 0 || (vl <= fl && strstr(fv, val) != NULL);
        case SD_OP_STARTSWITH: return vl <= fl && memcmp(fv, val, vl) == 0;
        case SD_OP_ENDSWITH:   return vl <= fl && memcmp(fv + fl - vl, val, vl) == 0;
    }
    return 0;
}

int sd_match_rule(const SdRule* r) {
    int i, k, positive = 0;
    if (r->cat_id == -2) return rule_matches(r, g_m_ev);
    if (r->cat_id >= 0 && r->cat_id != g_m_cat) return 0;
    if (r->cond_count == 0) return 0;
    for (i = 0; i < r->cond_count; i++) {
        const SdCond* c = &r->conds[i];
        const char* fv;
        unsigned fl = 0;
        int hit = 0;
        if (c->field_id < 0) {                       /* a field name the set's list had no room for */
            if (!cond_matches(c, g_m_ev)) return 0;
            if (!c->negate) positive = 1;
            continue;
        }
        if (c->val_count == 0) return 0;
        fv = m_field(c->field_id, &fl);
        if (!fv) { if (!c->negate) return 0; continue; }
        if (c->val_all) {
            hit = 1;
            for (k = 0; k < c->val_count; k++)
                if (!m_value(c->op, fv, fl, c->values[k], c->vlen[k])) { hit = 0; break; }
        } else {
            for (k = 0; k < c->val_count; k++)
                if (m_value(c->op, fv, fl, c->values[k], c->vlen[k])) { hit = 1; break; }
        }
        if (c->negate ? hit : !hit) return 0;
        if (!c->negate) positive = 1;
    }
    return positive;
}

/* One rule firing thousands of times a minute (ransomware renaming a disk,
 * a noisy rule) must not fill the disk, the upload queue and the console.
 * The first SD_BURST_MAX alerts of a rule in a minute go out; the rest are
 * counted and reported in the log. Auto-response still runs for every match. */
#define SD_BURST_MAX       20
#define SD_BURST_WINDOW_MS 60000

static int burst_allows(int rule_index, const SdRule* r) {
    static ULONGLONG start[SD_MAX_RULES];
    static unsigned  count[SD_MAX_RULES];
    static unsigned  dropped[SD_MAX_RULES];
    ULONGLONG now = GetTickCount64();
    if (rule_index < 0 || rule_index >= SD_MAX_RULES) return 1;
    if (start[rule_index] == 0 || now - start[rule_index] >= SD_BURST_WINDOW_MS) {
        if (dropped[rule_index])
            sd_log("rule '%s': %u more alert(s) in the last minute were not recorded", r->id, dropped[rule_index]);
        start[rule_index] = now ? now : 1;
        count[rule_index] = 0;
        dropped[rule_index] = 0;
    }
    if (count[rule_index] < SD_BURST_MAX) { count[rule_index]++; return 1; }
    dropped[rule_index]++;
    return 0;
}

/* A command with characters in it that cannot be seen (hidden.c). One of them in the middle of a
 * word hides the word from a rule, and the command can take it out again before it runs: the rules
 * are asked about the command without them too (a rule that looks for such a character is still
 * asked about the command as it is), and with "-" for each longer dash. hit[i] = what rule i says
 * to that. 1 = there were some; *told = the event with what was found added, where it is worth a
 * word (free it). */
static int engine_bare(SdEngine* g, const SdEvent* e, int whole, unsigned char* hit, SdEvent** told) {
    static char bare[SD_WHOLE_MAX];
    const char* cmd = whole > 0 ? sd_whole_text(e) : sd_event_get(e, M_WIDE_FIELD);
    SdHidden h;
    int i, some;
    if (!cmd) return 0;
    sd_hidden_in(cmd, strlen(cmd), &h);
    some = sd_hidden_strip(cmd, bare, sizeof bare);     /* (bare = the command, where there were none) */
    if (!sd_dash_plain(bare) && !some) return 0;
    if (sd_hidden_word(&h)[0] && (*told = (SdEvent*)malloc(sizeof **told)) != NULL) {
        memcpy(*told, e, sizeof **told);
        sd_hidden_fields(*told, &h);
        e = *told;
    }
    sd_match_begin(g->rs, e);
    sd_match_wide(bare);
    for (i = 0; i < g->rs->rule_count; i++) hit[i] = (unsigned char)(sd_match_rule(&g->rs->rules[i]) != 0);
    return 1;
}

/* What the rules say about one event: every rule that matches is recorded (and answered, where
 * the rule asks for it). 1 = at least one matched; *shown_here = 1 when
 * one of those may be spoken of at this PC (it is not private).
 * `text`: what the event is about where it is longer than the event has room for (engine_inject_text);
 * `said` (SD_MAX_VALUE) then gets what was written down of it. */
static int engine_match(SdEngine* g, const SdEvent* e, const char* text, char* said, int* shown_here) {
    static unsigned char bare_hit[SD_MAX_RULES];
    int i, matched = 0, whole, bare;
    const SdEvent* from = e;    /* (what was read of a long command is held for the event as it came) */
    SdEvent* told = NULL;
    char* lower = text ? sd_script_lower(text) : NULL;
    *shown_here = 0;
    if (text && !lower) return 0;
    /* the whole of a long command, once for the event, while its process still runs: the rules
     * look at all of it, and a detection is written down and sent with all of it (who.c) */
    whole = sd_whole_read(e);
    bare = engine_bare(g, e, whole, bare_hit, &told);
    if (told) e = told;
    sd_match_begin(g->rs, e);
    if (whole > 0) sd_match_wide(sd_whole_text(from));
    if (text) sd_match_text(SD_SCRIPT_FIELD, lower);
    for (i = 0; i < g->rs->rule_count; i++) {
        SdRule* r = &g->rs->rules[i];
        if (sd_match_rule(r) || (bare && bare_hit[i])) {
            int recorded = burst_allows(i, r);
            int act = SD_ACT_NONE;
            g->hits++;
            matched = 1;
            if (!r->priv) *shown_here = 1;
            /* auto-response (rule metadata). User-mode decides here; the kernel
             * only executes via SD_IOCTL_KILL. Safety: refuse self and pid<8. */
            if (r->respond[0] && _stricmp(r->respond, "kill") == 0) {
                const char* fld = r->respond_pid_field[0] ? r->respond_pid_field : "ProcessId";
                const char* v = sd_event_get(e, fld);
                if (v) {
                    unsigned long pid = strtoul(v, NULL, 10);
                    unsigned long me  = GetCurrentProcessId();
                    if (pid >= 8 && pid != me) {
                        sd_log("auto-response: rule '%s' -> kill pid %lu", r->id, pid);
                        act = response_kill(pid) == 0 ? SD_ACT_KILLED : SD_ACT_KILL_FAILED;
                    } else {
                        sd_log("auto-response: refusing suspicious pid %lu (rule '%s')", pid, r->id);
                    }
                }
            }
            if (recorded) {
                /* written down and sent with who did it and who made those programs (who.c). After the
                 * answer above: a program that is to be ended is not kept waiting for a signature. */
                SdEvent* full = (SdEvent*)malloc(sizeof *full);
                const SdEvent* shown = e;
                if (full) {
                    memcpy(full, e, sizeof *full);
                    if (text) {
                        const char* v;
                        sd_script_show(full, r, text, lower);
                        v = sd_event_get(full, SD_SCRIPT_FIELD);
                        if (!said[0] && v) sd_copy(said, SD_MAX_VALUE, v);
                    }
                    sd_who_enrich(full);
                    shown = full;
                }
                if (whole > 0) sd_whole_show(shown);
                sink_emit(g->sink, r, shown);
                sd_modules_alert(r, shown, act);   /* ...to the server, and onto the PC's own list of the newest detections */
                if (whole > 0) sd_whole_show(NULL);   /* (the copy goes; a second rule that matches shows it with its own) */
                free(full);
            }
        }
    }
    sd_match_wide(NULL);
    sd_match_text(NULL, NULL);
    free(told);
    free(lower);
    return matched;
}

/* ---- events that do not come from the sensor ----
 * Something else in this process found a thing the rules should hear of (netdev.c: a device
 * seen on the network for the first time). It is not judged on the finder's thread: the rule
 * set belongs to the thread the sensor's events come on (it is swapped there when new rules
 * arrive), so the event waits here and that thread takes it with its next event. On a PC that
 * is being watched that is at most a minute away (the self-check starts a program each minute). */
static struct { SdEvent* e; char* text; } g_inj[SD_INJECT_MAX];
static volatile LONG g_inj_n;
static volatile LONG g_inj_state;       /* 0 = no lock yet, 1 = being made, 2 = ready */
static CRITICAL_SECTION g_inj_cs;

static void inject_lock(void) {
    if (InterlockedCompareExchange(&g_inj_state, 1, 0) == 0) {
        InitializeCriticalSection(&g_inj_cs);
        InterlockedExchange(&g_inj_state, 2);
    }
    while (g_inj_state != 2) Sleep(1);
    EnterCriticalSection(&g_inj_cs);
}

/* 1 = it waits for the rules; 0 = no room (ask again later) */
int engine_inject_text(const SdEvent* e, const char* text) {
    SdEvent* copy;
    char* t = NULL;
    int ok = 0;
    if (!e) return 0;
    copy = (SdEvent*)malloc(sizeof *copy);
    if (!copy) return 0;
    if (text && (t = _strdup(text)) == NULL) { free(copy); return 0; }
    memcpy(copy, e, sizeof *copy);
    inject_lock();
    if (g_inj_n < SD_INJECT_MAX) { g_inj[g_inj_n].e = copy; g_inj[g_inj_n].text = t; InterlockedIncrement(&g_inj_n); ok = 1; }
    LeaveCriticalSection(&g_inj_cs);
    if (!ok) { free(copy); free(t); }
    return ok;
}

int engine_inject(const SdEvent* e) { return engine_inject_text(e, NULL); }

int engine_waiting(void) { return (int)g_inj_n; }

static void engine_drain(SdEngine* g) {
    static char said[SD_MAX_VALUE];             /* (the sensor's thread, and no other) */
    SdEvent* take[SD_INJECT_MAX];
    char* text[SD_INJECT_MAX];
    int i, k, n;
    inject_lock();
    n = (int)g_inj_n;
    for (i = 0; i < n; i++) { take[i] = g_inj[i].e; text[i] = g_inj[i].text; }
    InterlockedExchange(&g_inj_n, 0);
    LeaveCriticalSection(&g_inj_cs);
    for (i = 0; i < n; i++) {
        SdJudged j;
        g->seen++;
        j.rules = g->rs->rule_count;
        said[0] = 0;
        j.matched = engine_match(g, take[i], text[i], said, &j.shown);
        j.inside = 1;
        for (k = 0; text[i] && k < take[i]->field_count; k++)       /* the parts hear what was written down, no more */
            if (sd_striequals(take[i]->fields[k].name, SD_SCRIPT_FIELD)) sd_copy(take[i]->fields[k].value, SD_MAX_VALUE, said);
        sd_modules_event(take[i], &j);
        free(take[i]);
        free(text[i]);
    }
}

static SdEngine* volatile g_engine;     /* the one that is being fed */

/* What was found and answered on another thread, and is not to wait for the rules (gatekeep.c: a script
 * that was kept from running): written down and sent like what a rule finds. `e` gets the programs' makers. */
void engine_tell(const SdRule* r, SdEvent* e, int act) {
    SdEngine* g = g_engine;
    sd_who_enrich(e);
    if (g) sink_emit(g->sink, r, e);
    sd_modules_alert(r, e, act);
}

void engine_on_event(const SdEvent* e, void* ctx) {
    SdEngine* g = (SdEngine*)ctx;
    SdJudged j;
    g_engine = g;
    g->seen++;
    j.rules = g->rs->rule_count;
    j.matched = engine_match(g, e, NULL, NULL, &j.shown);
    j.inside = 0;
    /* ...and the parts hear of it (modules.c): the page's counts, the record of the last days,
     * the list of running programs, the programs a person does not want to start */
    sd_modules_event(e, &j);
    if (g_inj_n) engine_drain(g);
}
