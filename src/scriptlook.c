/* scriptlook.c - what the rules are shown of a script, and what of it is written down.
 *
 * scripts.c gets the scripts that Windows shows the antivirus just before they run. Here one of
 * them is made ready for the rules of the category ps_script (rules\sheepdog.rules):
 *
 *   sd_script_look   what of it runs, and what is handed to something (psread.c): one line, spaces
 *                    put together. Comments, and text that only goes to the screen or into a file,
 *                    are left out. Most scripts hold no word of any rule, and end here.
 *   sd_script_stops  the same question, for the rules that say "respond = block" only, asked while
 *                    the program waits (gatekeep.c): is this one that is not to run
 *   sd_script_caught ...and it was stopped: what is written down about it
 *   sd_script_show   a rule matched: the places it matched at, with a little around them, and never
 *                    more than SL_SHOWN bytes. What stands behind a password or a key is put out of
 *                    sight first. This is all that is ever written down or sent of a script.
 *
 * The rules themselves are asked in detect.c, like about any other event. What is kept here of them
 * is a copy of their words: a script is looked at on another thread, and the set may be replaced. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include "psread.h"
#include <stdlib.h>
#include <string.h>
#include <wctype.h>

#define SL_FIELD   SD_SCRIPT_FIELD
#define SL_SHOWN   1900             /* bytes of a script that are written down at most (the event has room for SD_MAX_VALUE) */
#define SL_PLACES  16               /* places shown of one match */
#define SL_RULES   256
#define SL_HIDDEN  "***"

/* --------------------------- the words of the rules --------------------------- */

typedef struct { int all, negate, n; char* v[SD_MAX_VALS]; } SlCond;
typedef struct { int n; SlCond c[SD_MAX_CONDS]; char id[64], title[256], ja[256]; } SlRule;
enum { SL_ALL, SL_STOP, SL_SETS };      /* every rule about a script; the ones that stop it */
static SRWLOCK g_sl_lock = SRWLOCK_INIT;
static struct { SlRule* rules; int n; } g_sl[SL_SETS];

static void sl_free(SlRule* r, int n) {
    int i, k, m;
    if (!r) return;
    for (i = 0; i < n; i++) for (k = 0; k < r[i].n; k++) for (m = 0; m < r[i].c[k].n; m++) free(r[i].c[k].v[m]);
    free(r);
}

/* 1 = the rule stops a script, and can be asked before it runs: nothing but its text is known then. */
static int sl_stops(const SdRule* r) {
    int k, asks = 0;
    if (!sd_striequals(r->respond, "block")) return 0;
    for (k = 0; k < r->cond_count; k++) {
        if (!sd_striequals(r->conds[k].field, SL_FIELD) || r->conds[k].op != SD_OP_CONTAINS) { sd_log("rules: '%s' cannot stop a script: it asks for more than its text", r->id); return 0; }
        asks |= !r->conds[k].negate;
    }
    return asks;
}

/* Conditions about anything but the text are left to the rules themselves: here they count as met. */
static void sl_take(const SdRuleSet* rs, int set) {
    SlRule* mine = (SlRule*)calloc(SL_RULES, sizeof *mine);
    SlRule* old;
    int i, k, m, n = 0, was;
    for (i = 0; mine && rs && i < rs->rule_count && n < SL_RULES; i++) {
        const SdRule* r = &rs->rules[i];
        SlRule* to = &mine[n];
        if (!sd_striequals(r->category, SD_SCRIPT_CATEGORY) || (set == SL_STOP && !sl_stops(r))) continue;
        sd_copy(to->id, sizeof to->id, r->id);
        sd_copy(to->title, sizeof to->title, r->title);
        sd_copy(to->ja, sizeof to->ja, r->ja);
        for (k = 0; k < r->cond_count; k++) {
            const SdCond* c = &r->conds[k];
            SlCond* t = &to->c[to->n];
            if (!sd_striequals(c->field, SL_FIELD) || c->op != SD_OP_CONTAINS) continue;
            t->all = c->val_all; t->negate = c->negate;
            for (m = 0; m < c->val_count; m++) if ((t->v[t->n] = _strdup(c->values[m])) != NULL) t->n++;
            to->n++;
        }
        n++;
    }
    AcquireSRWLockExclusive(&g_sl_lock);
    old = g_sl[set].rules; was = g_sl[set].n;
    g_sl[set].rules = mine; g_sl[set].n = mine ? n : 0;
    ReleaseSRWLockExclusive(&g_sl_lock);
    sl_free(old, was);
}

static void sl_plain_ready(void);

/* These are the rules now. */
void sd_script_rules(const SdRuleSet* rs) {
    sl_plain_ready();
    sl_take(rs, SL_ALL);
    sl_take(rs, SL_STOP);
}

/* 1 = at least one rule of the set may match this text (in lower case); `id` (of 64, or NULL) gets its name */
static int sl_wanted(const char* text, int set, char* id) {
    int i, k, m, yes = 0;
    AcquireSRWLockShared(&g_sl_lock);
    for (i = 0; i < g_sl[set].n && !yes; i++) {
        const SlRule* r = &g_sl[set].rules[i];
        int asks = 0;                       /* (a rule that asks for no word of the text would want every script) */
        for (yes = 1, k = 0; yes && k < r->n; k++) {
            const SlCond* c = &r->c[k];
            int hit = c->all;
            asks |= !c->negate;
            for (m = 0; m < c->n; m++) if ((strstr(text, c->v[m]) != NULL) != c->all) { hit = !c->all; break; }
            if (hit == c->negate) yes = 0;
        }
        yes &= asks;
        if (yes && id) sd_copy(id, 64, r->id);
    }
    ReleaseSRWLockShared(&g_sl_lock);
    return yes;
}

/* --------------------------- one script --------------------------- */

static int sl_space(wchar_t c) { return c == ' ' || (c >= 9 && c <= 13) || c == 0x85 || c == 0xa0 || c == 0x2028 || c == 0x2029 || c == 0x3000 || c == 0xfeff || c == 0; }

/* What a letter is when only its look counts: 0 = itself, 1 = it cannot be seen, else the plain letter or
 * digit under its marks, its width or its style. */
static unsigned char g_sl_plain[65536];
static INIT_ONCE g_sl_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK sl_plain_make(PINIT_ONCE once, PVOID arg, PVOID* out) {
    static const wchar_t HIDDEN[][2] = { { 0xad, 0xad }, { 0x34f, 0x34f }, { 0x61c, 0x61c }, { 0x115f, 0x1160 }, { 0x17b4, 0x17b5 }, { 0x180b, 0x180f }, { 0x200b, 0x200f },
        { 0x202a, 0x202e }, { 0x2060, 0x206f }, { 0x3164, 0x3164 }, { 0xfe00, 0xfe0f }, { 0xfeff, 0xfeff }, { 0xffa0, 0xffa0 }, { 0xfff0, 0xfffb }, { 0x300, 0x36f }, { 0x1ab0, 0x1aff }, { 0x1dc0, 0x1dff }, { 0x20d0, 0x20ff } };
    unsigned c, k;
    (void)once; (void)arg; (void)out;
    for (c = 0xa0; c < 0xfffe; c++) {
        wchar_t in = (wchar_t)c, to[32];
        int n;
        if ((c >= 0x2e80 && c < 0xfb00 && !(c >= 0xa640 && c < 0xab70)) || (c >= 0xfb50 && c < 0xfe00)) continue;       /* (the scripts of East Asia, and what stands for no letter) */
        n = NormalizeString(NormalizationKD, &in, 1, to, 32);
        if (n < 1 || to[0] >= 0x80 || !iswalnum(to[0])) continue;
        for (k = 1; k < (unsigned)n; k++) if (to[k] < 0x300 || to[k] > 0x36f) break;         /* one letter, and nothing but marks behind it */
        if (k == (unsigned)n) g_sl_plain[c] = (unsigned char)to[0];
    }
    for (k = 0; k < sizeof HIDDEN / sizeof HIDDEN[0]; k++) for (c = HIDDEN[k][0]; c <= HIDDEN[k][1]; c++) g_sl_plain[c] = 1;
    return TRUE;
}

static void sl_plain_ready(void) { InitOnceExecuteOnce(&g_sl_once, sl_plain_make, NULL, NULL); }      /* (it takes a moment: done before a program waits) */

/* The same text by its look. Returns its length, or 0 when there is nothing in it that looks like something else. */
static size_t sl_by_look(wchar_t* s, size_t n) {
    size_t i, m = 0;
    int any = 0;
    for (i = 0; i < n && s[i] < 0x80; i++) { }
    if (i == n) return 0;
    sl_plain_ready();
    for (i = 0; i < n; i++) {
        wchar_t c = s[i];
        unsigned char to;
        if (c < 0x80) { s[m++] = c; continue; }
        to = g_sl_plain[c];
        if (c == 0xdb40 && i + 1 < n && s[i + 1] >= 0xdc00 && s[i + 1] <= 0xdfff) { i++; any = 1; continue; }              /* (marks and labels that are not shown) */
        if (c == 0xd835 && i + 1 < n && s[i + 1] >= 0xdc00 && s[i + 1] <= 0xdfff) {                                      /* letters for formulas */
            unsigned k = s[i + 1] - 0xdc00u;
            if (k < 0x2a4) to = (unsigned char)(k % 52 < 26 ? 'A' + k % 52 : 'a' + k % 52 - 26);
            else if (k >= 0x3ce) to = (unsigned char)('0' + (k - 0x3ce) % 10);
            if (to) i++;
        }
        if (!to) { s[m++] = c; continue; }
        any = 1;
        if (to != 1) s[m++] = to;
    }
    return any ? m : 0;
}

/* UTF-8, a space at both ends, no two of them together. To be freed. */
static char* sl_line(wchar_t* s, size_t n) {
    size_t i, m = 1;
    int got;
    char* out;
    wchar_t* w = (wchar_t*)malloc((n + 2) * sizeof *w);
    if (!w) return NULL;
    w[0] = ' ';
    for (i = 0; i < n; i++) {
        if (!sl_space(s[i])) w[m++] = s[i];
        else if (w[m - 1] != ' ') w[m++] = ' ';
    }
    if (w[m - 1] != ' ') w[m++] = ' ';
    out = (char*)malloc(m * 3 + 1);
    got = out ? WideCharToMultiByte(CP_UTF8, 0, w, (int)m, out, (int)(m * 3), NULL, NULL) : 0;
    if (out) out[got] = 0;
    free(w);
    return out;
}

/* The letters A-Z in lower case, and nothing else changed: a place in it is a place in the text. */
char* sd_script_lower(const char* text) {
    char* l = _strdup(text);
    char* p;
    for (p = l; p && *p; p++) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
    return l;
}

static int sl_line_wanted(const char* line, int set, char* id) {
    char* l = line ? sd_script_lower(line) : NULL;
    int yes = l ? sl_wanted(l, set, id) : 0;
    free(l);
    return yes;
}

/* `w` (n letters, it is changed) in one line, as a rule of the set may want it: as it is written, or else by its look.
 * To be freed; *yes = 1 when one does. What is given back when none does is the line as written. */
static char* sl_line_for(wchar_t* w, size_t n, int set, char* id, int* yes) {
    char* line = sl_line(w, n);
    char* look;
    *yes = sl_line_wanted(line, set, id);
    if (*yes || !line || (n = sl_by_look(w, n)) == 0) return line;
    look = sl_line(w, n);
    *yes = sl_line_wanted(look, set, id);
    if (*yes) { free(line); return look; }
    free(look);
    return line;
}

/* SD_SCRIPT_RUNS: the words of a rule stand in what runs; *runs = that, to be freed.
 * SD_SCRIPT_TEXT: only in what does not (a comment, a text that is only written).
 * SD_SCRIPT_NONE: nowhere. cut = 1: only the beginning of the script is here. */
int sd_script_look(const wchar_t* s, size_t n, int cut, char** runs) {
    wchar_t* w;
    unsigned char* kind;
    char* line = NULL;
    int found = SD_SCRIPT_NONE, yes;
    *runs = NULL;
    if (!n || n > SD_PS_MAX) return SD_SCRIPT_NONE;
    w = (wchar_t*)malloc((n + 1) * sizeof *w);
    kind = (unsigned char*)malloc(n);
    if (w && kind) {
        sd_ps_read(s, n, cut, kind);
        line = sl_line_for(w, sd_ps_text(s, n, kind, SD_PS_ARG, w, n + 1), SL_ALL, NULL, &yes);
        if (yes) { *runs = line; line = NULL; found = SD_SCRIPT_RUNS; }
        else {
            free(line);
            memcpy(w, s, n * sizeof *w);
            line = sl_line_for(w, n, SL_ALL, NULL, &yes);
            if (yes) found = SD_SCRIPT_TEXT;
        }
    }
    free(line); free(w); free(kind);
    return found;
}

/* 1 = what runs of it is what a rule with "respond = block" is about; `id` (64 bytes) gets the rule. */
int sd_script_stops(const wchar_t* s, size_t n, int cut, char* id) {
    wchar_t* w;
    unsigned char* kind;
    int yes;
    id[0] = 0;
    AcquireSRWLockShared(&g_sl_lock);
    yes = g_sl[SL_STOP].n > 0;
    ReleaseSRWLockShared(&g_sl_lock);
    if (!yes || !n || n > SD_PS_MAX) return 0;
    w = (wchar_t*)malloc((n + 1) * sizeof *w);
    kind = (unsigned char*)malloc(n);
    yes = 0;
    if (w && kind) {
        char* line;
        sd_ps_read(s, n, cut, kind);
        line = sl_line_for(w, sd_ps_text(s, n, kind, SD_PS_ARG, w, n + 1), SL_STOP, id, &yes);
        free(line);
    }
    free(w); free(kind);
    return yes;
}

/* --------------------------- what is shown of it --------------------------- */

static int sl_word(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || (c & 0x80); }

/* hide[i] = 1: this letter stands behind a word for a secret. What is a name of a variable or of a
 * parameter stays: it says nothing. Rather too much than too little. */
static void sl_secrets(const char* l, unsigned char* hide) {
    static const char* const WORDS[] = { "password", "passwd", "passphrase", "passwort", "pwd", "-pass", "secret", "token", "apikey", "api_key", "api-key",
        "accountkey", "accesskey", "access_key", "privatekey", "private_key", "authorization", "bearer", "credential", "signature", "sig=", "-asplaintext", "securestring" };
    size_t i, k, n = strlen(l);
    for (i = 0; i < n; i++) {
        size_t at;
        int tries;
        for (k = 0; k < sizeof WORDS / sizeof WORDS[0]; k++) if (strncmp(l + i, WORDS[k], strlen(WORDS[k])) == 0) break;
        if (k == sizeof WORDS / sizeof WORDS[0] || strncmp(l + i, "-passthru", 9) == 0) continue;
        at = i + strlen(WORDS[k]);
        if (at && l[at - 1] != '=') while (sl_word(l[at])) at++;                /* $passwordOfAll */
        for (tries = 0; tries < 4; tries++) {                                   /* ConvertTo-SecureString -AsPlainText -Force 'x' */
            char q;
            while (l[at] && strchr(" =:,()[]{}@+>", l[at])) at++;
            if ((l[at] == '"' || l[at] == '\'') && l[at + 1] && strchr(" =:,])", l[at + 1])) { at++; continue; }     /* "password": "x" */
            if (l[at] == '-' && sl_word(l[at + 1])) { at++; while (sl_word(l[at]) || l[at] == '-') at++; continue; }
            if (l[at] == '$') break;
            if (strncmp(l + at, "bearer ", 7) == 0 || strncmp(l + at, "basic ", 6) == 0) { at += l[at + 1] == 'e' ? 7 : 6; continue; }
            q = l[at];
            if (q == '"' || q == '\'') {
                for (at++; l[at] && l[at] != q; at++) hide[at] = 1;
                if (!l[at]) break;
                for (at++; l[at] == ' ' || l[at] == ','; at++) { }               /* NetworkCredential('name', 'x') */
                if (l[at] == '"' || l[at] == '\'') { tries--; continue; }
            }
            else for (; l[at] && !strchr(" ;|)}\"'", l[at]); at++) hide[at] = 1;
            break;
        }
    }
    for (i = 0; i + 3 < n; i++) {                                               /* https://name:password@place */
        size_t a, colon = 0;
        if (strncmp(l + i, "://", 3) != 0) continue;
        for (a = i + 3; l[a] && !strchr("/ \"'?#", l[a]) && l[a] != '@'; a++) if (l[a] == ':' && !colon) colon = a;
        if (l[a] == '@') for (k = colon ? colon + 1 : i + 3; k < a; k++) hide[k] = 1;
    }
}

static int sl_by_place(const void* a, const void* b) { size_t x = ((const size_t*)a)[0], y = ((const size_t*)b)[0]; return x < y ? -1 : x > y; }

/* The event's text becomes the places `r` matched at. `lower` = `runs` in lower case. */
void sd_script_show(SdEvent* e, const SdRule* r, const char* runs, const char* lower) {
    size_t at[SL_PLACES][2], n = strlen(runs), around, last = 0, len = 0;
    int i, k, m = 0, field = -1;
    unsigned char* hide;
    char* out;
    for (i = 0; i < e->field_count; i++) if (sd_striequals(e->fields[i].name, SL_FIELD)) field = i;
    if (field < 0) return;
    out = e->fields[field].value;
    out[0] = 0;
    for (i = 0; i < r->cond_count; i++) {
        const SdCond* c = &r->conds[i];
        if (c->negate || !sd_striequals(c->field, SL_FIELD)) continue;
        for (k = 0; k < c->val_count && m < SL_PLACES; k++) {
            const char* p = strstr(lower, c->values[k]);
            if (p) { at[m][0] = (size_t)(p - lower); at[m][1] = at[m][0] + c->vlen[k]; m++; }
        }
    }
    hide = (unsigned char*)calloc(n + 1, 1);
    if (!hide) return;                                  /* (rather nothing than a password) */
    sl_secrets(lower, hide);
    if (!m) { at[0][0] = at[0][1] = 0; m = 1; }
    qsort(at, (size_t)m, sizeof at[0], sl_by_place);
    around = (SL_SHOWN - 8 * (size_t)m) / (size_t)m;    /* bytes for each place, the words themselves among them */
    for (i = 0; i < m; i++) {
        size_t w = at[i][1] - at[i][0], side = around > w ? (around - w) / 2 : 0;
        size_t a = at[i][0] > side ? at[i][0] - side : 0, b = at[i][1] + side < n ? at[i][1] + side : n;
        if (a < last) a = last;
        while (a > 0 && a < n && ((unsigned char)runs[a] & 0xc0) == 0x80) a++;      /* whole letters */
        while (b < n && b > a && ((unsigned char)runs[b] & 0xc0) == 0x80) b--;
        if (b <= a) continue;
        if (a > last && len + 8 < SL_SHOWN) { memcpy(out + len, " ... ", 5); len += 5; }
        for (; a < b && len + 8 < SL_SHOWN; a++) {
            if (!hide[a]) out[len++] = runs[a];
            else if (!a || !hide[a - 1] || a == last) { memcpy(out + len, SL_HIDDEN, 3); len += 3; }
        }
        while (a < b && a > last && ((unsigned char)runs[a] & 0xc0) == 0x80 && len && ((unsigned char)out[len - 1] & 0x80)) {   /* stopped inside a letter */
            unsigned char gone = (unsigned char)out[--len];
            if ((gone & 0xc0) == 0xc0) break;
        }
        last = b;
    }
    if (last < n && len + 8 < SD_MAX_VALUE) { memcpy(out + len, " ...", 4); len += 4; }
    out[len] = 0;
    free(hide);
}

/* A script was stopped by the rule r->id: `r` gets its words, the event's text (a field of `e`) the places
 * the rule is about. 0 = the rule is not there any more. */
int sd_script_caught(const wchar_t* s, size_t n, int cut, SdRule* r, SdEvent* e) {
    wchar_t* w = (wchar_t*)malloc((n + 1) * sizeof *w);
    unsigned char* kind = (unsigned char*)malloc(n + 1);
    char* runs = NULL;
    char* lower = NULL;
    char id[64];
    int i, k, m, ok = 0;
    if (w && kind && n && n <= SD_PS_MAX) {
        sd_ps_read(s, n, cut, kind);
        runs = sl_line_for(w, sd_ps_text(s, n, kind, SD_PS_ARG, w, n + 1), SL_STOP, id, &k);
        lower = runs ? sd_script_lower(runs) : NULL;
    }
    AcquireSRWLockShared(&g_sl_lock);
    for (i = 0; i < g_sl[SL_STOP].n && !ok; i++) {
        const SlRule* from = &g_sl[SL_STOP].rules[i];
        if (strcmp(from->id, r->id) != 0) continue;
        sd_copy(r->title, sizeof r->title, from->title);
        sd_copy(r->ja, sizeof r->ja, from->ja);
        for (k = 0; k < from->n; k++) {
            SdCond* c = &r->conds[k];
            sd_copy(c->field, sizeof c->field, SL_FIELD);
            c->op = SD_OP_CONTAINS; c->negate = from->c[k].negate; c->val_count = from->c[k].n;
            for (m = 0; m < from->c[k].n; m++) { c->values[m] = from->c[k].v[m]; c->vlen[m] = (unsigned short)strlen(from->c[k].v[m]); }
        }
        r->cond_count = from->n;
        if (lower) sd_script_show(e, r, runs, lower);
        r->cond_count = 0;                  /* (the words belong to the copy of the rules) */
        memset(r->conds, 0, sizeof r->conds);
        ok = 1;
    }
    ReleaseSRWLockShared(&g_sl_lock);
    free(w); free(kind); free(runs); free(lower);
    return ok;
}
