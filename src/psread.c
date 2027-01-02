/* psread.c - what in a PowerShell script runs, and what is only text.
 *
 * A dangerous word in a script says little by itself: it may stand in a comment, or in a text that
 * is written to a file. This reads a script the way PowerShell does (its words, its quotes, its
 * blocks; nothing is run) and says of every letter which it is:
 *
 *   SD_PS_RUN      a word that runs: a command, a bare argument, an operator, a variable
 *   SD_PS_ARG      a text handed to something: Get-WmiObject 'Win32_Bios'
 *   SD_PS_KEPT     a text put into a variable that nothing in this script uses
 *   SD_PS_WRITTEN  a text that only goes to the screen or into a file
 *   SD_PS_NOTE     a comment
 *
 * WHERE IT IS NOT SURE, IT SAYS THE STRONGER ONE. A script that does not read to its end is
 * SD_PS_RUN from the first letter to the last. A text that takes a way through a variable is what
 * the variable is used for. The names of variables are not kept apart by where they live.
 *
 * The script comes from anybody. Every step goes forward, the depth and the tables are limited,
 * and what does not fit is "not sure". Nothing here calls Windows. */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include "psread.h"

#define PR_DEPTH 256
#define PR_VARS  4096               /* a power of two; three quarters of it are used */
#define PR_NAME  48

/* where a value goes: one of these, or PR_VAR + the number of a variable */
enum { D_NONE, D_ARG, D_WRITTEN, D_HEAD, D_SINK, PR_VAR };
/* what a bracket is */
enum { F_TOP, F_GROUP, F_CALL, F_PARAM, F_EACH, F_INDEX, F_BLOCK, F_HASH, F_STR };
/* where in a statement we are */
enum { S_START, S_NAME, S_CMD, S_EXPR };
enum { K_NO, K_BLOCK, K_EACH, K_FUNC, K_PARAM };
enum { C_OTHER, C_ECHO, C_SCREEN, C_FILE };

typedef struct { size_t a, b; int var, dest; } PrValue;     /* a piece of a text (var = -1), or a variable that is read */

typedef struct {
    int kind, state, kw, out;       /* out = where what comes out of here goes */
    size_t first;                   /* the values of this pipeline */
    int piped, pipe_bad;            /* commands after the first; one of them does more than writing */
    int assign;                     /* where the statement puts its value; D_NONE = nowhere */
    int target, seen;               /* the variable at the beginning; how many things the statement has */
    int op;                         /* the last thing wants another one: the line goes on */
    /* the command */
    size_t cfirst;
    int cmd, cbad, haspath, param, argdest, comma, words;
    int redir;                      /* the next word is a file behind > */
    int name;                       /* in [ ]: a name stands before */
    int istype;                     /* [Name], not $a[0] */
    size_t sub;                     /* a $( in a text or in a word: where it began */
    int file;                       /* a call that writes: 1 = from the second argument on, 2 = all */
    char type[PR_NAME];             /* the last [type] here */
    /* a text */
    int here;
    wchar_t quote;                  /* ' or " */
    int inside;                     /* it is a part of a word */
    int after;                      /* a block of an if, a try, ... has just ended */
    size_t in, begin, before;       /* a bracket: where its inside begins; the joined text it is added to: its first quote, its end (0 = to none) */
} PrFrame;

typedef struct {
    const wchar_t* s;
    size_t n, i;
    unsigned char* kind;
    PrFrame* f;                     /* the brackets that are open */
    int depth;
    PrValue* v;
    size_t nv, cap;
    wchar_t (*names)[PR_NAME];
    int nnames;
    int bad;                        /* not as PowerShell reads it, or too much */
    int inword;                     /* the letter before belongs to a word that goes on */
    int joined;                     /* the letter before ended a value: .Name and [0] belong to it */
    int member;                     /* it was a .Name: ( begins its arguments */
    int arg;                        /* the next value is handed over, whatever is around it */
    int redefined, indirect;
    char word[PR_NAME]; int nword;  /* the word so far, small letters */
    char last[PR_NAME];             /* the last .Name */
    size_t strend; int plus;        /* 'a' + 'b' */
    size_t strbeg;                  /* the first quote of these */
} Pr;

static int pr_single(wchar_t c) { return c == '\'' || (c >= 0x2018 && c <= 0x201b); }
static int pr_double(wchar_t c) { return c == '"' || (c >= 0x201c && c <= 0x201e); }
static int pr_dash(wchar_t c)   { return c == '-' || (c >= 0x2013 && c <= 0x2015); }
static int pr_line(wchar_t c)   { return c == '\n' || c == '\r'; }
static int pr_space(wchar_t c)  { return c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == 0xa0 || c == 0x85 || (c > 0x7f && iswspace(c)); }
static int pr_id(wchar_t c)     { return c == '_' || (c < 0x80 ? (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z') : iswalnum(c) != 0); }
static int pr_digit(wchar_t c)  { return c >= '0' && c <= '9'; }
/* a letter that ends any word (not < and >: a>b is one word) */
static int pr_ends(wchar_t c)   { return !c || pr_line(c) || pr_space(c) || (c < 0x80 && strchr("(){};,|&", (int)c)); }
static wchar_t pr_at(const Pr* p, size_t i) { return i < p->n ? p->s[i] : 0; }
static PrFrame* pr_top(Pr* p) { return &p->f[p->depth]; }

static int pr_one_of(const char* list, const char* w) {     /* "|a|b|" */
    char k[PR_NAME + 3];
    size_t n = strlen(w);
    if (!n || n >= PR_NAME || strchr(w, '|')) return 0;
    k[0] = '|'; memcpy(k + 1, w, n); k[n + 1] = '|'; k[n + 2] = 0;
    return strstr(list, k) != NULL;
}

static void pr_paint(Pr* p, size_t a, size_t b, int kind) { for (; a < b; a++) p->kind[a] = (unsigned char)(kind | (p->kind[a] & SD_PS_SKIP)); }
static void pr_skip(Pr* p, size_t i) { p->kind[i] |= SD_PS_SKIP; }

static void pr_value(Pr* p, size_t a, size_t b, int var, int dest) {
    if (p->nv == p->cap) {
        size_t cap = p->cap ? p->cap * 2 : 256;
        PrValue* v = (PrValue*)realloc(p->v, cap * sizeof *v);
        if (!v) { p->bad = 1; return; }
        p->v = v; p->cap = cap;
    }
    p->v[p->nv].a = a; p->v[p->nv].b = b; p->v[p->nv].var = var; p->v[p->nv].dest = dest;
    p->nv++;
}

/* The number of a variable; -1 = it lives elsewhere (env:, function:) or PowerShell itself uses it. */
static int pr_name(Pr* p, const wchar_t* s, size_t n) {
    static const wchar_t* const SCOPE[] = { L"global:", L"script:", L"local:", L"private:", L"using:" };
    wchar_t k[PR_NAME];
    size_t i;
    unsigned h = 2166136261u;
    for (i = 0; i < sizeof SCOPE / sizeof SCOPE[0]; i++) {
        size_t w = wcslen(SCOPE[i]);
        if (n > w && _wcsnicmp(s, SCOPE[i], w) == 0) { s += w; n -= w; break; }
    }
    while (n > 1 && s[n - 1] == '?') n--;
    for (i = 0; i < n; i++) if (s[i] == ':') return -1;
    if (!n || n >= PR_NAME) return -1;
    for (i = 0; i < n; i++) { k[i] = (wchar_t)towlower(s[i]); h = (h ^ k[i]) * 16777619u; }
    k[n] = 0;
    if ((k[0] == 'p' && k[1] == 's') || !wcscmp(k, L"_") || !wcscmp(k, L"args") || !wcscmp(k, L"input") || !wcscmp(k, L"this") || !wcscmp(k, L"ofs")) return -1;
    for (h &= PR_VARS - 1; p->names[h][0]; h = (h + 1) & (PR_VARS - 1)) if (!wcscmp(p->names[h], k)) return (int)h;
    if (p->nnames >= PR_VARS / 4 * 3) return PR_VARS;       /* the rest are taken for one variable: what is done with one of them is done with all */
    p->nnames++;
    wcscpy(p->names[h], k);
    return (int)h;
}

/* ---- what a statement does with its values ---- */

static void pr_turn(Pr* p, size_t from, int what, int into) {
    for (; from < p->nv; from++) if (p->v[from].dest == what) p->v[from].dest = into;
}

static void pr_command_end(Pr* p) {
    PrFrame* f = pr_top(p);
    int only;
    if (f->state != S_CMD) return;
    only = f->cmd != C_OTHER && !f->cbad;
    pr_turn(p, f->cfirst, D_SINK, !only ? D_ARG : f->cmd == C_ECHO ? (f->piped ? D_ARG : D_HEAD) : D_WRITTEN);
    if (f->piped && !(only && f->cmd != C_ECHO)) f->pipe_bad = 1;
    f->cmd = C_OTHER;
}

static void pr_begin(Pr* p) {       /* a new statement */
    PrFrame* f = pr_top(p);
    f->state = f->kind == F_CALL || f->kind == F_INDEX ? S_EXPR : S_START;
    f->first = p->nv;
    f->piped = f->pipe_bad = f->seen = f->op = 0;
    f->assign = D_NONE;
    f->target = -1;
}

static void pr_word_end(Pr* p);
static void pr_end(Pr* p) {         /* the statement is over */
    PrFrame* f = pr_top(p);
    pr_word_end(p);
    pr_command_end(p);
    pr_turn(p, f->first, D_HEAD, f->piped ? (f->pipe_bad ? D_ARG : D_WRITTEN) : f->assign != D_NONE ? f->assign : f->out);
    pr_begin(p);
    p->joined = p->member = p->arg = p->plus = 0;
    p->strend = 0;
}

static void pr_command(Pr* p) {     /* a command begins (its name comes) */
    PrFrame* f = pr_top(p);
    f->state = S_CMD;
    f->cfirst = p->nv;
    f->cmd = C_OTHER;
    f->cbad = f->haspath = f->param = f->comma = f->words = f->redir = 0;
    f->argdest = D_ARG;
    f->seen++;
    f->kw = K_NO;
}

enum { P_NO, P_PATH, P_VALUE, P_TAKES };
/* The word that ends here: the name of the command, or one of its -Parameters. */
static void pr_word_end(Pr* p) {
    static const struct { const char* name; int is; } PARAMS[] = {
        { "path", P_PATH }, { "literalpath", P_PATH }, { "filepath", P_PATH }, { "value", P_VALUE }, { "inputobject", P_VALUE }, { "object", P_VALUE },
        { "message", P_VALUE }, { "encoding", P_TAKES }, { "erroraction", P_TAKES }, { "ea", P_TAKES }, { "separator", P_TAKES }, { "foregroundcolor", P_TAKES },
        { "backgroundcolor", P_TAKES }, { "width", P_TAKES }, { "force", P_NO }, { "append", P_NO }, { "nonewline", P_NO }, { "noclobber", P_NO },
        { "noenumerate", P_NO }, { "confirm", P_NO }, { "verbose", P_NO } };
    PrFrame* f = pr_top(p);
    int i, n = p->nword;
    if (!p->inword) return;
    p->inword = 0;
    if (f->state != S_CMD) return;
    p->word[n < PR_NAME ? n : 0] = 0;
    if (f->words == 1) {
        const char* w = p->word;
        if (pr_one_of("|echo|write|write-output|", w)) f->cmd = C_ECHO;
        else if (pr_one_of("|write-host|write-verbose|write-warning|write-debug|write-information|write-error|out-host|out-null|", w)) f->cmd = C_SCREEN;
        else if (pr_one_of("|set-content|add-content|out-file|", w)) f->cmd = C_FILE;
        if (pr_one_of("|sal|nal|ipal|", w)) p->redefined = 1;
        if (pr_one_of("|gv|", w)) p->indirect = 1;
    } else if (p->word[0] == '-' && n > 1 && !pr_digit((wchar_t)p->word[1])) {
        f->param = P_NO;
        for (i = 0; i < (int)(sizeof PARAMS / sizeof PARAMS[0]); i++) if (n > 2 && strncmp(PARAMS[i].name, p->word + 1, (size_t)n - 1) == 0) { f->param = PARAMS[i].is; break; }
        if (i == (int)(sizeof PARAMS / sizeof PARAMS[0])) f->cbad = 1;      /* -PassThru, -OutVariable: it goes on from here */
    }
}

/* An argument begins: where does it go? */
static int pr_arg(Pr* p) {
    PrFrame* f = pr_top(p);
    if (f->redir) { f->redir = 0; return D_ARG; }
    if (f->comma) { f->comma = 0; return f->argdest; }
    f->argdest = D_ARG;
    if (f->cmd == C_ECHO || f->cmd == C_SCREEN) f->argdest = f->param == P_TAKES ? D_ARG : D_SINK;
    if (f->cmd == C_FILE) {
        if (f->param == P_VALUE) f->argdest = D_SINK;
        else if (f->param == P_PATH) f->haspath = 1;
        else if (f->param == P_NO) { if (f->haspath) f->argdest = D_SINK; f->haspath = 1; }
    }
    f->param = P_NO;
    return f->argdest;
}

/* A value stands here (a text, a variable, a bracket): where does it go? What follows it is set too. */
static int pr_dest(Pr* p) {
    PrFrame* f = pr_top(p);
    int d = D_HEAD;
    if (f->state == S_NAME) { pr_command(p); f->words = 1; d = D_ARG; }     /* & 'name' */
    else if (f->state == S_CMD) d = p->inword || p->joined ? (p->inword ? D_ARG : f->argdest) : pr_arg(p);
    else { f->state = S_EXPR; f->seen++; }
    if (p->arg) d = D_ARG;
    p->arg = 0;
    f->op = f->name = 0;
    return d;
}

static void pr_open(Pr* p, int kind, int out) {
    PrFrame* f;
    if (p->depth + 1 >= PR_DEPTH) { p->bad = 1; return; }
    f = &p->f[++p->depth];
    memset(f, 0, sizeof *f);
    f->kind = kind; f->out = out;
    pr_begin(p);
    pr_top(p)->in = p->i; pr_top(p)->begin = p->strbeg; pr_top(p)->before = p->plus ? p->strend : 0;
    p->inword = p->joined = p->member = p->arg = p->plus = 0;
    p->strend = 0;
}

/* ---- words that begin a statement ---- */

static int pr_command_name(const char* w) {
    return pr_one_of("|echo|write|write-output|write-host|write-verbose|write-warning|write-debug|write-information|write-error|out-host|out-null|set-content|add-content|out-file|", w);
}

/* 1 = it was one, and the statement goes on as it says */
static int pr_keyword(Pr* p, const char* w) {
    PrFrame* f = pr_top(p);
    int own = pr_one_of("|class|enum|", w);
    if (pr_one_of("|if|elseif|else|while|until|for|switch|do|try|catch|finally|trap|", w)) { f->kw = K_BLOCK; return 1; }
    if (pr_one_of("|begin|process|end|clean|dynamicparam|data|parallel|sequence|inlinescript|", w)) {       /* only before a block: anybody may have a command of that name */
        size_t i = p->i;
        while (i < p->i + 1024 && (pr_space(pr_at(p, i)) || pr_line(pr_at(p, i)))) i++;
        if (pr_at(p, i) != '{') return 0;
        f->kw = K_BLOCK;
        return 1;
    }
    if (!strcmp(w, "foreach")) { f->kw = K_EACH; return 1; }
    if (!strcmp(w, "param")) { f->kw = K_PARAM; return 1; }
    if (pr_one_of("|return|throw|exit|", w)) { f->kw = K_NO; return 1; }
    if (own) p->indirect = 1;                       /* its variables are read as $this.name */
    else if (!pr_one_of("|function|filter|workflow|configuration|", w)) return 0;
    {   /* the name, up to its bracket */
        char name[PR_NAME];
        size_t k = 0;
        const char* n = name;
        while (p->i < p->n && pr_space(p->s[p->i])) p->i++;
        for (; p->i < p->n && !pr_ends(p->s[p->i]) && !(own && p->s[p->i] == ':'); p->i++)
            if (p->s[p->i] != '`' && k + 1 < sizeof name) name[k++] = p->s[p->i] < 0x80 ? (char)towlower(p->s[p->i]) : '?';
        name[k] = 0;
        if (strchr(name, ':')) n = strrchr(name, ':') + 1;
        if (pr_command_name(n)) p->redefined = 1;
        f->kw = K_FUNC;
    }
    return 1;
}

static int pr_number(const Pr* p, size_t i) {      /* 12, 0x1f, 1.5kb, 1..3; not 7z */
    if (pr_at(p, i) == '0' && (pr_at(p, i + 1) | 32) == 'x') { for (i += 2; iswxdigit(pr_at(p, i)); i++) { } }
    else {
        while (pr_digit(pr_at(p, i))) i++;
        if (pr_at(p, i) == '.' && pr_at(p, i + 1) != '.') for (i++; pr_digit(pr_at(p, i)); i++) { }
        if ((pr_at(p, i) | 32) == 'e' && (pr_digit(pr_at(p, i + 1)) || ((pr_at(p, i + 1) == '-' || pr_at(p, i + 1) == '+') && pr_digit(pr_at(p, i + 2))))) for (i += 2; pr_digit(pr_at(p, i)); i++) { }
    }
    while (pr_at(p, i) && wcschr(L"kmgtpbldusynKMGTPBLDUSYN", pr_at(p, i))) i++;
    return !(pr_id(pr_at(p, i)) || pr_at(p, i) == '\\' || pr_at(p, i) == ':' || (pr_at(p, i) == '.' && pr_id(pr_at(p, i + 1)) && !pr_digit(pr_at(p, i + 1))));
}

/* Does an expression begin with this sign? -not $a, -5, !$a; but -name and !name are commands. */
static int pr_sign(const Pr* p, wchar_t c, wchar_t c1) {
    static const wchar_t* const W[] = { L"not", L"bnot", L"join", L"split", L"isplit", L"csplit" };
    size_t k = 1, i;
    if (c != '!' && c != '+' && !pr_dash(c)) return 0;
    if (pr_digit(c1)) return c != '!' && pr_number(p, p->i + 1);
    if (!pr_id(c1)) return 1;
    if (c == '+') return 1;
    if (c == '!') return 0;
    while (k < 8 && pr_id(pr_at(p, p->i + k))) k++;
    for (i = 0; i < sizeof W / sizeof W[0]; i++) if (wcslen(W[i]) == k - 1 && _wcsnicmp(p->s + p->i + 1, W[i], k - 1) == 0) return 1;
    return 0;
}

/* ---- texts ---- */

/* $name, ${name}, $_ at i: its length, 0 = a $ and no more */
static size_t pr_variable(const Pr* p, size_t i, size_t* from, size_t* len) {
    size_t k = i + 1;
    wchar_t c = pr_at(p, k);
    if (c == '{') {
        for (k++; k < p->n && p->s[k] != '}' && k < i + 1024; k++) if (p->s[k] == '`') k++;
        if (pr_at(p, k) != '}') return 0;
        *from = i + 2; *len = k - i - 2;
        return k + 1 - i;
    }
    if (c == '$' || c == '^' || (c == '?' && !pr_id(pr_at(p, k + 1)))) { *from = k; *len = 1; return 2; }
    while (pr_id(pr_at(p, k)) || pr_at(p, k) == '?' || (pr_at(p, k) == ':' && pr_at(p, k + 1) != ':' && k > i + 1 && (pr_id(pr_at(p, k + 1)) || pr_at(p, k + 1) == '?'))) k++;
    *from = i + 1; *len = k - i - 1;
    return *len ? k - i : 0;
}

/* `x: the ` goes, where x stays the letter it is. Its length. */
static size_t pr_escape(Pr* p) {
    wchar_t c = pr_at(p, p->i + 1);
    if (p->i + 1 >= p->n) return 1;
    if (c == '\r' && pr_at(p, p->i + 2) == '\n') return 3;
    if (!pr_line(c) && !wcschr(L"0abfnrtv", c)) pr_skip(p, p->i);
    return 2;
}

static void pr_text_begin(Pr* p) {
    wchar_t c = p->s[p->i];
    int here = c == '@', inside = p->inword, d;
    size_t a = p->i;
    PrFrame* f;
    d = pr_dest(p);
    if (inside) { pr_skip(p, a); d = D_ARG; }
    if (!(p->plus && p->strend && !here && !inside)) p->strbeg = a;
    else for (; p->strend <= a + 1; p->strend++) pr_skip(p, p->strend - 1);    /* 'a' + 'b' */
    if (here) c = p->s[p->i + 1];
    pr_open(p, F_STR, d);
    if (p->bad) return;
    f = pr_top(p);
    f->here = here; f->quote = pr_single(c) ? '\'' : '"'; f->inside = inside;
    f->first = a;                               /* here: where the piece began */
    p->i += here ? 2 : 1;
    if (here) {
        while (!pr_line(p->s[p->i])) p->i++;     /* (it is there: pr_here) */
        p->i += p->s[p->i] == '\r' && pr_at(p, p->i + 1) == '\n' ? 2 : 1;
    }
}

static int pr_here(const Pr* p) {       /* @' or @" and then nothing on the line */
    size_t k = p->i + 2;
    if (!pr_single(pr_at(p, p->i + 1)) && !pr_double(pr_at(p, p->i + 1))) return 0;
    while (pr_space(pr_at(p, k))) k++;
    return pr_line(pr_at(p, k));
}

static void pr_piece(Pr* p, size_t end) {
    PrFrame* f = pr_top(p);
    if (f->inside) { f->first = end; return; }  /* a part of a word is the word */
    if (end > f->first) pr_value(p, f->first, end, -1, f->out);
    f->first = end;
}

static void pr_text(Pr* p) {            /* inside a text, up to its end or to a $( */
    PrFrame* f = pr_top(p);
    int plain = f->quote == '\'';
    size_t from, len, w;
    while (p->i < p->n) {
        wchar_t c = p->s[p->i];
        int q = plain ? pr_single(c) : pr_double(c), end = 0;
        if (f->here) end = q && pr_line(p->s[p->i - 1]) && pr_at(p, p->i + 1) == '@';
        else if (q && (plain ? pr_single(pr_at(p, p->i + 1)) : pr_double(pr_at(p, p->i + 1)))) { p->i += 2; continue; }
        else end = q;
        if (end) {
            int inside = f->inside, here = f->here;
            size_t begin = f->begin;
            if (inside) pr_skip(p, p->i);
            p->i += here ? 2 : 1;
            pr_piece(p, p->i);
            p->depth--;
            p->inword = inside; p->joined = !inside; p->member = 0;
            p->plus = 0; p->strend = here || inside ? 0 : p->i; p->strbeg = begin;
            return;
        }
        if (!plain && c == '`') {
            /* `$name is read by whoever runs the text later */
            if (pr_at(p, p->i + 1) == '$' && (w = pr_variable(p, p->i + 1, &from, &len)) != 0) pr_value(p, 0, 0, pr_name(p, p->s + from, len), f->out);
            p->i += pr_escape(p);
            if (p->i > p->n) p->i = p->n;
            continue;
        }
        if (c == '$') {
            if (!plain && pr_at(p, p->i + 1) == '(') {
                int out = f->inside ? D_ARG : f->out;
                pr_piece(p, p->i);
                p->i += 2;
                f->first = p->i;
                pr_open(p, F_GROUP, out);
                pr_top(p)->sub = p->i;
                return;
            }
            w = pr_variable(p, p->i, &from, &len);
            if (w) {
                pr_value(p, 0, 0, pr_name(p, p->s + from, len), f->inside ? D_ARG : f->out);
                if (!plain) { p->i += w; continue; }
            }
        }
        p->i++;
    }
    pr_piece(p, p->n);
}

/* ---- the script ---- */

/* Nothing that counts from a up to b: spaces, notes, and these letters. */
static int pr_nothing(const Pr* p, size_t a, size_t b, const wchar_t* but) {
    for (; a < b; a++) if (!pr_space(p->s[a]) && !pr_line(p->s[a]) && (p->kind[a] & ~SD_PS_SKIP) != SD_PS_NOTE && !(p->s[a] && wcschr(but, p->s[a]))) return 0;
    return 1;
}
static void pr_skip_to(Pr* p, size_t a, size_t b) { for (; a < b; a++) pr_skip(p, a); }

static void pr_close(Pr* p, wchar_t c) {
    PrFrame* f;
    int k, was, word, only;
    size_t beg = p->strbeg, end = p->strend, before;
    pr_end(p);
    f = pr_top(p); k = f->kind; word = f->inside; before = f->before;
    /* ('a'), ('a' + 'b'): a text in brackets is the text */
    only = k == F_GROUP && c == ')' && end && beg >= f->in && end <= p->i && pr_nothing(p, f->in, beg, L"($@") && pr_nothing(p, end, p->i, L")");
    if (f->sub) {
        /* PowerShell looks for the end of these by counting ( and ), also those in quotes. Where
         * that is another end than the one we found, it does not read what we read. */
        size_t i;
        int open = 1;
        for (i = f->sub; i < p->i && open; i++) open += p->s[i] == '(' ? 1 : p->s[i] == ')' ? -1 : 0;
        if (open != 1) { p->bad = 1; return; }
        if (only) { pr_skip_to(p, f->sub - 2, beg + 1); pr_skip_to(p, end - 1, p->i + 1); }            /* "a$('b')c" */
        else if (pr_nothing(p, f->sub, p->i, L"")) pr_skip_to(p, f->sub - 2, p->i + 1);                  /* "a$()b" */
    }
    if (c == ')' ? k != F_GROUP && k != F_CALL && k != F_PARAM && k != F_EACH : c == ']' ? k != F_INDEX : k != F_BLOCK && k != F_HASH) { p->bad = 1; return; }
    p->i++;
    p->depth--;
    was = pr_top(p)->kind;
    if (was == F_STR || word) { p->nword = 1; p->word[0] = '\1'; }       /* (the word around it: no name we know) */
    if (was == F_STR) { pr_top(p)->first = p->i; return; }
    if (word) { p->inword = 1; return; }
    p->joined = pr_top(p)->state != S_START;
    if (!only) return;
    if (before) { pr_skip_to(p, before - 1, beg + 1); beg = f->begin; }          /* 'a' + ('b' + 'c') */
    p->strbeg = beg; p->strend = end;
}

static void pr_note(Pr* p) {
    size_t a = p->i;
    if (p->s[p->i] == '#') while (p->i < p->n && !pr_line(p->s[p->i])) p->i++;
    else {
        for (p->i += 2; p->i < p->n && !(p->s[p->i] == '#' && pr_at(p, p->i + 1) == '>'); p->i++) { }
        if (p->i >= p->n) p->bad |= 2;          /* no end */
        else p->i += 2;
    }
    pr_paint(p, a, p->i, SD_PS_NOTE);
}

/* The line is over; does the statement go on with a | on the next one? (PowerShell 7) */
static int pr_pipe_follows(const Pr* p) {
    size_t i = p->i;
    for (;;) {
        while (pr_line(pr_at(p, i)) || pr_space(pr_at(p, i))) i++;
        if (pr_at(p, i) != '#') return pr_at(p, i) == '|';
        while (i < p->n && !pr_line(p->s[i])) i++;
    }
}

/* After a block: does the same statement go on? */
static int pr_goes_on(const Pr* p) {
    static const wchar_t* const W[] = { L"else", L"elseif", L"catch", L"finally", L"while", L"until" };
    size_t k = 0, i;
    while (k < 8 && pr_id(pr_at(p, p->i + k))) k++;
    for (i = 0; i < sizeof W / sizeof W[0]; i++) if (wcslen(W[i]) == k && _wcsnicmp(p->s + p->i, W[i], k) == 0) return 1;
    return 0;
}

static void pr_assign(Pr* p) {
    PrFrame* f = pr_top(p);
    if (f->kind == F_HASH) f->assign = D_NONE;
    else if (f->assign != D_NONE || f->target < 0) f->assign = D_ARG;
    else {
        f->assign = PR_VAR + f->target;
        if (f->first < p->nv && p->v[f->first].var == f->target) p->v[f->first].dest = D_NONE;     /* it is written, not read */
    }
    f->state = S_START;
    f->seen = 1; f->op = 1; f->target = -1;
    p->joined = p->member = 0;
}

/* Letters of a word, up to its end or to a quote or a $ in it. */
static void pr_word(Pr* p) {
    if (!p->inword) { p->nword = 0; p->inword = 1; }
    while (p->i < p->n) {
        wchar_t c = p->s[p->i];
        if (pr_ends(c) || pr_single(c) || pr_double(c)) return;
        if (c == '$' && (pr_at(p, p->i + 1) == '(' || pr_at(p, p->i + 1) == '{' || pr_id(pr_at(p, p->i + 1)))) return;
        if (c == '`') {
            size_t w = pr_escape(p);
            if (w == 2 && p->nword < PR_NAME) p->word[p->nword++] = p->s[p->i + 1] < 0x80 ? (char)towlower(p->s[p->i + 1]) : '?';
            if (pr_line(pr_at(p, p->i + 1))) return;
            p->i += w;
            if (p->i > p->n) p->i = p->n;
            continue;
        }
        if (c == ':' && p->nword > 1 && p->word[0] == '-' && p->word[1] != '-' && !pr_digit((wchar_t)p->word[1])) { p->i++; return; }
        if (p->nword < PR_NAME) p->word[p->nword++] = pr_dash(c) ? '-' : c < 0x80 ? (char)towlower(c) : '?';
        p->i++;
    }
}

static void pr_bracket(Pr* p, wchar_t c) {     /* ( { [ $( @( @{ at i */
    PrFrame* f = pr_top(p);
    int at = c == '@' || c == '$', d, kw = f->kw, member = p->member, joined = p->joined, file = 0;
    wchar_t b = at ? pr_at(p, p->i + 1) : c;
    p->i += at ? 2 : 1;
    if (b == '[') {
        size_t k = p->i, m = 0;
        if (f->state == S_START || f->state == S_NAME) f->state = S_EXPR;
        f->type[0] = 0;
        if (!joined) {
            for (; k < p->n && (pr_id(p->s[k]) || p->s[k] == '.') && m + 1 < sizeof f->type; k++) f->type[m++] = p->s[k] < 0x80 ? (char)towlower(p->s[k]) : '?';
            f->type[pr_at(p, k) == ']' ? m : 0] = 0;
        }
        f->op = 0;
        pr_open(p, F_INDEX, D_ARG);
        pr_top(p)->istype = !joined;
        return;
    }
    if (b == '{' && !at && kw != K_NO) {        /* the block of an if, a function, ... */
        d = kw == K_FUNC ? D_ARG : f->assign != D_NONE ? f->assign : f->out;
        if (d == D_NONE) d = D_ARG;
        f->kw = K_NO;
        f->state = S_START;
        f->seen = 0;
        f->after = 1;
        pr_open(p, F_BLOCK, d);
        return;
    }
    if (b == '(' && !at && kw != K_NO) {
        int k = kw == K_EACH ? F_EACH : kw == K_BLOCK ? F_GROUP : F_PARAM;
        if (kw == K_PARAM) f->kw = K_NO;
        pr_open(p, k, k == F_PARAM ? D_NONE : D_ARG);
        return;
    }
    if (b == '(' && !at && (member || (f->kind == F_INDEX && f->name))) {        /* .Name( */
        if (member && f->type[0]) {
            if (pr_one_of("|io.file|system.io.file|", f->type) && pr_one_of("|writealltext|writealllines|appendalltext|appendalllines|", p->last)) file = 1;
            if (pr_one_of("|console|system.console|", f->type) && pr_one_of("|write|writeline|", p->last)) file = 2;
        }
        pr_open(p, F_CALL, file == 2 ? D_WRITTEN : D_ARG);
        pr_top(p)->file = file;
        return;
    }
    d = pr_dest(p);
    if (f->state == S_CMD) pr_word_end(p);
    pr_open(p, b == '(' ? F_GROUP : at ? F_HASH : F_BLOCK, b == '{' && !at ? D_ARG : d);
}

static void pr_read(Pr* p) {
    while (p->i < p->n && !(p->bad & 1)) {
        PrFrame* f = pr_top(p);
        wchar_t c = p->s[p->i], c1 = pr_at(p, p->i + 1);
        size_t from, len, w;
        int whole;

        if (f->kind == F_STR) { pr_text(p); continue; }

        /* ---- between the words ---- */
        if (c == '`' && (pr_line(c1) || p->i + 1 >= p->n)) { pr_word_end(p); p->joined = p->member = 0; p->i += c1 == '\r' && pr_at(p, p->i + 2) == '\n' ? 3 : 2; if (p->i > p->n) p->i = p->n; continue; }
        if (pr_space(c)) { pr_word_end(p); p->joined = p->member = 0; p->i++; continue; }
        if (!c) { p->bad = 1; break; }
        whole = p->inword || (p->joined == 2 && f->state == S_CMD);          /* $a#b, handed over, is one word */
        if (c == '<' && c1 == '#' && !whole) { pr_word_end(p); p->joined = p->member = 0; pr_note(p); continue; }
        if (c == '#' && !whole) { pr_note(p); continue; }
        if (pr_line(c)) {
            pr_word_end(p);
            p->i++;
            p->joined = p->member = f->redir = 0;
            if (f->kind == F_CALL || f->kind == F_INDEX || f->op || f->comma || f->state == S_NAME) continue;
            if (f->state == S_START && (!f->seen || f->kw != K_NO)) continue;     /* (an if waits for its block) */
            if (f->state != S_START && pr_pipe_follows(p)) { f->op = 1; continue; }
            pr_end(p);
            continue;
        }
        if (f->after) { f->after = 0; if (!pr_goes_on(p)) { pr_end(p); f->kw = K_NO; } }
        if (c == ';') { pr_end(p); f->kw = K_NO; p->i++; continue; }
        if (c == ')' || c == '}' || (c == ']' && f->kind == F_INDEX)) { pr_close(p, c); continue; }
        if (c == '|' || c == '&') {
            if (c1 == c) { pr_end(p); f->op = 0; p->i += 2; continue; }
            if (c == '&' && (f->state == S_START || f->state == S_NAME)) { f->state = S_NAME; f->kw = K_NO; p->i++; continue; }
            if (c == '&') { pr_end(p); p->i++; continue; }              /* in the background */
            pr_word_end(p);
            pr_command_end(p);
            f->piped++;
            f->state = S_NAME; f->op = 0;
            p->joined = p->member = p->plus = 0; p->strend = 0;
            p->i++;
            continue;
        }
        if (c == ',') {
            pr_word_end(p);
            p->joined = p->member = p->plus = 0; p->strend = 0;
            p->i++;
            if (f->kind == F_PARAM) { pr_end(p); continue; }
            if (f->kind == F_CALL) { pr_end(p); if (f->file == 1) f->out = D_WRITTEN; continue; }
            if (f->state == S_CMD) f->comma = 1; else { f->op = 1; f->target = -1; f->seen++; }
            continue;
        }
        if (!whole && f->state == S_CMD && ((c >= '1' && c <= '6') || c == '*') && c1 == '>') { p->i++; continue; }    /* 2> */
        if (!whole && (c == '>' || c == '<')) {
            p->i++;
            if (pr_at(p, p->i) == '>') p->i++;
            if (f->state != S_CMD) { pr_command(p); f->words = 2; }
            if (pr_at(p, p->i) == '&') { p->i += 2; if (p->i > p->n) p->i = p->n; }
            else f->redir = 1;                  /* the file: no argument of the command */
            p->joined = p->member = 0;
            continue;
        }

        /* ---- a word that goes on ---- */
        if (whole) {
            if (!p->inword) { p->inword = 1; p->nword = 1; p->word[0] = '\1'; p->joined = 0; }
            if (pr_single(c) || pr_double(c)) { pr_text_begin(p); continue; }
            if (c == '$' && c1 == '(') { p->i += 2; pr_open(p, F_GROUP, D_ARG); pr_top(p)->inside = 1; pr_top(p)->sub = p->i; continue; }
            if (c == '$' && (w = pr_variable(p, p->i, &from, &len)) != 0) {
                pr_value(p, 0, 0, pr_name(p, p->s + from, len), D_ARG);
                if (p->nword < PR_NAME) p->word[p->nword++] = '\1';
                p->i += w;
                continue;
            }
            if (c == '(' || c == '{') { pr_word_end(p); continue; }
            w = p->i;
            pr_word(p);
            if (p->i == w) p->i++;
            continue;
        }

        /* ---- texts and variables ---- */
        if (pr_single(c) || pr_double(c)) { pr_text_begin(p); continue; }
        if (c == '@' && (pr_single(c1) || pr_double(c1))) { if (!pr_here(p)) { p->bad = 1; break; } pr_text_begin(p); continue; }
        if (c == '(' || c == '{' || ((c == '@' || c == '$') && c1 == '(') || (c == '@' && c1 == '{')) { pr_bracket(p, c); continue; }
        if ((c == '$' && (w = pr_variable(p, p->i, &from, &len)) != 0) || (c == '@' && pr_id(c1) && (w = pr_variable(p, p->i, &from, &len)) != 0)) {
            int first = !f->seen && f->state != S_CMD, d = pr_dest(p), v = pr_name(p, p->s + from, len);
            if (first) f->target = v;
            f->kw = K_NO;
            if (v >= 0) pr_value(p, 0, 0, v, d);
            p->i += w;
            c = pr_at(p, p->i);
            p->joined = f->state != S_CMD || pr_ends(c) || c == '[' || (c == '.' && pr_at(p, p->i + 1) != '.') || (c == ':' && pr_at(p, p->i + 1) == ':') ? 1 : 2;
            p->member = 0;
            continue;
        }

        /* ---- .Name and [0] of the value before ---- */
        if (p->joined && c == '[') { pr_bracket(p, c); continue; }
        if ((p->joined || f->state == S_EXPR) && ((c == '.' && c1 != '.') || (c == ':' && c1 == ':') || (c == '?' && c1 == '.'))) {
            size_t k = 0;
            p->i += c == '.' ? 1 : 2;
            if (f->state == S_EXPR) while (pr_space(pr_at(p, p->i))) p->i++;
            while (p->i < p->n && (pr_id(p->s[p->i]) || (f->istype && p->s[p->i] == '#') || (p->s[p->i] == '`' && pr_id(pr_at(p, p->i + 1))))) {
                if (p->s[p->i] == '`') { p->i += pr_escape(p) - 1; continue; }
                if (k + 1 < sizeof p->last) p->last[k++] = p->s[p->i] < 0x80 ? (char)towlower(p->s[p->i]) : '?';
                p->i++;
            }
            p->last[k] = 0;
            p->joined = 1; p->member = 1;
            if (!k) { p->arg = 1; if (f->state == S_EXPR) f->op = 1; }      /* .'Name', .$name: the next one says it */
            continue;
        }

        /* ---- the beginning of a statement, or of a command ---- */
        if (f->state == S_START || f->state == S_NAME) {
            size_t a = p->i;
            if (c == '[') { pr_bracket(p, c); continue; }
            if (c == ']') { pr_command(p); f->words = 2; p->i++; continue; }
            if (c == '.' && f->state == S_START && (pr_space(c1) || pr_single(c1) || pr_double(c1) || c1 == '$' || c1 == '(' || c1 == '{')) { f->state = S_NAME; f->kw = K_NO; p->i++; continue; }
            if (f->state == S_START) {
                if (pr_dash(c) && f->kw != K_NO) { for (p->i++; pr_id(pr_at(p, p->i)); p->i++) { } continue; }      /* switch -regex */
                if (pr_sign(p, c, c1) || (pr_digit(c) && pr_number(p, p->i))) { f->state = S_EXPR; f->kw = K_NO; f->seen++; continue; }
                if (c == ':' && pr_id(c1)) {            /* a label */
                    size_t e = a + 1;
                    while (pr_id(pr_at(p, e))) e++;
                    if (pr_ends(pr_at(p, e))) { p->i = e; continue; }
                }
                if (f->kind == F_HASH && !f->op) { f->state = S_EXPR; f->seen++; continue; }                         /* a key */
                if (pr_id(c)) {
                    char k[PR_NAME];
                    size_t e = a, m = 0;
                    for (; pr_id(pr_at(p, e)); e++) if (m + 1 < sizeof k) k[m++] = p->s[e] < 0x80 ? (char)towlower(p->s[e]) : '?';
                    k[m] = 0;
                    if (pr_ends(pr_at(p, e))) {                     /* (if[ is a word) */
                        p->i = e;
                        if (pr_keyword(p, k)) { f->op = 0; if (f->kw != K_NO && f->assign == D_NONE) f->seen = 0; continue; }
                        p->i = a;
                    }
                }
            }
            pr_command(p);
            f->op = 0;
            f->words = 1;
            pr_word(p);
            if (p->i == a) p->i++;
            continue;
        }

        /* ---- in a command ---- */
        if (f->state == S_CMD) {
            size_t a = p->i;
            if (c == '-' && c1 == '-' && pr_at(p, p->i + 2) == '%' && !p->joined && pr_ends(pr_at(p, p->i + 3))) {      /* the rest of the line as it is */
                int q = 0;
                for (; p->i < p->n && !pr_line(p->s[p->i]) && !(p->s[p->i] == '|' && !q); p->i++) if (p->s[p->i] == '"') q = !q;
                continue;
            }
            f->words++;
            if (p->joined) p->joined = 0;                   /* $dir\name: still the same one */
            else if (!pr_dash(c) || pr_digit(c1)) (void)pr_arg(p); else f->comma = 0;
            pr_word(p);
            if (p->i == a) p->i++;
            if (pr_dash(c) && p->s[p->i - 1] == ':') { f->cbad = 1; pr_word_end(p); }        /* -Name:value */
            continue;
        }

        /* ---- in an expression ---- */
        if (c == '[') { pr_bracket(p, c); continue; }
        if (c == '=') { pr_assign(p); p->i++; continue; }
        if (pr_id(c)) {
            size_t a = p->i;
            while (pr_id(pr_at(p, p->i)) || (f->istype && pr_at(p, p->i) == '#')) p->i++;
            if (f->kind == F_EACH && p->i - a == 2 && _wcsnicmp(p->s + a, L"in", 2) == 0 && f->target >= 0 && f->assign == D_NONE) { pr_assign(p); continue; }
            f->op = 0; f->seen++; f->name = 1;
            p->joined = 1; p->member = 0;
            continue;
        }
        if (pr_dash(c) && pr_id(c1) && !pr_digit(c1)) { for (p->i++; pr_id(pr_at(p, p->i)); p->i++) { } f->op = 1; p->joined = p->member = p->plus = 0; p->strend = 0; continue; }
        if ((c == '+' || pr_dash(c)) && c1 == c) { p->i += 2; p->joined = p->member = 0; continue; }            /* ++ */
        if (c1 == '=' && wcschr(L"+-*/%", c)) { p->i++; continue; }
        if (c == '?' && c1 == '?') { p->i += 2; if (pr_at(p, p->i) == '=') continue; f->op = 1; p->joined = 0; continue; }
        if (c == '`') { (void)pr_escape(p); p->i++; continue; }
        p->plus = c == '+' && p->strend != 0;
        if (!p->plus) p->strend = 0;
        p->joined = p->member = f->name = 0;
        f->op = 1;
        p->i++;
    }
}

/* Is one of these words anywhere, whatever quotes and ` stand in it? */
static int pr_mentions(const wchar_t* s, size_t n, const char* const* words) {
    size_t i, k;
    for (; *words; words++) {
        const char* w = *words;
        for (i = 0; i < n; i++) {
            size_t m = 0;
            if ((s[i] | 32) != w[0]) continue;
            for (k = i; k < n && w[m] && k < i + 64; k++) {
                if (s[k] == '`' || pr_single(s[k]) || pr_double(s[k])) continue;
                if ((wchar_t)towlower(pr_dash(s[k]) ? '-' : s[k]) != (wchar_t)w[m]) break;
                m++;
            }
            if (!w[m]) return 1;
        }
    }
    return 0;
}

int sd_ps_read(const wchar_t* s, size_t n, int cut, unsigned char* kind) {
    static const char* const INDIRECT[] = { "variable:", "psvariable", "get-variable", "variablevalue", NULL };
    static const char* const REDEFINED[] = { "set-alias", "new-alias", "import-alias", "alias:", "function:", "variable:", "env:\\", NULL };
    Pr p;
    size_t i;
    int round, more, ok = 0;
    unsigned char* use = NULL;              /* what is done with a variable: 1 written, 2 kept, 4 handed over; 8 = it is read */
    memset(kind, SD_PS_RUN, n);
    if (n > SD_PS_MAX) return 0;
    memset(&p, 0, sizeof p);
    p.s = s; p.n = n; p.kind = kind;
    p.f = (PrFrame*)calloc(PR_DEPTH, sizeof *p.f);
    p.names = (wchar_t (*)[PR_NAME])calloc(PR_VARS + 1, sizeof *p.names);
    use = (unsigned char*)calloc(PR_VARS + 1, 1);
    if (!p.f || !p.names || !use) goto out;
    p.f[0].kind = F_TOP; p.f[0].out = D_WRITTEN;
    pr_begin(&p);
    if (n && s[0] == 0xfeff) p.i = 1;
    pr_read(&p);
    if ((p.bad & 1) || (!cut && (p.bad || p.depth))) goto out;
    if (!p.depth) pr_end(&p);

    p.indirect |= pr_mentions(s, n, INDIRECT);
    p.redefined |= pr_mentions(s, n, REDEFINED);
    for (i = 0; i < p.nv; i++) {
        PrValue* v = &p.v[i];
        if (v->dest == D_HEAD || v->dest == D_SINK || cut || (p.redefined && v->dest == D_WRITTEN) || (p.indirect && v->dest >= PR_VAR)) v->dest = D_ARG;
        if (v->var >= 0 && v->dest != D_NONE) use[v->var] |= (unsigned char)(8 | (v->dest == D_ARG ? 4 : v->dest == D_WRITTEN ? 1 : 0));
    }
    for (more = 1, round = 0; more && round < 40; round++) {            /* $a = $b: what is done with a is done with b */
        more = 0;
        for (i = 0; i < p.nv; i++) {
            PrValue* v = &p.v[i];
            unsigned char u;
            if (v->var < 0 || v->dest < PR_VAR) continue;
            u = use[v->dest - PR_VAR]; u = u & 8 ? u & 7 : 2;
            if (u & ~use[v->var]) { use[v->var] |= u; more = 1; }
        }
    }
    if (more) for (i = 0; i < p.nv; i++) if (p.v[i].dest >= PR_VAR) p.v[i].dest = D_ARG;
    for (i = 0; i < p.nv; i++) {
        const PrValue* v = &p.v[i];
        int k = SD_PS_ARG;
        if (v->var >= 0 || v->b <= v->a) continue;
        if (v->dest == D_WRITTEN) k = SD_PS_WRITTEN;
        else if (v->dest >= PR_VAR) { int u = use[v->dest - PR_VAR]; k = u & 4 ? SD_PS_ARG : !(u & 8) || (u & 2) || !(u & 1) ? SD_PS_KEPT : SD_PS_WRITTEN; }
        pr_paint(&p, v->a, v->b, k);
    }
    ok = 1;
out:
    if (!ok) memset(kind, SD_PS_RUN, n);
    free(p.f); free(p.names); free(p.v); free(use);
    return ok;
}

size_t sd_ps_text(const wchar_t* s, size_t n, const unsigned char* kind, int upto, wchar_t* out, size_t cap) {
    size_t i, m = 0;
    int gap = 0;
    if (!cap) return 0;
    for (i = 0; i < n && m + 1 < cap; i++) {
        if (kind[i] & SD_PS_SKIP) continue;             /* (also a note between 'a' + 'b') */
        if (kind[i] > upto) { if (!gap) out[m++] = ' '; gap = 1; continue; }
        gap = 0;
        out[m++] = s[i];
    }
    out[m] = 0;
    return m;
}
