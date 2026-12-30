/* The rule loader (src/rules.c): a rule that cannot be read exactly as it is
 * written is left out as a whole, the rules around it stay in use, and a file
 * with no usable rule is an error (the agent must not run with nothing to
 * look for). */
#define sd_modules_event test_event        /* what the parts of the agent are told of an event: looked at here */
#include "../../src/detect.c"
#undef sd_modules_event
#include "t.h"
static SdJudged g_judged;
void test_event(const SdEvent* e, const SdJudged* j) { (void)e; g_judged = *j; }
#include <string.h>
#include <stdlib.h>

static char g_path[MAX_PATH];
static SdRuleSet* g_rs;

static int load(const char* text, size_t len) {
    FILE* f = fopen(g_path, "wb");
    if (!f) return -99;
    fwrite(text, 1, len ? len : strlen(text), f);
    fclose(f);
    return rules_load(g_path, g_rs);
}
static int has(const char* id) {
    int i;
    for (i = 0; i < g_rs->rule_count; i++) if (strcmp(g_rs->rules[i].id, id) == 0) return 1;
    return 0;
}
#define BIG (4u * 1024 * 1024)      /* the shipped file, with the rules made from Sigma, is close to 1 MB */

/* An event made from a rule's own values: its category, and for each condition that must hold
 * a field value that holds it. `upper` = in capitals (matching ignores case). */
static void event_for(const SdRule* r, SdEvent* e, int upper) {
    int i, k;
    memset(e, 0, sizeof *e);
    sd_copy(e->category, sizeof e->category, r->category);
    for (i = 0; i < r->cond_count && e->field_count < SD_MAX_FIELDS; i++) {
        const SdCond* c = &r->conds[i];
        SdField* f = NULL;
        char v[SD_MAX_VALUE];
        size_t n = 0;
        if (c->negate) continue;
        for (k = 0; k < e->field_count; k++) if (_stricmp(e->fields[k].name, c->field) == 0) f = &e->fields[k];
        v[0] = 0;
        if (c->op == SD_OP_CONTAINS || c->op == SD_OP_ENDSWITH) n += (size_t)snprintf(v + n, sizeof v - n, "\\Device\\HarddiskVolume3\\x ");
        for (k = 0; k < (c->val_all ? c->val_count : 1); k++) n += (size_t)snprintf(v + n, sizeof v - n, "%s", c->values[k]);
        if (c->op == SD_OP_CONTAINS || c->op == SD_OP_STARTSWITH) n += (size_t)snprintf(v + n, sizeof v - n, " tail");
        if (upper) for (k = 0; v[k]; k++) if (v[k] >= 'a' && v[k] <= 'z') v[k] = (char)(v[k] - 32);
        if (f) {                        /* two conditions on one field: both texts, one after the other */
            size_t have = strlen(f->value);
            snprintf(f->value + have, sizeof f->value - have, " %s", v);
        } else {
            f = &e->fields[e->field_count++];
            sd_copy(f->name, sizeof f->name, c->field);
            sd_copy(f->value, sizeof f->value, v);
        }
    }
}

#define GOOD(id) "[rule]\ntitle = t\nid = " id "\nlevel = low\ncategory = process_creation\nja = x\ndo = y\n" \
                 "match = Image|endswith \\a.exe\n"

int main(int argc, char** argv) {
    char* big;
    size_t n;
    int i, r;
    if (argc < 3) { printf("usage: rules_test <scratch dir> <shipped rules file>\n"); return 2; }
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("rules_test\n");
    snprintf(g_path, sizeof g_path, "%s\\rules-test.rules", argv[1]);
    g_rs = (SdRuleSet*)malloc(sizeof *g_rs);
    big = (char*)malloc(BIG);
    if (!g_rs || !big) return 2;

    r = rules_load(argv[2], g_rs);
    n = 0;
    {   /* count the [rule] lines of the shipped file ourselves */
        FILE* sf = fopen(argv[2], "rb");
        if (sf) {
            const char* q;
            size_t got = fread(big, 1, BIG - 1, sf);
            fclose(sf);
            big[got] = 0;
            for (q = big; (q = strstr(q, "[rule]")) != NULL; q += 6)
                if (q == big || q[-1] == '\n') n++;
        }
    }
    CHECK(r > 0 && (int)n == r, "every rule of the shipped file is in use (%d of %d)", r, (int)n);
    for (i = 0, n = 0; i < g_rs->rule_count; i++)
        if (g_rs->rules[i].id[0] && g_rs->rules[i].title[0] && g_rs->rules[i].level[0] && g_rs->rules[i].category[0]) n++;
    CHECK((int)n == r, "every shipped rule has an id, a title, a level and a category");
    {
        int i, priv = 0, seen = 0, loud = 0;
        for (i = 0; i < g_rs->rule_count; i++) {
            const SdRule* q = &g_rs->rules[i];
            priv += q->priv;
            if (strcmp(q->category, "program_seen") == 0) { seen++; loud += !q->priv; }
        }
        CHECK(loud == 0, "every shipped rule about a program that was only seen is private (%d of them, %d private in all)", seen, priv);
    }
    {   /* the fast way of the monitoring loop (sd_match_begin / sd_match_rule) says what rule_matches says:
         * every shipped rule against events made from every shipped rule, as written and in capitals */
        SdEvent* e = (SdEvent*)malloc(sizeof *e);
        int ev, k, up, differ = 0, self = 0, pairs = 0, theirs = 0, named = 0;
        LARGE_INTEGER f0, t0, t1, t2;
        double fast = 0, slow = 0;
        QueryPerformanceFrequency(&f0);
        for (ev = 0; e && ev < g_rs->rule_count; ev++) {
            for (up = 0; up < 2; up++) {
                unsigned char* a = (unsigned char*)big;      /* the answers of the slow way */
                event_for(&g_rs->rules[ev], e, up);
                QueryPerformanceCounter(&t0);
                for (k = 0; k < g_rs->rule_count; k++) a[k] = (unsigned char)rule_matches(&g_rs->rules[k], e);
                QueryPerformanceCounter(&t1);
                sd_match_begin(g_rs, e);
                for (k = 0; k < g_rs->rule_count; k++) if (sd_match_rule(&g_rs->rules[k]) != a[k]) differ++;
                QueryPerformanceCounter(&t2);
                slow += (double)(t1.QuadPart - t0.QuadPart); fast += (double)(t2.QuadPart - t1.QuadPart);
                pairs += g_rs->rule_count;
                if (a[ev]) self++;
            }
            if (g_rs->rules[ev].author[0]) { theirs++; if (strncmp(g_rs->rules[ev].id, "sigma_", 6) == 0) named++; }
        }
        CHECK(e && differ == 0, "the fast way and rule_matches agree on every pair (%d pairs, %d differ)", pairs, differ);
        CHECK(self >= g_rs->rule_count, "events made from the rules' own values set their rules off (%d of %d, as written and in capitals)",
              self, 2 * g_rs->rule_count);
        CHECK(theirs == named, "a rule that names an author is one made from Sigma, by its id (%d of %d)", named, theirs);
        printf("  note one event against all %d rules: %.0f us the fast way, %.0f us by rule_matches (%d fields, %d categories, %u bytes of values)\n",
               g_rs->rule_count, fast * 1e6 / (double)f0.QuadPart / (2.0 * g_rs->rule_count),
               slow * 1e6 / (double)f0.QuadPart / (2.0 * g_rs->rule_count), g_rs->field_count, g_rs->cat_count, g_rs->pool_used);
        free(e);
    }
    {   /* what the "test detection" button of the PC's own page starts (src/localui.c): its own rule, and no other */
        SdEvent e;
        int hits = 0, mine = 0, quiet = 0;
        memset(&e, 0, sizeof e);
        sd_copy(e.category, sizeof e.category, "process_creation");
        sd_copy(e.fields[0].name, sizeof e.fields[0].name, "Image");
        sd_copy(e.fields[0].value, sizeof e.fields[0].value, "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe");
        sd_copy(e.fields[1].name, sizeof e.fields[1].name, "CommandLine");
        sd_copy(e.fields[1].value, sizeof e.fields[1].value, "\"C:\\Windows\\System32\\cmd.exe\" /d /c rem " SD_TEST_MARK);
        sd_copy(e.fields[2].name, sizeof e.fields[2].name, "ParentImage");
        sd_copy(e.fields[2].value, sizeof e.fields[2].value, "\\Device\\HarddiskVolume3\\Program Files\\sheepdog\\sheepdogw.exe");
        e.field_count = 3;
        for (i = 0; i < g_rs->rule_count; i++)
            if (rule_matches(&g_rs->rules[i], &e)) {
                hits++;
                if (strcmp(g_rs->rules[i].id, SD_TEST_RULE_ID) == 0 && strcmp(g_rs->rules[i].level, "low") == 0 &&
                    g_rs->rules[i].ja[0] && !g_rs->rules[i].respond[0]) mine = 1;
            }
        CHECK(hits == 1 && mine, "the test detection of the page raises its own rule and no other: low, in plain words, nothing is ended (%d)", hits);
        sd_copy(e.fields[1].value, sizeof e.fields[1].value, "\"C:\\Windows\\System32\\cmd.exe\" /d /c rem hello");
        for (i = 0; i < g_rs->rule_count; i++) if (rule_matches(&g_rs->rules[i], &e)) quiet++;
        CHECK(quiet == 0, "...and the same program without the words raises nothing");
    }

    CHECK(load("# nothing here\n\n", 0) == -1, "a file with no rule is an error, not 'loaded 0 rules'");
    CHECK(load("title = x\nmatch = Image|endswith \\a.exe\n", 0) == -1, "lines outside any [rule] do not make a rule");

    CHECK(load(GOOD("a"), 0) == 1 && has("a") && g_rs->rules[0].cond_count == 1, "one good rule loads");
    CHECK(load("\xEF\xBB\xBF" GOOD("a") GOOD("b"), 0) == 2 && has("a") && has("b"),
          "a byte-order mark at the start does not hide the first rule");
    CHECK(load("[rule]\r\ntitle = t\r\nid = crlf\r\nmatch = Image|endswith \\a.exe\r\nor = \\b.exe", 0) == 1 && has("crlf") &&
          g_rs->rules[0].conds[0].val_count == 2 && strcmp(g_rs->rules[0].conds[0].values[1], "\\b.exe") == 0,
          "CRLF line ends and a last line without a line end are read");

    /* each broken rule sits between two good ones: it goes, they stay */
#define BETWEEN(broken, what) do { \
        r = load(GOOD("a") broken GOOD("c"), 0); \
        CHECK(r == 2 && has("a") && has("c") && !has("b"), what " is left out, the rules around it stay (%d in use)", r); \
    } while (0)
    BETWEEN("[rule]\nid = b\nmatch = Image|endswith \\b.exe\nmach = CommandLine|contains -enc\n", "a rule with a mistyped key");
    BETWEEN("[rule]\nid = b\nmatch = Image|endswith \\b.exe\nand = \\c.exe\nor = \n", "a rule with an 'or' that has no value");
    BETWEEN("[rule]\nid = b23456789012345678901234567890123456789012345678901234567890123456789012345678901234567890"
            "1234567890123456789012345678901234567890\nmatch = Image|endswith \\b.exe\n", "a rule whose id is too long");
    BETWEEN("[rules]\nid = b\nmatch = Image|endswith \\b.exe\n", "a section that is not [rule]");
    r = load(GOOD("a") "[rule]\nid = b\nmach = x\n[other]\nmatch = Image|endswith \\b.exe\n" GOOD("c"), 0);
    CHECK(r == 2 && has("a") && has("c") && !has("b"), "a broken rule does not become whole through a section that follows it");
    BETWEEN("[rule]\nid = b\nmatch = Image|endswith \\b.exe\nthis line has no equals sign\n", "a rule with a line that has no '='");
    BETWEEN("[rule]\nid = b\nmatch = Image|contians \\b.exe\n", "a rule with an unknown way to compare");
    BETWEEN("[rule]\nid = b\nmatch = Image\n", "a rule whose match has no value");
    BETWEEN("[rule]\nid = b\nmatchnot = Image|endswith \\b.exe\n", "a rule with only matchnot lines");
    BETWEEN("[rule]\ntitle = no id\nmatch = Image|endswith \\b.exe\n", "a rule with no id");
    BETWEEN("[rule]\nid = b\nor = \\b.exe\n", "a rule that starts with 'or'");
    BETWEEN("[rule]\nid = b\n", "a rule with no condition");
    BETWEEN("[rule]\nid = b\nmatch = Image|endswith \\b.exe\nor = \"\"\n", "a rule with an empty value");
    BETWEEN("[rule]\nid = b\n"
            "match = A x\nmatch = B x\nmatch = C x\nmatch = D x\nmatch = E x\nmatch = F x\nmatch = G x\nmatch = H x\nmatch = I x\n",
            "a rule with more conditions than fit");
    BETWEEN("[rule]\nid = b\nmatch = A x\nor = 1\nor = 2\nor = 3\nor = 4\nor = 5\nor = 6\nor = 7\nor = 8\nor = 9\nor = 10\nor = 11\nor = 12\n",
            "a rule with more values in one condition than fit");

    /* a value that would have been cut short */
    n = (size_t)snprintf(big, 400000, GOOD("a") "[rule]\nid = b\nmatch = CommandLine|contains ");
    memset(big + n, 'v', 600); n += 600;
    n += (size_t)snprintf(big + n, 400000 - n, "\n" GOOD("c"));
    r = load(big, n);
    CHECK(r == 2 && has("a") && has("c") && !has("b"), "a rule whose value is longer than the agent keeps is left out, not cut short");

    /* a line longer than the read buffer */
    n = (size_t)snprintf(big, 400000, GOOD("a") "[rule]\nid = b\nmatch = Image|endswith \\b.exe\nor = ");
    memset(big + n, 'w', 4095 - 5); n += 4095 - 5;      /* "or = www..." fills the read buffer exactly */
    /* ...so a reader that took the rest as a line of its own would see a new rule start here */
    n += (size_t)snprintf(big + n, 400000 - n, "[rule]\nid = ghost\nmatch = Image|endswith \\g.exe\n" GOOD("c"));
    r = load(big, n);
    CHECK(r == 2 && has("a") && has("c") && !has("b") && !has("ghost"),
          "a line longer than the buffer drops its rule and its rest is not read as a line of its own (%d in use)", r);

    /* the last rule of the file is broken */
    r = load(GOOD("a") "[rule]\nid = b\nmatch = Image|contians \\b.exe", 0);
    CHECK(r == 1 && has("a") && !has("b"), "a broken rule at the very end of the file is left out too");
    r = load("[rule]\nid = b\nmach = x\n", 0);
    CHECK(r == -1 && g_rs->rule_count == 0, "a file whose only rule is broken is an error");
    r = load("", 0);
    CHECK(r == -1, "an empty file is an error");
    r = load("[RULE]\nid = up\nmatch = Image|endswith \\a.exe\n[rule\nid = half\nmatch = Image|endswith \\b.exe\n", 0);
    CHECK(r == 1 && has("up") && !has("half"), "'[rule' without its bracket: its lines are not a rule, the rule before it stays (%d)", r);


    /* more rules than fit */
    for (i = 0, n = 0; i < SD_MAX_RULES + 5; i++)
        n += (size_t)snprintf(big + n, 400000 - n, "[rule]\nid = r%d\nmatch = Image|endswith \\a.exe\n", i);
    r = load(big, n);
    {
        char last[32], past[32];
        snprintf(last, sizeof last, "r%d", SD_MAX_RULES - 1);
        snprintf(past, sizeof past, "r%d", SD_MAX_RULES + 2);
        CHECK(r == SD_MAX_RULES && has("r0") && has(last) && !has(past), "rules past the limit are not in use and the first %d are", SD_MAX_RULES);
    }

    /* a rule that came from somewhere else says who wrote it, where it is from and under which licence */
    r = load("[rule]\nid = theirs\nauthor = A. Person (Some Lab), B. Other\nsource = https://example.test/r.yml\nlicense = DRL-1.1\n"
             "match = Image|endswith \\A.EXE\n" GOOD("ours"), 0);
    CHECK(r == 2 && strcmp(g_rs->rules[0].author, "A. Person (Some Lab), B. Other") == 0 && !g_rs->rules[1].author[0],
          "author / source / license lines are read, and the author is kept with its rule");
    CHECK(strcmp(g_rs->rules[0].conds[0].values[0], "\\a.exe") == 0 && g_rs->rules[0].conds[0].vlen[0] == 6,
          "a value is kept in lower case (matching ignores case)");
    r = load(GOOD("a") "[rule]\nid = b\nauthr = x\nmatch = Image|endswith \\b.exe\n", 0);
    CHECK(r == 1 && !has("b"), "a key that is not known still leaves its rule out");
    /* "private = yes": for the console only */
    r = load(GOOD("a") "[rule]\nid = b\nprivate = yes\nmatch = Image|endswith \\b.exe\n", 0);
    CHECK(r == 2 && !g_rs->rules[0].priv && g_rs->rules[1].priv == 1, "a rule can be private, and is not unless it says so");
    r = load(GOOD("a") "[rule]\nid = b\nprivate = true\nmatch = Image|endswith \\b.exe\n", 0);
    CHECK(r == 1 && !has("b"), "'private' with another word: the rule is left out, it does not speak");
    r = load(GOOD("a") "[rule]\nid = b\nprivate = yes\nrespond = kill\nmatch = Image|endswith \\b.exe\n", 0);
    CHECK(r == 1 && !has("b"), "a private rule that would end a program is left out");
    {   /* what the parts are told: that something matched, and whether this PC may speak of it */
        static const char* const PROG[4] = { "C:\\p\\onlyprivate.exe", "C:\\p\\onlyopen.exe", "C:\\p\\both.exe", "C:\\p\\none.exe" };
        static const int WANT[4][2] = { { 1, 0 }, { 1, 1 }, { 1, 1 }, { 0, 0 } };
        SdSink none;
        SdEngine eng;
        SdEvent ev;
        int k;
        memset(&none, 0, sizeof none); memset(&eng, 0, sizeof eng);
        r = load("[rule]\nid = p1\nlevel = high\nprivate = yes\nmatch = Image|endswith \\onlyprivate.exe\nor = \\both.exe\n"
                 "[rule]\nid = o1\nlevel = high\nmatch = Image|endswith \\onlyopen.exe\nor = \\both.exe\n", 0);
        eng.rs = g_rs; eng.sink = &none;
        CHECK(r == 2, "(two rules, one of them private)");
        for (k = 0; k < 4; k++) {
            memset(&ev, 0, sizeof ev);
            sd_copy(ev.category, sizeof ev.category, "process_creation");
            sd_copy(ev.fields[0].name, sizeof ev.fields[0].name, "Image");
            sd_copy(ev.fields[0].value, sizeof ev.fields[0].value, PROG[k]);
            ev.field_count = 1;
            engine_on_event(&ev, &eng);
            CHECK(g_judged.matched == WANT[k][0] && g_judged.shown == WANT[k][1], "%s: matched %d, may be spoken of here %d",
                  PROG[k] + 5, g_judged.matched, g_judged.shown);
        }
    }
    {   /* the values of all rules share one store: when it is full, the rule that does not fit is left out whole */
        size_t m = 0;
        int k, v;
        for (k = 0; k < 600 && m < BIG - 8000; k++) {
            m += (size_t)snprintf(big + m, BIG - m, "[rule]\nid = p%d\n", k);
            for (v = 0; v < 8; v++)
                m += (size_t)snprintf(big + m, BIG - m, "match = F%d|contains %0500d\n", v, k * 8 + v);
        }
        r = load(big, m);
        CHECK(r > 0 && r < 600 && g_rs->pool_used <= sizeof g_rs->pool && has("p0") && !has("p599"),
              "more values than the store holds: the rules that fit are in use (%d of 600), the rest are left out", r);
    }

    /* a good rule keeps everything it was given */
    r = load("[rule]\nid = full\nrespond = kill\nrespond_pid_field = ProcessId\n"
             "match = Image|endswith \\a.exe\nor = \\b.exe\nmatchnot = CommandLine|contains \" keep me \"\nmatch = User Equal\n", 0);
    CHECK(r == 1 && g_rs->rules[0].cond_count == 3 && g_rs->rules[0].conds[0].val_count == 2 &&
          g_rs->rules[0].conds[1].negate == 1 && strcmp(g_rs->rules[0].conds[1].values[0], " keep me ") == 0 &&
          g_rs->rules[0].conds[2].op == SD_OP_EQUALS && strcmp(g_rs->rules[0].respond, "kill") == 0,
          "a good rule keeps its conditions, its quoted value and its response");

    DeleteFileA(g_path);
    free(big); free(g_rs);
    return FINISH("rules_test");
}
