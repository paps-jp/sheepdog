/* Every program handed to the rules once (src/progseen.c): which ones, and with what; a product
 * with many programs found once; what is remembered over a restart and for which registration;
 * what newer rules change; what the shipped rules make of it.
 * Usage: progseen_test <scratch folder> <rules file>. The programs here are names only.
 * It writes only into the scratch folder. Run it in the test VM. */
#include <windows.h>
#include "../../src/sheepdog.h"

static int  test_tell(const SdEvent* e);
static int  test_room(void);
static void test_names(const wchar_t* path, char* product, int psz, char* names, int nsz);
#define SD_SW_TELL  test_tell
#define SD_SW_ROOM  test_room
#define SD_SW_NAMES test_names
#include "../../src/progseen.c"
#include "t.h"

#define PF "C:\\Program Files\\"

static SdEvent g_told[64];
static int g_told_n, g_room = 99, g_forward, g_opened;

static int test_tell(const SdEvent* e) {
    if (g_forward && !engine_inject(e)) return 0;
    if (g_told_n < 64) g_told[g_told_n] = *e;
    g_told_n++;
    return 1;
}
static int test_room(void) { return g_forward ? engine_waiting() < SW_QUEUE : g_told_n < g_room; }

/* what each file says of itself, here */
static void test_names(const wchar_t* path, char* product, int psz, char* names, int nsz) {
    static const struct { const wchar_t* end; const char* product; const char* names; } T[] = {
        { L"\\a1.exe",      "Acme | Acme Tool", "Acme | Acme Tool | First part | a1.exe" },
        { L"\\a2.exe",      "Acme | Acme Tool", "Acme | Acme Tool | Second part | a2.exe" },
        { L"\\svcmon.exe",  "Known Tool | Known Tool", "Known Tool | Known Tool | tool.exe" },
        { L"\\plain.exe",   "", "" },
    };
    int i;
    g_opened++;
    product[0] = names[0] = 0;
    for (i = 0; i < (int)(sizeof T / sizeof T[0]); i++) {
        size_t n = wcslen(path), m = wcslen(T[i].end);
        if (n < m || _wcsicmp(path + n - m, T[i].end) != 0) continue;
        sd_copy(product, psz, T[i].product);
        sd_copy(names, nsz, T[i].names);
        return;
    }
}

static const char* told(int i, const char* field) { const char* v = i < g_told_n ? sd_event_get(&g_told[i], field) : NULL; return v ? v : ""; }

static void fresh(void) {
    int i;
    for (i = 0; i < g_sw_n; i++) free(g_sw[i].item);
    g_sw_n = 0; g_told_n = 0; g_room = 99; g_opened = 0; g_found_n = 0; g_found_dirty = 0;
}
static void note(const char* path, const char* where, const char* start, int sig, int kind, const char* org, long long now) {
    sw_note(path, where, start, sig, kind, org, 1000, 2000, now);
}
static int file_has(const char* path, const char* what) {
    char* d = sd_file_tail(path, 256 * 1024);
    int r = d && strstr(d, what) != NULL;
    free(d);
    return r;
}

int main(int argc, char** argv) {
    const char* scratch = argc > 1 ? argv[1] : ".";
    const char* rules = argc > 2 ? argv[2] : "rules\\sheepdog.rules";
    const long long T = 1800000000LL;
    char file[MAX_PATH];
    snprintf(file, sizeof file, "%s\\progseen.tsv", scratch);
    DeleteFileA(file);

    /* --- who is asked about --- */
    fresh();
    note("C:\\Windows\\System32\\svchost.exe", "running", "", SD_SIG_OK, SD_APPK_WINDOWS, "Microsoft Windows", T);
    note(PF "Microsoft Office\\word.exe", "running", "", SD_SIG_OK, SD_APPK_MS, "Microsoft Corporation", T);
    CHECK(g_sw_n == 0 && g_opened == 0, "Windows' own and Microsoft's are left out, and their files are not opened");
    note(PF "Acme\\a1.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Acme K.K.", T);
    CHECK(sw_pass() == 0 && g_told_n == 1, "another program is handed to the rules");
    CHECK(strcmp(g_told[0].category, "program_seen") == 0 && strcmp(told(0, "Image"), PF "Acme\\a1.exe") == 0 && strcmp(told(0, "Signer"), "Acme K.K.") == 0
          && strstr(told(0, "Names"), "First part") && strcmp(told(0, "Where"), "running") == 0, "...with who signed it, what it calls itself and where it was seen");
    note(PF "Acme\\a1.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Acme K.K.", T + 30);
    CHECK(sw_pass() == 0 && g_told_n == 1 && g_opened == 1, "seen again: neither told nor opened again");
    sw_judged(&g_told[0], 0, T);
    sw_note(PF "Acme\\a1.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Acme K.K.", 1000, 2001, T + 60);
    CHECK(sw_pass() == 0 && g_told_n == 2, "the file was replaced: another program, told");

    fresh();
    note(PF "Acme\\a1.exe", "running", "", SD_SIG_UNKNOWN, SD_APPK_OTHER, "", T);
    sw_pass(); sw_judged(&g_told[0], 0, T);
    note(PF "Acme\\a1.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Acme K.K.", T + 600);
    sw_pass();
    CHECK(g_told_n == 2 && !told(0, "Signer")[0] && strcmp(told(1, "Signer"), "Acme K.K.") == 0, "its signature could not be read at first: told again once it can");

    fresh();
    note(PF "Acme\\a2.exe", "running", "", SD_SIG_BAD, SD_APPK_OTHER, "Acme K.K.", T);
    note(PF "WindowsApps\\x\\a1.exe", "running", "", SD_SIG_OK, SD_APPK_STORE, "Shop Maker", T);
    sw_pass(); sw_judged(&g_told[0], 0, T); sw_pass();      /* (one product: one after the other) */
    CHECK(g_told_n == 2 && !told(0, "Signer")[0], "a signature Windows does not accept names nobody");
    CHECK(!told(1, "Signer")[0] && strstr(told(1, "Names"), " | Shop Maker"), "what a package calls its maker is a name, not a signature");

    fresh();
    note(PF "Acme\\a1.exe", "running", "", SD_SIG_NONE, SD_APPK_OTHER, "", T);
    note(PF "Acme\\a1.exe", "service", "AcmeSvc | Acme helper", SD_SIG_NONE, SD_APPK_OTHER, "", T);
    CHECK(sw_pass() == 1 && g_told_n == 1, "the same product twice: one at a time");
    sw_judged(&g_told[0], 0, T);
    CHECK(sw_pass() == 0 && g_told_n == 2 && strcmp(told(1, "StartName"), "AcmeSvc | Acme helper") == 0, "...not found the first time: the name it starts with is told as well");

    /* --- no room: it waits --- */
    fresh();
    g_room = 1;
    note(PF "Acme\\a1.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "One", T);
    note(PF "Acme\\a2.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Two", T);
    CHECK(sw_pass() == 1 && g_told_n == 1, "no room at the rules: the second waits");
    g_room = 9;
    CHECK(sw_pass() == 0 && g_told_n == 2, "...and is told when there is some");

    /* --- found once --- */
    fresh();
    sw_load(file, 7, T);
    note(PF "Acme\\a1.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Known Maker", T);
    note(PF "Acme\\a2.exe", "run", "Acme", SD_SIG_OK, SD_APPK_OTHER, "Known Maker", T);
    note("C:\\x\\a1.exe", "running", "", SD_SIG_NONE, SD_APPK_OTHER, "", T);
    CHECK(sw_pass() == 1 && g_told_n == 2, "two programs of one maker, one of nobody's");
    sw_judged(&g_told[0], 1, T);
    CHECK(sw_pass() == 0 && g_told_n == 2 && g_found_n == 1, "the first was found: the maker's other program is not told of");
    sw_judged(&g_told[1], 1, T);
    note("C:\\y\\a2.exe", "startup", "z.lnk", SD_SIG_NONE, SD_APPK_OTHER, "", T);
    CHECK(sw_pass() == 0 && g_told_n == 2 && g_found_n == 2, "...without a signature: the same company and product, elsewhere on the disk, is the same finding");
    note("C:\\x\\plain.exe", "running", "", SD_SIG_NONE, SD_APPK_OTHER, "", T);
    note("C:\\y\\plain.exe", "running", "", SD_SIG_NONE, SD_APPK_OTHER, "", T);
    CHECK(sw_pass() == 0 && g_told_n == 4, "programs that say nothing of themselves go by their place");

    /* --- remembered --- */
    CHECK(g_found_dirty && sw_save(T) == 1 && !g_found_dirty, "what was found is written down");
    CHECK(!file_has(file, "Known") && !file_has(file, "Acme") && !file_has(file, "\\"), "...as numbers: no name, no place");
    fresh();
    sw_load(file, 7, T + 100);
    note(PF "Acme\\a2.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Known Maker", T + 100);
    CHECK(g_found_n == 2 && sw_pass() == 0 && g_told_n == 0, "after a restart it is not told again");
    sw_again();
    note(PF "Acme\\a2.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Known Maker", T + 200);
    CHECK(sw_pass() == 0 && g_told_n == 0, "...nor after newer rules came");
    note("C:\\x\\plain.exe", "running", "", SD_SIG_NONE, SD_APPK_OTHER, "", T + 200);
    CHECK(sw_pass() == 0 && g_told_n == 1, "...what was not found is judged by them again");
    note(PF "Acme\\a2.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Known Maker", T + 100 + SW_TOUCH_SECS + 1);
    CHECK(g_found_dirty == 1 && sw_save(T + 100 + SW_TOUCH_SECS + 1) == 1, "that it is still there is written down now and then");
    fresh();
    sw_load(file, 7, T + SD_SW_FORGET_SECS + 200);
    CHECK(g_found_n == 1, "gone for a month: forgotten, and told anew should it come back (%d)", g_found_n);
    fresh();
    sw_load(file, 8, T + 300);
    CHECK(g_found_n == 0, "registered with somebody else: they have not been told");
    {
        SdEvent other;
        memset(&other, 0, sizeof other);
        sw_judged(&other, 1, T);
        CHECK(g_found_n == 0, "an answer about nothing that was asked changes nothing");
    }

    /* --- the camera and the microphone --- */
    {
        const char* by[2] = { "C:\\Program Files\\Shop\\shop.exe", "C:\\l\\loader.exe" };
        char nm[420];
        sw_starts_clear();
        sw_starts_add("C:\\s\\self.exe", "\"C:\\s\\self.exe\" /q", "Self", SD_SIG_NONE);
        sw_starts_add("C:\\Program Files\\Shop\\shop.exe", "shop.exe -silent", "Shop", SD_SIG_OK);
        sw_starts_add("C:\\l\\loader.exe", "C:\\l\\loader.exe", "Loader", SD_SIG_NONE);
        sw_starts_add("C:\\Windows\\System32\\wscript.exe", "wscript.exe //b \"C:\\Users\\a\\AppData\\Roaming\\abc\\my run.vbs\"", "Script", SD_SIG_OK);
        sw_starts_add("C:\\Windows\\System32\\cmd.exe", "cmd.exe /c start C:\\n\\named.exe & C:\\Users\\a\\Downloads\\x.bat", "Cmd", SD_SIG_OK);
        CHECK(strcmp(sw_starts("c:\\S\\Self.exe", NULL, 0, nm, sizeof nm), "itself") == 0 && strcmp(nm, "Self") == 0, "it starts by itself");
        CHECK(!sw_starts("C:\\g\\game.exe", by, 1, nm, sizeof nm)[0] && !nm[0], "a signed program that starts with the PC started it: that says nothing");
        CHECK(strcmp(sw_starts("C:\\g\\game.exe", by, 2, nm, sizeof nm), "helper") == 0 && strcmp(nm, "Loader") == 0, "...one without a signature did");
        CHECK(strcmp(sw_starts("C:\\Users\\a\\AppData\\Roaming\\abc\\rec.exe", NULL, 0, nm, sizeof nm), "command") == 0 && strcmp(nm, "Script") == 0, "a script beside it is started");
        CHECK(!sw_starts("C:\\Users\\a\\AppData\\Roaming\\rec.exe", NULL, 0, nm, sizeof nm)[0], "...a script in a folder further in is not beside it");
        CHECK(strcmp(sw_starts("C:\\n\\named.exe", NULL, 0, nm, sizeof nm), "command") == 0, "a command names it");
        CHECK(!sw_starts("C:\\Users\\a\\Downloads\\rec.exe", NULL, 0, nm, sizeof nm)[0], "two files in the downloads have nothing to do with each other");

        fresh();
        sw_note_used("C:\\s\\self.exe", SD_SIG_NONE, SD_USED_MIC, 1800000000LL, NULL, 0, 1000, 2000, T);
        CHECK(sw_pass() == 0 && g_told_n == 1 && strcmp(told(0, "Where"), "used") == 0 && strcmp(told(0, "Signed"), "none") == 0 && strcmp(told(0, "Used"), "microphone") == 0
              && strcmp(told(0, "UsedAt"), "2027-01-15T08:00:00Z") == 0 && strcmp(told(0, "Starts"), "itself") == 0 && strcmp(told(0, "StartName"), "Self") == 0, "it is told with what it used, when, and how it starts");
        sw_judged(&g_told[0], 1, T);
        sw_note_used("C:\\s\\self.exe", SD_SIG_NONE, SD_USED_MIC, 1800000500LL, NULL, 0, 1000, 2000, T + 500);
        sw_note_used("C:\\s\\self.exe", SD_SIG_NONE, 3, 1800000500LL, NULL, 0, 1000, 2000, T + 500);
        CHECK(sw_pass() == 0 && g_told_n == 1, "found once: not told again, with the camera too");

        fresh();
        sw_note_used("C:\\s\\self.exe", SD_SIG_NONE, SD_USED_SCREEN, T, NULL, 0, 1000, 2000, T);
        sw_pass(); sw_judged(&g_told[0], 0, T);
        sw_note_used("C:\\s\\self.exe", SD_SIG_NONE, SD_USED_SCREEN | SD_USED_MIC, T, NULL, 0, 1000, 2000, T + 5);
        sw_note_used("C:\\s\\self.exe", SD_SIG_NONE, SD_USED_SCREEN | SD_USED_MIC | SD_USED_CAMERA, T, NULL, 0, 1000, 2000, T + 9);
        while (sw_pass() && g_told_n < 3) sw_judged(&g_told[g_told_n - 1], 0, T);
        CHECK(g_told_n == 3 && strcmp(told(0, "Used"), "screen") == 0 && strcmp(told(1, "Used"), "microphone, screen") == 0 && strcmp(told(2, "Used"), "camera, microphone, screen") == 0, "the screen: alone, and with the others");

        fresh();
        sw_note_used("C:\\g\\late.exe", SD_SIG_BAD, SD_USED_CAMERA, T, NULL, 0, 1000, 2000, T);
        sw_pass(); sw_judged(&g_told[0], 0, T);
        CHECK(g_told_n == 1 && !told(0, "Starts")[0] && strcmp(told(0, "Signed"), "bad") == 0 && strcmp(told(0, "Used"), "camera") == 0, "nothing starts it: told without that");
        sw_starts_add("C:\\g\\late.exe", "C:\\g\\late.exe", "Late", SD_SIG_BAD);
        sw_note_used("C:\\g\\late.exe", SD_SIG_BAD, SD_USED_CAMERA, T, NULL, 0, 1000, 2000, T + 60);
        CHECK(sw_pass() == 0 && g_told_n == 2 && strcmp(told(1, "Starts"), "itself") == 0, "...it starts by itself from now on: told again");

        fresh();
        note("C:\\x\\a1.exe", "running", "", SD_SIG_NONE, SD_APPK_OTHER, "", T);
        sw_note_used("C:\\x\\a1.exe", SD_SIG_NONE, SD_USED_MIC, T, NULL, 0, 1000, 2000, T);
        CHECK(sw_pass() == 1 && g_told_n == 1 && strcmp(told(0, "Where"), "running") == 0, "seen running and using it at once: first what it is");
        sw_judged(&g_told[0], 1, T);
        CHECK(sw_pass() == 0 && g_told_n == 1, "...known as what it is: one finding, not two");
        fresh();
        note("C:\\x\\a1.exe", "running", "", SD_SIG_NONE, SD_APPK_OTHER, "", T);
        sw_note_used("C:\\x\\a1.exe", SD_SIG_NONE, SD_USED_MIC, T, NULL, 0, 1000, 2000, T);
        sw_pass(); sw_judged(&g_told[0], 0, T);
        CHECK(sw_pass() == 0 && g_told_n == 2 && strcmp(told(1, "Where"), "used") == 0, "...not known: what it used is told");
        sw_starts_clear();
        fresh();
    }

    /* --- what the shipped rules make of it, and who hears of it --- */
    {
        static SdRuleSet rs;
        SdSink sink;
        SdEngine eng;
        SdEvent* other = (SdEvent*)calloc(1, sizeof(SdEvent));
        SdJudged j;
        char alerts[MAX_PATH];
        int i, n = 0, priv = 0;
        snprintf(alerts, sizeof alerts, "%s\\progseen-alerts.jsonl", scratch);
        DeleteFileA(alerts);
        CHECK(rules_load(rules, &rs) > 0, "the rules load (%d)", rs.rule_count);
        for (i = 0; i < rs.rule_count; i++) if (strcmp(rs.rules[i].category, "program_seen") == 0) { n++; priv += rs.rules[i].priv && !rs.rules[i].respond[0]; }
        CHECK(priv == n, "every rule about such a program is private and ends nothing (%d of %d)", priv, n);
        {   /* one program, one rule - or none */
            static const struct { const char* image; const char* signer; const char* names; const char* start; const char* rule; } S[] = {
                { "C:\\Program Files\\Google\\Chrome\\chrome.exe", "Google LLC", "Google LLC | Google Chrome", "", "" },
#if __has_include("../../extra/progseen_cases.inc")
#include "../../extra/progseen_cases.inc"
#endif
            };
            SdEvent* e = (SdEvent*)calloc(1, sizeof *e);
            int k;
            for (k = 0; k < (int)(sizeof S / sizeof S[0]); k++) {
                const char* got = "";
                int hits = 0;
                memset(e, 0, sizeof *e);
                sd_copy(e->category, sizeof e->category, "program_seen");
                sw_field(e, "Image", S[k].image); sw_field(e, "Signer", S[k].signer);
                sw_field(e, "Names", S[k].names); sw_field(e, "StartName", S[k].start);
                for (i = 0; i < rs.rule_count; i++) if (rs.rules[i].category[0] && rule_matches(&rs.rules[i], e)) { hits++; got = rs.rules[i].id; }
                CHECK(hits == (S[k].rule[0] ? 1 : 0) && strcmp(got, S[k].rule) == 0, "%s (%s): %s [%d, %s]", S[k].image, S[k].signer, S[k].rule[0] ? S[k].rule : "nothing", hits, got);
            }
            {   /* ...and of one that used the camera or the microphone */
                static const struct { const char* is_signed; const char* starts; const char* used; const char* rule; } U[] = {
                    { "", "", "", "" },
#if __has_include("../../extra/progseen_used.inc")
#include "../../extra/progseen_used.inc"
#endif
                };
                for (k = 0; k < (int)(sizeof U / sizeof U[0]); k++) {
                    const char* got = "";
                    int hits = 0;
                    memset(e, 0, sizeof *e);
                    sd_copy(e->category, sizeof e->category, "program_seen");
                    sw_field(e, "Image", "C:\\x\\some.exe"); sw_field(e, "Where", "used");
                    sw_field(e, "Signed", U[k].is_signed); sw_field(e, "Starts", U[k].starts); sw_field(e, "Used", U[k].used);
                    for (i = 0; i < rs.rule_count; i++) if (rs.rules[i].category[0] && rule_matches(&rs.rules[i], e)) { hits++; got = rs.rules[i].id; }
                    CHECK(hits == (U[k].rule[0] ? 1 : 0) && strcmp(got, U[k].rule) == 0, "signed: %s, starts: %s, used: %s: %s [%d, %s]", U[k].is_signed, U[k].starts, U[k].used, U[k].rule[0] ? U[k].rule : "nothing", hits, got);
                }
            }
            free(e);
        }
        {   /* two rules of our own for the way through the engine, whatever the shipped file holds */
            char own[MAX_PATH];
            FILE* f;
            snprintf(own, sizeof own, "%s\\progseen-test.rules", scratch);
            f = fopen(own, "wb");
            if (f) {
                fputs("[rule]\ntitle = t\nid = by_signer\nlevel = medium\ncategory = program_seen\nprivate = yes\nmatch = Signer|contains known maker\n"
                      "[rule]\ntitle = t\nid = by_names\nlevel = medium\ncategory = program_seen\nprivate = yes\nmatch = Names|contains known tool\n", f);
                fclose(f);
            }
            CHECK(rules_load(own, &rs) == 2, "(two rules)");
            DeleteFileA(own);
        }
        CHECK(sink_open(&sink, alerts, 0) == 0, "the alert file opens");
        eng.rs = &rs; eng.sink = &sink; eng.seen = 0; eng.hits = 0;
        sd_copy(other->category, sizeof other->category, "process_creation");
        fresh();
        g_sw_path[0] = 0;
        g_forward = 1;
        note("C:\\ProgramData\\wlnk\\helper.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Known Maker Inc.", T);          /* renamed; signed by its maker */
        note("C:\\ProgramData\\wlnk\\svcmon.exe", "service", "wlnksvc", SD_SIG_NONE, SD_APPK_OTHER, "", T);           /* renamed; what it says of itself */
        note(PF "Acme\\a1.exe", "running", "", SD_SIG_OK, SD_APPK_OTHER, "Acme K.K.", T);
        note("C:\\x\\plain.exe", "running", "", SD_SIG_NONE, SD_APPK_OTHER, "", T);
        CHECK(sw_pass() == 0 && g_told_n == 4 && eng.hits == 0, "four are handed over; nothing is judged on this thread");
        engine_on_event(other, &eng);
        CHECK(eng.hits == 2, "the two of a known maker are found, the ordinary one and the nameless one are not (%d)", (int)eng.hits);
        CHECK(g_found_n == 2, "...and both are remembered as found (%d)", g_found_n);
        CHECK(engine_waiting() == 0, "nothing is left waiting");
        sink_close(&sink);
        CHECK(file_has(alerts, "\"category\":\"program_seen\"") && file_has(alerts, "helper.exe") && file_has(alerts, "svcmon.exe") && !file_has(alerts, "a1.exe"),
              "the administrators' file has the two");
        g_forward = 0;
        memset(&j, 0, sizeof j); j.inside = 1; j.matched = 1;
        i = g_found_n;
        seen_on_event(&g_told[0], &j);
        CHECK(g_found_n == i, "an answer that came already is not counted twice");
        free(other);
    }

    return FINISH("progseen_test");
}
