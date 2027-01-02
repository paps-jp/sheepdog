/* Text that cannot be seen (src/hidden.c): which characters, what ordinary text looks like, files
 * that were just written, a folder that got its name, and what the rules say (src/detect.c).
 * Usage: hidden_test <scratch folder> <rules file>. What is hidden here is one harmless word, and
 * nothing runs it. It writes only into the scratch folder. Run it in the test VM. */
#include <windows.h>
#include "../../src/sheepdog.h"

static int test_tell(const SdEvent* e);
static int g_room = 1;
#define SD_HT_TELL test_tell
#define SD_HT_ROOM() g_room
#define HT_SETTLE_MS 300
#define HT_ROOM_SECS 1
#include "../../src/hidden.c"
#include "t.h"

static SdEvent g_got[8];
static int g_got_n;
static int test_tell(const SdEvent* e) { if (g_got_n < 8) g_got[g_got_n] = *e; g_got_n++; return 1; }
static const char* got(int i, const char* f) { const char* v = i < g_got_n ? sd_event_get(&g_got[i], f) : NULL; return v ? v : ""; }

static char g_dir[MAX_PATH];
static char* at(const char* name) { static char p[4][600]; static int i; i = (i + 1) % 4; snprintf(p[i], sizeof p[i], "%s\\%s", g_dir, name); return p[i]; }

/* n bytes as variation selectors, one for each: "a", "b", ... */
static char* row(int n) {
    static char b[4096];
    int i;
    for (i = 0; i < n; i++) { b[i * 4] = (char)0xF3; b[i * 4 + 1] = (char)0xA0; b[i * 4 + 2] = (char)0x85; b[i * 4 + 3] = (char)(0x91 + i % 26); }
    b[n * 4] = 0;
    return b;
}
static void put(const char* path, const char* a, const char* b, const char* c, int old) {
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    if (f == INVALID_HANDLE_VALUE) return;
    WriteFile(f, a, (DWORD)strlen(a), &n, NULL); WriteFile(f, b, (DWORD)strlen(b), &n, NULL); WriteFile(f, c, (DWORD)strlen(c), &n, NULL);
    if (old) {      /* as a package leaves it: the time it was made by its author */
        FILETIME t; ULARGE_INTEGER u;
        GetSystemTimeAsFileTime(&t); u.LowPart = t.dwLowDateTime; u.HighPart = t.dwHighDateTime; u.QuadPart -= 400LL * 86400 * 10000000;
        t.dwLowDateTime = u.LowPart; t.dwHighDateTime = u.HighPart;
        SetFileTime(f, NULL, NULL, &t);
    }
    CloseHandle(f);
}
static SdHidden in(const char* s) { SdHidden h; sd_hidden_in(s, strlen(s), &h); return h; }
static void event(const char* path, int renamed) {
    SdEvent e;
    SdJudged j;
    memset(&e, 0, sizeof e); memset(&j, 0, sizeof j);
    sd_copy(e.category, sizeof e.category, "file_event");
    ht_field(&e, "TargetFilename", path);
    if (renamed) ht_field(&e, "RenameOp", "rename");
    ht_field(&e, "ProcessId", "4321");
    ht_field(&e, "Image", "\\Device\\HarddiskVolume3\\x\\Code.exe");
    hidden_on_event(&e, &j);
}
/* what the thread does, until nothing waits (or `ms` are over) */
static int work(int ms) {
    ULONGLONG end = GetTickCount64() + (ULONGLONG)ms;
    int n = 0;
    while (GetTickCount64() < end) {
        HtItem it;
        int i, later = 0;
        if (ht_take(&it, GetTickCount64())) { ht_do(&it); n++; continue; }
        for (i = 0; i < HT_LATER; i++) later += g_later[i].path != NULL;
        if (!g_ht_n && !later) break;
        Sleep(20);
    }
    return n;
}

static SdRuleSet* g_rs;
static char g_hits[4096];
static void hits(const char* cat, const char* f1, const char* v1, const char* f2, const char* v2, const char* cmd) {
    static SdEngine g;
    SdSink sink;
    SdEvent e;
    char path[600];
    char* d;
    sd_copy(path, sizeof path, at("alerts.jsonl"));
    DeleteFileA(path);
    memset(&g, 0, sizeof g); memset(&sink, 0, sizeof sink); memset(&e, 0, sizeof e);
    sink_open(&sink, path, 0);
    g.rs = g_rs; g.sink = &sink;
    sd_copy(e.category, sizeof e.category, cat);
    if (f1) ht_field(&e, f1, v1);
    if (f2) ht_field(&e, f2, v2);
    if (cmd) ht_field(&e, "CommandLine", cmd);
    engine_on_event(&e, &g);
    sink_close(&sink);
    d = sd_file_tail(path, 200000);
    sd_copy(g_hits, sizeof g_hits, d ? d : "");
    free(d);
}

int main(int argc, char** argv) {
    char a[600], b[600], big[2048];
    char* text;
    SdHidden h;
    size_t n;
    int i;
    snprintf(g_dir, sizeof g_dir, "%s\\hidden", argc > 1 ? argv[1] : ".");
    CreateDirectoryA(g_dir, NULL);

    /* --- which characters --- */
    h = in("plain text, \xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E \xED\x95\x9C\xEA\xB5\xAD\xEC\x96\xB4 \xF0\x9F\x90\x91");
    CHECK(h.all == 0 && h.row == 0 && !sd_hidden_word(&h)[0], "Latin, Japanese, Korean and an emoji: nothing hidden");
    h = in("\xE2\x9C\x94\xEF\xB8\x8F ok \xF0\x9F\x8F\xB4\xF3\xA0\x81\xA7\xF3\xA0\x81\xA2\xF3\xA0\x81\xA5\xF3\xA0\x81\xAE\xF3\xA0\x81\xA7\xF3\xA0\x81\xBF");
    CHECK(h.all == 7 && h.row == 6 && !sd_hidden_word(&h)[0], "an emoji with its selector and the flag of England: seen, and ordinary");
    h = in(row(31));
    CHECK(h.row == 31 && !sd_hidden_word(&h)[0], "31 in a row: not yet");
    h = in(row(32));
    CHECK(h.row == 32 && strcmp(sd_hidden_word(&h), "long") == 0 && h.kinds == SD_HID_VARIANT, "32 in a row: long");
    for (big[0] = 0, i = 0; i < 40; i++) strcat(big, i % 2 ? "\xE3\x85\xA4" : "\xEF\xBE\xA0");
    h = in(big);
    CHECK(h.row == 40 && h.kinds == SD_HID_FILL, "the two fillers of Korean, as a row of 0 and 1");
    for (big[0] = 0, i = 0; i < 64; i++) strcat(big, i % 2 ? "\xE2\x80\x8B" : "\xE2\x81\xA0");
    h = in(big);
    CHECK(h.row == 64 && h.kinds == SD_HID_JOIN, "zero-width ones");
    for (big[0] = 0, i = 0; i < 130; i++) { strcat(big, row(1)); strcat(big, "."); }
    h = in(big);
    CHECK(h.row == 1 && h.all == 130 && strcmp(sd_hidden_word(&h), "many") == 0, "one by one with something between: many");
    h = in("\xEF\xBB\xBFx");
    CHECK(h.all == 0, "the mark of the encoding at the start is none");
    sd_hidden_in("\xF3\xA0\x85", 3, &h); i = (int)h.all; sd_hidden_in("\xE2\x80", 2, &h);
    CHECK(i == 0 && h.all == 0, "a character cut off at the end is not read past the end");
    CHECK(sd_hidden_strip("vss\xE2\x80\x8B" "admin \xE6\x97\xA5", big, sizeof big) == 1 && strcmp(big, "vssadmin \xE6\x97\xA5") == 0
          && sd_hidden_strip("vssadmin", big, sizeof big) == 0, "taken out of a word; the rest stays");
    CHECK(sd_hidden_strip("abcdef", big, 4) == 0 && strcmp(big, "abc") == 0, "...never more than there is room for");

    sd_copy(big, sizeof big, "powershell \xE2\x80\x93" "enc \xE2\x80\x94w \xE2\x80\x95x - \xE2\x80\x99\xE6\x97\xA5");
    CHECK(sd_dash_plain(big) == 1 && strcmp(big, "powershell -enc -w -x - \xE2\x80\x99\xE6\x97\xA5") == 0, "the longer dashes are read as -; what is next to them in the table stays");
    sd_copy(big, sizeof big, "a-b \xE2\x80");
    CHECK(sd_dash_plain(big) == 0 && strcmp(big, "a-b \xE2\x80") == 0, "...nothing to change, and a cut end is not read past");

    /* --- does it run text --- */
#define RT(s) ht_runs_text(s, strlen(s))
    CHECK(RT("eval(x)") && RT("a=(0,eval)(x)") && RT("new Function(x)") && RT("m._compile(x)") && RT("vm.runInThisContext(x)") && RT("exec(x)") && RT("x|IEX"), "words that run text");
    CHECK(!RT("function (x) {}") && !RT("medieval(x)") && !RT("evaluate(x)") && !RT("executable") && !RT("") && !RT("/a/.exec(x)") && !RT("queue.execute(x)"), "...and words that only look like them");
    CHECK(ht_wanted("C:\\a\\b.JS") && ht_wanted("C:\\a\\b.d.ts") && ht_wanted("x.ps1") && !ht_wanted("C:\\a.js\\b") && !ht_wanted("C:\\a\\b.exe") && !ht_wanted("C:\\a"), "which files");

    /* --- files --- */
    g_ht_on = 1;
    sd_copy(a, sizeof a, at("bad.js"));
    put(a, "const s=1;eval(d(`", row(60), "`))", 0);
    event(a, 0); event(a, 0);
    CHECK(g_ht_n == 1, "written twice in a moment: read once");
    work(6000);
    CHECK(g_got_n == 1 && strcmp(g_got[0].category, "hidden_text") == 0 && strcmp(got(0, "Hidden"), "long") == 0 && strcmp(got(0, "HiddenRun"), "60") == 0
          && strcmp(got(0, "RunsText"), "yes") == 0 && strcmp(got(0, "HiddenKind"), "variation selectors") == 0, "found, with how many and that it runs text");
    CHECK(_stricmp(got(0, "TargetFilename"), a) == 0 && strcmp(got(0, "ProcessId"), "4321") == 0 && strstr(got(0, "Image"), "Code.exe") != NULL, "...which file, and who wrote it");
    for (i = 0, n = 0; i < g_got[0].field_count; i++) { h = in(g_got[0].fields[i].value); n += h.all; }
    CHECK(n == 0, "...and nothing of what it says");
    event(a, 0); work(3000);
    CHECK(g_got_n == 1, "the same file again: told once");
    put(at("good.js"), "const a = '\xE2\x9C\x94\xEF\xB8\x8F'; eval(a)", "", "", 1);
    put(at("data.json"), "{\"x\":\"", row(40), "\"}", 1);
    event(at("good.js"), 0); event(at("data.json"), 0); event(at("not-there.js"), 0);
    work(4000);
    CHECK(g_got_n == 2 && strcmp(got(1, "RunsText"), "no") == 0 && strstr(got(1, "TargetFilename"), "data.json") != NULL, "an ordinary one is not told of, one without running code says so, one that is gone is nothing");

    /* still being written, filled after it was made */
    sd_copy(b, sizeof b, at("slow.py"));
    {
        HANDLE f = CreateFileA(b, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD w;
        event(b, 0);
        work(500);
        i = g_got_n;
        WriteFile(f, "exec(d('", 8, &w, NULL); WriteFile(f, row(50), 200, &w, NULL); WriteFile(f, "'))", 3, &w, NULL);
        CloseHandle(f);
        work(8000);
    }
    CHECK(i == 2 && g_got_n == 3 && strstr(got(2, "TargetFilename"), "slow.py") != NULL, "one that was empty at first is looked at again");

    /* UTF-16, as Windows' own tools write */
    {
        wchar_t w[400] = L"\xFEFFiex (d '";
        int k = (int)wcslen(w);
        HANDLE f;
        DWORD o;
        for (i = 0; i < 40; i++) { w[k++] = 0xDB40; w[k++] = (wchar_t)(0xDD50 + i); }
        w[k++] = L'\''; w[k++] = L')';
        sd_copy(b, sizeof b, at("wide.ps1"));
        f = CreateFileA(b, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(f, w, (DWORD)k * 2, &o, NULL);
        CloseHandle(f);
        event(b, 0); work(4000);
    }
    CHECK(g_got_n == 4 && strcmp(got(3, "HiddenRun"), "40") == 0 && strcmp(got(3, "RunsText"), "yes") == 0, "a script in UTF-16");

    /* a folder that gets its name when the files are in it: the way editors put an extension in place */
    g_got_n = 0;
    CreateDirectoryA(at(".tmp1"), NULL); CreateDirectoryA(at(".tmp1\\out"), NULL);
    put(at(".tmp1\\out\\extension.js"), "eval(d(`", row(70), "`))", 1);
    put(at(".tmp1\\readme.txt"), row(70), "", "", 1);
    MoveFileA(at(".tmp1"), at("pub.ext-1.0.0"));
    event(at("pub.ext-1.0.0"), 0);
    CHECK(g_ht_n == 0, "a new file of another kind is not asked about");
    event(at("pub.ext-1.0.0"), 1);
    work(4000);
    CHECK(g_got_n == 1 && strstr(got(0, "TargetFilename"), "pub.ext-1.0.0\\out\\extension.js") != NULL, "the files of a renamed folder are read under their new place");
    event(at("readme.md"), 1); work(2000);
    CHECK(g_got_n == 1, "a renamed file of another kind is nothing");

    /* a long place */
    {
        char d[1200];
        wchar_t w[1300];
        HANDLE f = INVALID_HANDLE_VALUE;
        DWORD o;
        sd_copy(d, sizeof d, g_dir);
        for (i = 0; i < 8; i++) {
            strcat(d, "\\node_modules_with_a_long_name_0123456789");
            ht_wide(d, w, 1300); CreateDirectoryW(w, NULL);
        }
        strcat(d, "\\index.js");
        if (ht_wide(d, w, 1300)) f = CreateFileW(w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, "eval('", 6, &o, NULL); WriteFile(f, row(50), 200, &o, NULL); CloseHandle(f); }
        g_got_n = 0;
        event(d, 0); work(4000);
        CHECK(strlen(d) > 300 && g_got_n == 1, "a place of %d letters", (int)strlen(d));
    }

    /* nobody is kept from their own file while it is read; no room with the rules: not told, tried anew when it is written again */
    CHECK(DeleteFileA(a), "a file that was read can be deleted");
    g_room = 0; g_got_n = 0;
    put(a, "eval(`", row(61), "`)", 1);
    event(a, 0); work(4000);
    CHECK(g_got_n == 0, "no room with the rules");
    g_room = 1; event(a, 0); work(4000);
    CHECK(g_got_n == 1, "...told the next time");

    /* a very full moment: what does not fit is counted, nothing grows */
    for (i = 0; i < HT_QUEUE + 50; i++) { snprintf(big, sizeof big, "C:\\none\\%d.js", i); ht_put(big, "x", "1", 0, 0); }
    CHECK(g_ht_n <= HT_QUEUE && g_ht_n > HT_QUEUE - 9000 && g_ht_n + (int)g_ht_lost >= HT_QUEUE - 9000, "%d wait, %lu had no room", g_ht_n, g_ht_lost);
    {
        ULONGLONG t0 = GetTickCount64();
        i = work(20000);
        CHECK(g_ht_n == 0, "%d that are gone again: %d ms", i, (int)(GetTickCount64() - t0));
    }

    /* how long a long file takes */
    text = (char*)malloc(HT_MAX_BYTES + 1);
    if (text) {
        LARGE_INTEGER f, t0, t1;
        for (n = 0; n < HT_MAX_BYTES; n++) text[n] = "const \xE6\x97\xA5 = 1;\n"[n % 15];
        QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
        sd_hidden_in(text, HT_MAX_BYTES, &h);
        QueryPerformanceCounter(&t1);
        i = (int)((t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart);
        CHECK(h.all == 0 && i < 400, "16 MB are looked through in %d ms", i);
        free(text);
    }

    /* --- the rules --- */
    g_rs = (SdRuleSet*)calloc(1, sizeof *g_rs);
    if (argc > 2 && g_rs && rules_load(argv[2], g_rs) > 0) {
        static char cmd[4000];
        hits("hidden_text", "Hidden", "long", "RunsText", "yes", NULL);
        CHECK(strstr(g_hits, "\"invisible_code_runs\"") && !strstr(g_hits, "invisible_code_file"), "rule: a long row and code that runs text");
        hits("hidden_text", "Hidden", "long", "RunsText", "no", NULL);
        CHECK(strstr(g_hits, "\"invisible_code_file\"") && !strstr(g_hits, "invisible_code_runs"), "rule: a long row alone");
        hits("hidden_text", "Hidden", "many", "RunsText", "yes", NULL);
        CHECK(strstr(g_hits, "\"invisible_code_spread\"") != NULL, "rule: many of them, spread out");
        hits("hidden_text", "Hidden", "many", "RunsText", "no", NULL);
        CHECK(!g_hits[0], "...without code that runs text: nothing");
        snprintf(cmd, sizeof cmd, "node -e \"eval(d('%s'))\"", row(60));
        hits("process_creation", "Image", "C:\\Program Files\\nodejs\\node.exe", NULL, NULL, cmd);
        CHECK(strstr(g_hits, "\"invisible_code_command\"") && strstr(g_hits, "\"HiddenRun\":\"60\""), "rule: a command with a long row, and how long");
        hits("process_creation", "Image", "C:\\Windows\\System32\\vssadmin.exe", NULL, NULL, "vssadmin dele\xE2\x80\x8Bte sha\xF3\xA0\x84\x81" "dows /all");
        CHECK(strstr(g_hits, "\"shadow_delete_vssadmin\"") && strstr(g_hits, "dele\xE2\x80\x8Bte") && !strstr(g_hits, "HiddenRun"),
              "a word with one in its middle is found; the command is written down as it was");
        hits("process_creation", "Image", "C:\\Windows\\System32\\vssadmin.exe", NULL, NULL, "vssadmin list\xE2\x80\x8B shadows");
        CHECK(!strstr(g_hits, "shadow_delete"), "...an ordinary one with such a character is not");
        hits("process_creation", "Image", "C:\\x\\a.exe", NULL, NULL, "a.exe \"doc\xE2\x80\xAE" "fdp.exe\"");
        CHECK(strstr(g_hits, "RULE") || strstr(g_hits, "\"sigma_"), "a rule that looks for such a character itself still finds it");
    } else CHECK(0, "the rules could not be read");
    return FINISH("hidden");
}
