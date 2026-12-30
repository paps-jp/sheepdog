/* Who reads the files a browser keeps passwords and logins in (src/credwatch.c): which files
 * count, which readers are left out and which never are, what one program read within half a
 * minute as one sweep, when it is told and how often, what the rules make of it, what is taken
 * from Windows' record of a reading - and, when run as Administrator, that a file gets the
 * audit entry and loses it again.
 * Usage: credwatch_test <scratch folder> <rules file>. "Who signed" is a stand-in here; it
 * writes only into the scratch folder, and never touches the auditing of the PC. Run it in the
 * test VM, not on a PC in use. */
#include <windows.h>
#include "../../src/sheepdog.h"

static void test_signer(const char* place, char* out, int outsz);
static int  test_tell(const SdEvent* e);
#define SD_CRED_SIGNER test_signer
#define SD_CRED_TELL   test_tell
#include "../../src/credwatch.c"
#include "t.h"

#define U "C:\\Users\\hanako"
#define CHROME U "\\AppData\\Local\\Google\\Chrome\\User Data"
#define EDGE   U "\\AppData\\Local\\Microsoft\\Edge\\User Data"
#define FOX    U "\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\ab12cd34.default-release"

/* who signed what, here */
static void test_signer(const char* place, char* out, int outsz) {
    static const char* const T[][2] = {
        { "\\chrome.exe", "Google LLC" }, { "\\msedge.exe", "Microsoft Corporation" }, { "\\firefox.exe", "Mozilla Corporation" },
        { "\\powershell.exe", "Microsoft Windows" }, { "\\cmd.exe", "Microsoft Windows" }, { "\\robocopy.exe", "Microsoft Windows" },
        { "\\MsMpEng.exe", "Microsoft Windows Publisher" }, { "\\explorer.exe", "Microsoft Windows" },
        { "\\SearchProtocolHost.exe", "Microsoft Windows" }, { "\\notepad.exe", "Microsoft Windows" },
        { "\\backup.exe", "Acme Backup K.K." }, { "\\sync.exe", "Acme Backup K.K." }, { "\\ekrn.exe", "ESET, spol. s r.o." }, { "\\python.exe", "Python Software Foundation" },
    };
    int i;
    out[0] = 0;
    for (i = 0; i < (int)(sizeof T / sizeof T[0]); i++)
        if (strstr(place, T[i][0])) { sd_copy(out, outsz, T[i][1]); return; }
}

static SdEvent g_told[16];
static int g_told_n, g_forward;
static int test_tell(const SdEvent* e) {
    if (g_told_n < 16) g_told[g_told_n] = *e;
    g_told_n++;
    return g_forward ? engine_inject(e) : 1;
}
static const char* told(int i, const char* name) {
    const char* v = (i < g_told_n && i < 16) ? sd_event_get(&g_told[i], name) : NULL;
    return v ? v : "";
}
static int told_is(int i, const char* reach, const char* reader) {
    return strcmp(told(i, "Reach"), reach) == 0 && strcmp(told(i, "Reader"), reader) == 0;
}
static void fresh(void) { memset(g_sweep, 0, sizeof g_sweep); g_told_n = 0; }

static int file_has(const char* path, const char* text) {
    FILE* f = fopen(path, "rb");
    static char buf[256 * 1024];
    size_t n;
    if (!f) return 0;
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    return strstr(buf, text) != NULL;
}

static void make_file(const wchar_t* dir, const wchar_t* name) {
    wchar_t path[MAX_PATH * 2];
    HANDLE h;
    SHCreateDirectoryExW(NULL, dir, NULL);
    _snwprintf(path, MAX_PATH * 2, L"%s\\%s", dir, name);
    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(h, "x", 1, &w, NULL); CloseHandle(h); }
}

static int has_entry(const wchar_t* path) {
    PACL sacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    BYTE sidbuf[SECURITY_MAX_SID_SIZE];
    DWORD sidsz = sizeof sidbuf, i;
    int n = 0;
    CreateWellKnownSid(WinWorldSid, NULL, (PSID)sidbuf, &sidsz);
    if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, &sacl, &sd) != ERROR_SUCCESS) return -1;
    for (i = 0; sacl && i < sacl->AceCount; i++) {
        ACE_HEADER* h;
        if (GetAce(sacl, i, (LPVOID*)&h) && cw_is_ours(h, (PSID)sidbuf)) n++;
    }
    if (sd) LocalFree(sd);
    return n;
}

int main(int argc, char** argv) {
    const char* scratch = argc > 1 ? argv[1] : NULL;
    const char* rules = argc > 2 ? argv[2] : NULL;
    const long long T = 100000;
    int kind = 0;
    if (!scratch || !rules) { printf("usage: credwatch_test <scratch folder> <rules file>\n"); return 2; }

    printf("credwatch_test\n");

    /* --- which files count --- */
    CHECK(cw_classify(CHROME "\\Default\\Login Data", &kind) == 0 && kind == CK_PASS, "Chrome's saved passwords");
    CHECK(cw_classify(CHROME "\\Profile 2\\Network\\Cookies", &kind) == 0 && kind == CK_COOKIE, "...its logins, of a second profile");
    CHECK(cw_classify(CHROME "\\Local State", &kind) == 0 && kind == CK_KEY, "...the key to both");
    CHECK(cw_classify("C:\\USERS\\HANAKO\\APPDATA\\LOCAL\\MICROSOFT\\EDGE\\USER DATA\\DEFAULT\\WEB DATA", &kind) == 1 && kind == CK_CARD, "Edge, in capitals: the cards");
    CHECK(cw_classify(FOX "\\logins.json", &kind) == 5 && kind == CK_PASS, "Firefox's saved passwords");
    CHECK(cw_classify(FOX "\\key4.db", &kind) == 5 && kind == CK_KEY, "...and its key");
    CHECK(cw_classify(CHROME "\\Default\\History", &kind) < 0, "the history is not one of them");
    CHECK(cw_classify(U "\\AppData\\Roaming\\Microsoft\\Teams\\Cookies", &kind) < 0, "a file of the same name of a program that only has a browser built in is not one");
    CHECK(cw_classify(U "\\AppData\\Roaming\\Code\\Network\\Cookies", &kind) < 0, "...nor an editor's");
    CHECK(cw_classify(U "\\Desktop\\Login Data", &kind) < 0, "...nor a file somebody named so");

    /* --- who is left out, who never is --- */
    CHECK(cw_reader("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "Google LLC") == CR_SKIP, "the browser itself is left out");
    CHECK(cw_reader("C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "Microsoft Corporation") == CR_SKIP, "Edge, where it is installed");
    CHECK(cw_reader("C:\\Users\\hanako\\Downloads\\msedge.exe", "Microsoft Corporation") == CR_SIGNED, "...but not a file of that name and signature somewhere else");
    CHECK(cw_reader("C:\\Users\\hanako\\Downloads\\msedge.exe", "") == CR_UNSIGNED, "...and a file that only has the name is nobody's");
    CHECK(cw_reader("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe", "Microsoft Windows Publisher") == CR_SKIP, "Windows' own virus scanner is left out");
    CHECK(cw_reader("C:\\Windows\\System32\\SearchProtocolHost.exe", "Microsoft Windows") == CR_SKIP, "the search index is left out");
    CHECK(cw_reader("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Microsoft Windows") == CR_TOOL, "PowerShell is never left out, whoever signed it");
    CHECK(cw_reader("C:\\Windows\\System32\\Robocopy.exe", "Microsoft Windows") == CR_TOOL, "...nor a tool that copies");
    CHECK(cw_reader("C:\\Python312\\python.exe", "Python Software Foundation") == CR_TOOL, "...nor one that runs scripts");
    CHECK(cw_reader("C:\\Windows\\System32\\notepad.exe", "Microsoft Windows") == CR_SIGNED, "another program of Windows is a signed reader, not left out");
    CHECK(cw_reader("C:\\Windows\\explorer.exe", "Microsoft Windows") == CR_HAND, "Explorer is the person's own hand");
    CHECK(cw_reader("C:\\Program Files\\Acme\\backup.exe", "Acme Backup K.K.") == CR_SIGNED, "a backup program somebody signed");
    CHECK(cw_reader("C:\\Program Files\\ESET\\ESET Security\\ekrn.exe", "ESET, spol. s r.o.") == CR_SKIP, "a virus scanner of a known maker, where it is installed, is left out");
    CHECK(cw_reader("C:\\ProgramData\\ESET\\ekrn.exe", "ESET, spol. s r.o.") == CR_SIGNED && cw_reader("C:\\Users\\hanako\\Downloads\\ekrn.exe", "ESET, spol. s r.o.") == CR_SIGNED,
          "...but not the same file where an ordinary person can put it");
    CHECK(cw_reader("C:\\Program Files\\ESET\\ekrn.exe", "") == CR_UNSIGNED, "...and a file there that only has the name is nobody's");
    CHECK(cw_reader("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", "") == CR_UNSIGNED, "a file nobody signed");
    CHECK(cw_reader("", "") == CR_SKIP, "Windows itself (no file behind it)");

    /* --- one sweep --- */
    fresh();
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 4242, CHROME "\\Default\\Login Data", T);
    CHECK(g_told_n == 0, "one file read by an unsigned program: not told yet (how far does it go?)");
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 4242, EDGE "\\Default\\Login Data", T + 300);
    CHECK(g_told_n == 1 && told_is(0, "many", "unsigned"), "a second browser within the half minute: told at once, as many [%s/%s]", told(0, "Reach"), told(0, "Reader"));
    CHECK(strcmp(told(0, "Browsers"), "chrome,edge") == 0 && strcmp(told(0, "Kinds"), "passwords") == 0 && strcmp(told(0, "ProcessId"), "4242") == 0
          && strstr(told(0, "TargetFilename"), "Chrome\\User Data\\Default\\Login Data") && strcmp(told(0, "Signer"), "") == 0,
          "it says which browsers, what, which process and the first file [%s] [%s]", told(0, "Browsers"), told(0, "Kinds"));
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 4242, FOX "\\logins.json", T + 600);
    cred_tick(T + 60000);
    CHECK(g_told_n == 1, "the same program is not told of again while it goes on");
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 5151, CHROME "\\Default\\Login Data", T + CW_HOLD_MS + 1);
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 5151, CHROME "\\Default\\Network\\Cookies", T + CW_HOLD_MS + 50);
    CHECK(g_told_n == 2 && told_is(1, "deep", "unsigned") && strcmp(told(1, "Kinds"), "passwords,logins") == 0,
          "ten minutes later it counts anew; passwords and logins of one browser: deep [%s]", told(1, "Kinds"));

    fresh();
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\one.exe", 7, CHROME "\\Default\\Network\\Cookies", T);
    cred_tick(T + CW_SETTLE_MS - 1);
    CHECK(g_told_n == 0, "an unsigned program, one file: still waited for");
    cred_tick(T + CW_SETTLE_MS);
    CHECK(g_told_n == 1 && told_is(0, "one", "unsigned"), "...then told as one file");
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\one.exe", 7, CHROME "\\Default\\Login Data", T + 20000);
    CHECK(g_told_n == 2 && told_is(1, "deep", "unsigned"), "it reads the passwords too, later in the half minute: told once more, as the strong one");
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\one.exe", 7, EDGE "\\Default\\Login Data", T + 25000);
    CHECK(g_told_n == 2, "...and not a third time");

    fresh();
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\slow.exe", 8, CHROME "\\Default\\Login Data", T);
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\slow.exe", 8, EDGE "\\Default\\Login Data", T + CW_WINDOW_MS + 1);
    cred_tick(T + CW_WINDOW_MS + 2);
    CHECK(g_told_n == 1 && told_is(0, "one", "unsigned"), "a second browser after the half minute is not the same sweep");

    fresh();
    cred_read("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", 9, CHROME "\\Default\\Login Data", T);
    cred_read("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", 9, CHROME "\\Local State", T + 10);
    CHECK(g_told_n == 1 && told_is(0, "deep", "tool") && strcmp(told(0, "Signer"), "Microsoft Windows") == 0,
          "PowerShell, passwords and their key: told at once, Microsoft's signature or not");

    fresh();
    cred_read("C:\\Program Files\\Acme\\backup.exe", 10, CHROME "\\Default\\Login Data", T);
    cred_read("C:\\Program Files\\Acme\\backup.exe", 10, EDGE "\\Default\\Login Data", T + 10);
    cred_read("C:\\Program Files\\Acme\\backup.exe", 10, FOX "\\logins.json", T + 20);
    CHECK(g_told_n == 0, "a signed backup program that reads three browsers: not told at once");
    cred_tick(T + CW_SETTLE_MS + 20);
    CHECK(g_told_n == 1 && told_is(0, "many", "signed") && strcmp(told(0, "Browsers"), "chrome,edge,firefox") == 0, "...told once, with all three [%s]", told(0, "Browsers"));

    fresh();
    cred_read("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", 11, CHROME "\\Default\\Login Data", T);
    cred_read("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", 11, CHROME "\\Default\\Network\\Cookies", T + 1);
    cred_read("C:\\Program Files\\Mozilla Firefox\\firefox.exe", 12, CHROME "\\Default\\Login Data", T + 2);
    cred_read("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe", 13, EDGE "\\Default\\Login Data", T + 3);
    cred_read("", 4, EDGE "\\Default\\Login Data", T + 4);
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 14, CHROME "\\Default\\History", T + 5);
    cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 14, U "\\AppData\\Roaming\\Microsoft\\Teams\\Cookies", T + 6);
    cred_tick(T + CW_SETTLE_MS + 10);
    CHECK(g_told_n == 0, "the browser, another browser taking settings in, the virus scanner, Windows, other files: nothing is told");

    fresh();
    cred_read("C:\\Windows\\explorer.exe", 15, CHROME "\\Default\\Login Data", T);
    cred_read("C:\\Windows\\explorer.exe", 15, EDGE "\\Default\\Login Data", T + 5);
    cred_tick(T + CW_SETTLE_MS + 5);
    CHECK(g_told_n == 1 && told_is(0, "many", "hand"), "a folder copied in Explorer: told once, as the person's own hand");

    /* --- Windows' record of a reading --- */
    {
        static const char* const HEAD = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4663</EventID></System><EventData>"
            "<Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data><Data Name='ObjectType'>File</Data>";
        char xml[2048];
        fresh();
        snprintf(xml, sizeof xml, "%s<Data Name='ObjectName'>%s\\Default\\Login Data</Data><Data Name='AccessMask'>0x1</Data>"
                 "<Data Name='ProcessId'>0x16d4</Data><Data Name='ProcessName'>C:\\Users\\hanako\\AppData\\Local\\Temp\\a&amp;b.exe</Data></EventData></Event>", HEAD, CHROME);
        CHECK(cw_event_xml(xml, T) == 1, "a reading of data is taken");
        cred_tick(T + CW_SETTLE_MS);
        CHECK(g_told_n == 1 && strstr(told(0, "Image"), "\\a&b.exe") && strcmp(told(0, "ProcessId"), "5844") == 0, "...with the program as it is named and its number [%s] [%s]", told(0, "Image"), told(0, "ProcessId"));
        fresh();
        snprintf(xml, sizeof xml, "%s<Data Name='ObjectName'>%s\\Default\\Login Data</Data><Data Name='AccessMask'>0x80</Data>"
                 "<Data Name='ProcessId'>0x16d4</Data><Data Name='ProcessName'>C:\\Users\\hanako\\AppData\\Local\\Temp\\a.exe</Data></EventData></Event>", HEAD, CHROME);
        CHECK(cw_event_xml(xml, T) == 0, "looking at a file's size and date is not a reading");
        snprintf(xml, sizeof xml, "%s<Data Name='AccessMask'>0x1</Data></EventData></Event>", HEAD);
        CHECK(cw_event_xml(xml, T) == 0, "a record that names no file is left");
        cred_tick(T + CW_SETTLE_MS);
        CHECK(g_told_n == 0, "...and nothing comes of either");
    }

    /* --- what the rules make of it --- */
    {
        static SdRuleSet rs;
        SdSink sink;
        SdEngine eng;
        SdEvent* other = (SdEvent*)calloc(1, sizeof(SdEvent));
        char alerts[MAX_PATH];
        snprintf(alerts, sizeof alerts, "%s\\credwatch-alerts.jsonl", scratch);
        DeleteFileA(alerts);
        CHECK(rules_load(rules, &rs) > 0, "the rules load (%d)", rs.rule_count);
        CHECK(sink_open(&sink, alerts, 0) == 0, "the alert file opens");
        eng.rs = &rs; eng.sink = &sink; eng.seen = 0; eng.hits = 0;
        sd_copy(other->category, sizeof other->category, "process_creation");
        g_forward = 1;

        fresh();
        cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 4242, CHROME "\\Default\\Login Data", T);
        cred_read("C:\\Users\\hanako\\AppData\\Local\\Temp\\upd.exe", 4242, EDGE "\\Default\\Login Data", T + 300);   /* unsigned, many */
        cred_read("C:\\Program Files\\Acme\\backup.exe", 10, CHROME "\\Default\\Login Data", T);
        cred_read("C:\\Program Files\\Acme\\backup.exe", 10, EDGE "\\Default\\Login Data", T + 10);                   /* signed, many */
        cred_read("C:\\Windows\\System32\\cmd.exe", 20, CHROME "\\Local State", T);                                     /* tool, one */
        cred_read("C:\\Program Files\\Acme\\sync.exe", 21, FOX "\\cookies.sqlite", T);                                  /* signed, one */
        cred_read("C:\\Windows\\explorer.exe", 22, FOX "\\key4.db", T);                                                 /* by hand */
        cred_tick(T + CW_SETTLE_MS);
        CHECK(g_told_n == 5 && eng.hits == 0, "five sweeps are handed over (%d); nothing is judged on this thread", g_told_n);
        engine_on_event(other, &eng);
        sink_close(&sink);
        CHECK(eng.hits == 5, "the sensor's next event brings them along: each matched one rule (%d)", (int)eng.hits);
        CHECK(file_has(alerts, "\"rule_id\":\"browser_store_theft\"") && file_has(alerts, "\"level\":\"high\""), "an unsigned program, two browsers: the one that is shown to the person");
        CHECK(file_has(alerts, "\"rule_id\":\"browser_store_wide_signed\""), "a signed program, two browsers: to be looked at");
        CHECK(file_has(alerts, "\"rule_id\":\"browser_store_read\""), "a tool, one file: to be looked at");
        CHECK(file_has(alerts, "\"rule_id\":\"browser_store_read_signed\""), "a signed program, one file: on record only");
        CHECK(file_has(alerts, "\"rule_id\":\"browser_store_by_hand\""), "Explorer: on record only");
        CHECK(file_has(alerts, "\"category\":\"credential_read\"") && file_has(alerts, "\"Browsers\":\"chrome,edge\"") && file_has(alerts, "\"Reader\":\"unsigned\""),
              "the detection says which browsers and what kind of reader");
        g_forward = 0;
        free(other);
    }

    /* --- the audit entry on a file (Windows' side; needs Administrator) --- */
    if (!test_is_elevated() || !cw_privilege()) {
        SKIP("the audit entry on a file: not run as Administrator");
    } else {
        wchar_t root[MAX_PATH], dir[MAX_PATH * 2], file[MAX_PATH * 2];
        unsigned browsers = 0;
        int n;
        _snwprintf(root, MAX_PATH, L"%hs\\credwatch-people", scratch);
        _snwprintf(dir, MAX_PATH * 2, L"%s\\hanako\\AppData\\Local\\Google\\Chrome\\User Data", root);
        make_file(dir, L"Local State");
        _snwprintf(dir, MAX_PATH * 2, L"%s\\hanako\\AppData\\Local\\Google\\Chrome\\User Data\\Default", root);
        make_file(dir, L"Login Data"); make_file(dir, L"History");
        _snwprintf(dir, MAX_PATH * 2, L"%s\\hanako\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network", root);
        make_file(dir, L"Cookies");
        _snwprintf(dir, MAX_PATH * 2, L"%s\\taro\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\zz99.default", root);
        make_file(dir, L"logins.json"); make_file(dir, L"key4.db");
        _snwprintf(dir, MAX_PATH * 2, L"%s\\taro\\AppData\\Roaming\\Microsoft\\Teams", root);
        make_file(dir, L"Cookies");

        n = cw_mark_all(root, 1, &browsers);
        CHECK(n == 5 && cw_bits(browsers) == 2, "two people, two browsers: five files get the entry (%d files, %d browsers)", n, cw_bits(browsers));
        _snwprintf(file, MAX_PATH * 2, L"%s\\hanako\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data", root);
        CHECK(has_entry(file) == 1, "the saved passwords carry it");
        _snwprintf(file, MAX_PATH * 2, L"%s\\hanako\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History", root);
        CHECK(has_entry(file) == 0, "the history does not");
        _snwprintf(file, MAX_PATH * 2, L"%s\\taro\\AppData\\Roaming\\Microsoft\\Teams\\Cookies", root);
        CHECK(has_entry(file) == 0, "nor the file of a program that only has a browser built in");
        n = cw_mark_all(root, 1, NULL);
        _snwprintf(file, MAX_PATH * 2, L"%s\\hanako\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies", root);
        CHECK(n == 5 && has_entry(file) == 1, "looked at again: still one entry on each, not two");
        n = cw_mark_all(root, 0, NULL);
        CHECK(n == 5 && has_entry(file) == 0, "the removal takes them off again (%d)", n);
        _snwprintf(file, MAX_PATH * 2, L"%s\\taro\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\zz99.default\\key4.db", root);
        CHECK(has_entry(file) == 0, "...from every person's files");
    }

    return FINISH("credwatch_test");
}
