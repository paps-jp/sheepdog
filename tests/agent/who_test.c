/* What is added to a detection about the programs it names (src/who.c), and the pictures of the
 * programs the contact's page asks for (src/icons.c): which places are taken for files of this PC,
 * who is named as a signer and who is not, that Windows is asked once per file, that an old log is
 * left as it is; the key and the base64 of a picture, and that only a picture that is wanted is kept.
 * Usage: who_test. It asks nothing of the kernel sensor and writes nothing; "who signed" and "which
 * program is this process" are stand-ins here. Run it in the test VM, not on a PC in use. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include "../../src/sheepdog.h"

static int g_trust_calls, g_trust_sig = SD_SIG_OK, g_trust_kind = SD_APPK_OTHER;
static const char* g_trust_org = "Test Org K.K.";
static int test_trust(SdTrust* t, const wchar_t* path, char* org, int orgsz, int* kind) {
    (void)t; (void)path;
    g_trust_calls++;
    sd_copy(org, orgsz, g_trust_sig == SD_SIG_OK ? g_trust_org : "");
    *kind = g_trust_kind;
    return g_trust_sig;
}
static char g_parent[MAX_PATH];
static unsigned long g_parent_asked;
static int test_parent(unsigned long pid, char* out, int outsz) {
    g_parent_asked = pid;
    if (!g_parent[0]) { out[0] = 0; return 0; }
    sd_copy(out, outsz, g_parent);
    return 1;
}
/* what started what, as the sensor's table would say it: {process, its starter, the starter's program} */
static struct { unsigned long pid, up; const char* image; } g_line[4];
static int g_up_asked;
static int test_up(unsigned long pid, unsigned long* up, char* image, int imagesz) {
    int i;
    g_up_asked++;
    image[0] = 0;
    for (i = 0; i < 4; i++)
        if (g_line[i].pid && g_line[i].pid == pid) { *up = g_line[i].up; sd_copy(image, imagesz, g_line[i].image); return 1; }
    return 0;
}
/* the command a running process shows, as Windows would hand it over (0 letters = the process has ended) */
static wchar_t g_cmd[32768];
static int g_cmd_n, g_cmd_asked;
static unsigned long g_cmd_pid;
static int test_command(unsigned long pid, wchar_t* out, int outchars) {
    int n = g_cmd_n < outchars ? g_cmd_n : outchars;
    g_cmd_asked++;
    g_cmd_pid = pid;
    memcpy(out, g_cmd, (size_t)n * sizeof(wchar_t));
    return n;
}
static unsigned char* test_icon(const char* path, int* len);
#define SD_WHO_COMMAND test_command
#define SD_WHO_TRUST test_trust
#define SD_WHO_PARENT test_parent
#define SD_WHO_UP test_up
#define SD_ICON_EVENT "Local\\sheepdog-icons-test"
#define SD_ICON_OF test_icon
#include "../../src/who.c"
#include "../../src/icons.c"
#include "t.h"

static unsigned char* test_icon(const char* path, int* len) { (void)path; *len = 0; return NULL; }

static void ev_set(SdEvent* e, const char* name, const char* val) {
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, val);
    e->field_count++;
}
static const char* get(const SdEvent* e, const char* name) { const char* v = sd_event_get(e, name); return v ? v : "(none)"; }

int main(void) {
    static SdEvent e;
    char out[SD_APP_PATHSZ], self[MAX_PATH], other[MAX_PATH], nt[MAX_PATH + 8], windir[MAX_PATH];
    static char b64[SD_ICON_B64_MAX + 8], list[4096];
    int i;

    GetModuleFileNameA(NULL, self, MAX_PATH);
    GetWindowsDirectoryA(windir, MAX_PATH);
    snprintf(other, sizeof other, "%s\\System32\\cmd.exe", windir);

    printf("who: a place the sensor names, as a file of this PC\n");
    CHECK(sd_who_place("C:\\Program Files\\A\\a.exe", "C:\\Windows", out, sizeof out) && strcmp(out, "C:\\Program Files\\A\\a.exe") == 0, "a place on a disk is taken as it is");
    CHECK(sd_who_place("\\??\\C:\\Program Files\\PowerShell\\7\\pwsh.exe", "C:\\Windows", out, sizeof out) && strcmp(out, "C:\\Program Files\\PowerShell\\7\\pwsh.exe") == 0, "\\??\\C:\\... is the same file (%s)", out);
    CHECK(sd_who_place("\\SystemRoot\\System32\\Conhost.exe", "C:\\Windows", out, sizeof out) && strcmp(out, "C:\\Windows\\System32\\Conhost.exe") == 0, "\\SystemRoot\\... is in the Windows folder (%s)", out);
    CHECK(!sd_who_place("\\Device\\HarddiskVolume3\\x.exe", "C:\\Windows", out, sizeof out) && !out[0] && !sd_who_place("\\cmd.exe", "C:\\Windows", out, sizeof out)
          && !sd_who_place("\\\\server\\share\\x.exe", "C:\\Windows", out, sizeof out) && !sd_who_place("", "C:\\Windows", out, sizeof out)
          && !sd_who_place("C:", "C:\\Windows", out, sizeof out) && !sd_who_place("\\SystemRoot\\x.exe", "", out, sizeof out), "anything else is not: a device's name, a bare name, a share, nothing");
    {
        static char longp[SD_APP_PATHSZ + 64];
        memset(longp, 'a', sizeof longp - 1); memcpy(longp, "C:\\", 3);
        CHECK(!sd_who_place(longp, "C:\\Windows", out, sizeof out) && !out[0], "one that is too long is left alone, not cut");
    }

    printf("who: who is named as the signer\n");
    sd_who_word(SD_SIG_OK, SD_APPK_OTHER, "Anthropic, PBC", out, sizeof out);
    CHECK(strcmp(out, "Anthropic, PBC") == 0, "a signature Windows accepts: its name");
    sd_who_word(SD_SIG_OK, SD_APPK_WINDOWS, "Microsoft Corporation", out, sizeof out);
    CHECK(strcmp(out, "Microsoft Corporation") == 0, "...also for a part of Windows");
    sd_who_word(SD_SIG_OK, SD_APPK_STORE, "Some Publisher", out, sizeof out);
    CHECK(!out[0], "a program out of a Store package: what the package calls itself is no signature in that name");
    sd_who_word(SD_SIG_NONE, SD_APPK_OTHER, "x", out, sizeof out); i = out[0];
    sd_who_word(SD_SIG_BAD, SD_APPK_OTHER, "x", out, sizeof out); i |= out[0];
    sd_who_word(SD_SIG_UNKNOWN, SD_APPK_OTHER, "x", out, sizeof out); i |= out[0];
    sd_who_word(SD_SIG_OK, SD_APPK_OTHER, "", out, sizeof out); i |= out[0];
    CHECK(!i, "no signature, a broken one, a file that could not be read, a signer without a name: nobody");

    printf("who: what is added to a detection\n");
    memset(&e, 0, sizeof e);
    ev_set(&e, "Image", self); ev_set(&e, "ProcessId", "4242"); ev_set(&e, "ParentProcessId", "777");
    sd_copy(g_parent, sizeof g_parent, other);
    g_who_live = 0;
    sd_who_enrich(&e);
    CHECK(e.field_count == 3 && g_trust_calls == 0 && g_parent_asked == 0, "an old log that is read again is left as it is (nothing of this PC, now, is asked)");
    g_who_live = 1;
    sd_who_enrich(&e);
    CHECK(strcmp(get(&e, "Signer"), "Test Org K.K.") == 0, "the program that did it: who signed it (%s)", get(&e, "Signer"));
    CHECK(g_parent_asked == 777 && strcmp(get(&e, "ParentImage"), other) == 0 && strcmp(get(&e, "ParentSigner"), "Test Org K.K.") == 0,
          "the program that started it, when the sensor's table had lost it: asked by its number, and who signed that (%s)", get(&e, "ParentImage"));
    CHECK(g_trust_calls == 2 && e.field_count == 6, "Windows was asked once per file (%d), three things were added", g_trust_calls);
    i = e.field_count;
    sd_who_enrich(&e);
    CHECK(e.field_count == i && g_trust_calls == 2, "a second time adds nothing and asks nothing");

    memset(&e, 0, sizeof e);
    snprintf(nt, sizeof nt, "\\??\\%s", self);
    ev_set(&e, "Image", nt); ev_set(&e, "ParentProcessId", "778"); ev_set(&e, "ParentImage", "C:\\gone\\was-here.exe");
    g_parent_asked = 0;
    sd_who_enrich(&e);
    CHECK(strcmp(get(&e, "Signer"), "Test Org K.K.") == 0 && g_trust_calls == 2, "the same file under its other name: remembered, not asked again");
    CHECK(g_parent_asked == 0 && strcmp(get(&e, "ParentImage"), "C:\\gone\\was-here.exe") == 0 && !sd_event_get(&e, "ParentSigner"),
          "a parent the sensor named is kept (not asked by its number); a file that is not there has no signer");

    printf("who: the line of starters (what started the starter)\n");
    {
        char third[MAX_PATH], fourth[MAX_PATH];
        snprintf(third, sizeof third, "%s\\explorer.exe", windir);
        snprintf(fourth, sizeof fourth, "%s\\System32\\userinit.exe", windir);
        g_line[0].pid = 778; g_line[0].up = 900; g_line[0].image = self;      /* cmd (778) was started by this program (900) */
        g_line[1].pid = 900; g_line[1].up = 901; g_line[1].image = third;     /* ...which explorer (901) started */
        g_line[2].pid = 901; g_line[2].up = 902; g_line[2].image = fourth;    /* ...and that would be a fourth */
        memset(&e, 0, sizeof e);
        ev_set(&e, "Image", self); ev_set(&e, "ParentProcessId", "778"); ev_set(&e, "ParentImage", other);
        g_trust_calls = 0; g_up_asked = 0;
        sd_who_enrich(&e);
        CHECK(strcmp(get(&e, "ParentImage2"), self) == 0 && strcmp(get(&e, "ParentImage3"), third) == 0 && !sd_event_get(&e, "ParentImage4") && g_up_asked == 2,
              "what started the starter, and what started that - and no further (%s | %s)", get(&e, "ParentImage2"), get(&e, "ParentImage3"));
        CHECK(strcmp(get(&e, "ParentSigner2"), "Test Org K.K.") == 0 && strcmp(get(&e, "ParentSigner3"), "Test Org K.K.") == 0 && g_trust_calls <= 1,
              "...each with who signed it; a file that was asked about before is not asked about again (%d)", g_trust_calls);
        i = e.field_count;
        sd_who_enrich(&e);
        CHECK(e.field_count == i, "a second time adds nothing");

        memset(&e, 0, sizeof e);
        ev_set(&e, "Image", self); ev_set(&e, "ParentProcessId", "778"); ev_set(&e, "ParentImage", other); ev_set(&e, "ParentSpoofed", "true");
        sd_who_enrich(&e);
        CHECK(!sd_event_get(&e, "ParentImage2") && strcmp(get(&e, "ParentSigner"), "Test Org K.K.") == 0,
              "a starter that was only claimed: the line above it is not said (the claimed one is still named)");

        g_line[1].pid = 0;      /* the table lost what started 900 */
        memset(&e, 0, sizeof e);
        ev_set(&e, "Image", self); ev_set(&e, "ParentProcessId", "778"); ev_set(&e, "ParentImage", other); ev_set(&e, "ParentSpoofed", "false");
        sd_who_enrich(&e);
        CHECK(strcmp(get(&e, "ParentImage2"), self) == 0 && !sd_event_get(&e, "ParentImage3"), "where the table cannot tell, the line stops: one step is said, not a guess");

        memset(&e, 0, sizeof e);
        ev_set(&e, "Image", self); ev_set(&e, "ParentProcessId", "778");
        g_who_live = 0;
        sd_who_enrich(&e);
        g_who_live = 1;
        CHECK(!sd_event_get(&e, "ParentImage2"), "an old log that is read again gets no line either");
        memset(g_line, 0, sizeof g_line);
    }

    memset(&e, 0, sizeof e);
    ev_set(&e, "SourceImage", other); ev_set(&e, "TargetImage", self);
    sd_who_enrich(&e);
    CHECK(strcmp(get(&e, "SourceSigner"), "Test Org K.K.") == 0 && !sd_event_get(&e, "Signer") && !sd_event_get(&e, "ParentImage") && e.field_count == 3,
          "a program that reached into another: who signed the one that reached");

    memset(&e, 0, sizeof e);
    ev_set(&e, "Image", "\\Device\\HarddiskVolume3\\x.exe"); ev_set(&e, "ParentProcessId", "779");
    g_parent[0] = 0;
    sd_who_enrich(&e);
    CHECK(e.field_count == 2 && g_parent_asked == 779, "a place that is no file of this PC, a parent that is gone: nothing is added");

    {   /* a file whose signature Windows does not accept, a Store package, and a file that changed */
        char tmp[MAX_PATH], f1[MAX_PATH];
        FILE* f;
        GetTempPathA(MAX_PATH, tmp);
        snprintf(f1, sizeof f1, "%ssd-who-test-%lu.exe", tmp, GetCurrentProcessId());
        f = fopen(f1, "wb"); if (f) { fputs("one", f); fclose(f); }
        g_trust_sig = SD_SIG_NONE; i = g_trust_calls;
        sd_who_signer(f1, out, sizeof out);
        CHECK(!out[0] && g_trust_calls == i + 1, "a file without a signature: nobody is named");
        g_trust_sig = SD_SIG_OK;
        sd_who_signer(f1, out, sizeof out);
        CHECK(!out[0] && g_trust_calls == i + 1, "...and that is remembered while the file stays as it is");
        Sleep(30);
        f = fopen(f1, "wb"); if (f) { fputs("another, longer", f); fclose(f); }
        sd_who_signer(f1, out, sizeof out);
        CHECK(strcmp(out, "Test Org K.K.") == 0 && g_trust_calls == i + 2, "a file that changed is asked about again (%s)", out);
        DeleteFileA(f1);
        sd_who_signer(f1, out, sizeof out);
        CHECK(!out[0] && g_trust_calls == i + 2, "a file that is gone: nobody, and Windows is not asked");
        sd_who_signer("Z:\\nowhere\\x.exe", out, sizeof out);
        sd_who_signer("\\\\server\\share\\x.exe", out, sizeof out);
        CHECK(!out[0] && g_trust_calls == i + 2, "a file that is not on a disk of this PC is not opened");
    }
    {   /* a detection that is full already */
        memset(&e, 0, sizeof e);
        ev_set(&e, "Image", self); ev_set(&e, "ParentImage", other);
        for (i = 2; i < SD_MAX_FIELDS; i++) { char n[16]; snprintf(n, sizeof n, "F%d", i); ev_set(&e, n, "x"); }
        sd_who_enrich(&e);
        CHECK(e.field_count == SD_MAX_FIELDS, "a detection with no room left stays as it is");
    }

    printf("icons: the key and the text of a picture\n");
    CHECK(sd_icon_key("") == 0xcbf29ce484222325ULL && sd_icon_key("a") == 0xaf63dc4c8601ec8cULL && sd_icon_key("foobar") == 0x85944171f73967e8ULL,
          "the key of a place (FNV-1a, 64 bits: the console makes the same)");
    CHECK(sd_icon_key("C:\\A\\a.exe") != sd_icon_key("C:\\a\\a.exe"), "...of the place exactly as the list names it");
    CHECK(sd_base64((const unsigned char*)"", 0, b64, sizeof b64) == 0 && !b64[0]
          && sd_base64((const unsigned char*)"f", 1, b64, sizeof b64) == 4 && strcmp(b64, "Zg==") == 0
          && sd_base64((const unsigned char*)"fo", 2, b64, sizeof b64) == 4 && strcmp(b64, "Zm8=") == 0
          && sd_base64((const unsigned char*)"foo", 3, b64, sizeof b64) == 4 && strcmp(b64, "Zm9v") == 0
          && sd_base64((const unsigned char*)"foobar", 6, b64, sizeof b64) == 8 && strcmp(b64, "Zm9vYmFy") == 0, "base64 as everybody writes it");
    CHECK(sd_base64((const unsigned char*)"foobar", 6, b64, 8) == 0 && !b64[0], "...and nothing when there is no room for all of it");
    {
        static unsigned char raw[16958];        /* an .ico of 64 dots a side */
        static char big[SD_ICON_B64_MAX + 64];
        int n;
        for (i = 0; i < (int)sizeof raw; i++) raw[i] = (unsigned char)(i * 7);
        n = sd_base64(raw, sizeof raw, b64, sizeof b64);
        CHECK(n == 22612 && sd_icon_b64_ok(b64), "a picture of 64 dots a side fits (%d letters)", n);
        memset(big, 'A', SD_ICON_B64_MAX + 4); big[SD_ICON_B64_MAX + 4] = 0;
        i = sd_icon_b64_ok(big);
        memset(big, 'A', 64); big[64] = 0;
        CHECK(!i && !sd_icon_b64_ok("AAAA") && !sd_icon_b64_ok("") && sd_icon_b64_ok(big), "one that is longer, or too short to be a picture, is not one");
        memset(big, 'A', 68); big[68] = 0; big[10] = '"';
        i = sd_icon_b64_ok(big); big[10] = '\\'; i |= sd_icon_b64_ok(big); big[10] = ' '; i |= sd_icon_b64_ok(big); big[10] = 'A'; big[67] = 0;
        CHECK(!i && !sd_icon_b64_ok(big), "nor is text with anything but base64's own letters, or not in whole groups of four");
    }

    printf("icons: wanted, handed over, taken\n");
    icons_start();
    {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, SD_ICON_EVENT);
        static char pic[200];
        memset(pic, 'Q', 128); pic[128] = 0;
        CHECK(ev != NULL && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "the event the trays wait for is there, and still");
        CHECK(icons_wanted(list, sizeof list) == 0 && !list[0], "nothing is wanted at first");
        CHECK(icons_put("C:\\P\\one.exe", pic) == -1, "a picture nobody asked for is not kept");
        CHECK(icons_take("C:\\P\\one.exe", b64, sizeof b64) == 0 && !b64[0] && icons_take("C:\\P\\two.exe", b64, sizeof b64) == 0, "a picture that is not there yet: wanted from now on");
        CHECK(ev && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "...and the trays are woken");
        CHECK(icons_wanted(list, sizeof list) > 0 && strcmp(list, "C:\\P\\one.exe|C:\\P\\two.exe") == 0, "a tray is told which (%s)", list);
        CHECK(icons_take("C:\\P\\one.exe", b64, sizeof b64) == 0 && icons_wanted(list, sizeof list) == (int)strlen("C:\\P\\one.exe|C:\\P\\two.exe"), "asking again does not ask twice");
        CHECK(icons_put("C:\\P\\one.exe", "not base64 !") == -1 && icons_put("C:\\P\\one.exe", "AAAA") == -1 && icons_wanted(list, sizeof list) > 0 && strstr(list, "one.exe") != NULL,
              "what is handed over must be a picture's text; the file stays wanted");
        CHECK(icons_put("C:\\P\\one.exe", pic) == 0 && icons_take("C:\\P\\one.exe", b64, sizeof b64) == 1 && strcmp(b64, pic) == 0, "handed over, then taken as it came");
        CHECK(icons_put("C:\\P\\one.exe", pic) == -1, "...once: it is not wanted any more");
        CHECK(ev && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "one is still wanted: the trays stay awake");
        CHECK(icons_put("C:\\P\\two.exe", "-") == 0 && icons_take("C:\\P\\two.exe", b64, sizeof b64) == 1 && !b64[0], "a file without a picture: that is an answer too");
        CHECK(icons_wanted(list, sizeof list) == 0 && ev && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "nothing is wanted: the trays sleep again");
        CHECK(icons_take("C:\\P\\a|b.exe", b64, sizeof b64) == 0 && icons_take("", b64, sizeof b64) == 0 && icons_wanted(list, sizeof list) == 0, "a place that could not be told from two is not wanted");
        b64[0] = 'x';
        CHECK(icons_take("C:\\P\\one.exe", b64, 16) == 0 && !b64[0], "no room for a picture: none, not a part of one");
        for (i = 0; i < SD_ICON_WANTS + 8; i++) { char p[64]; snprintf(p, sizeof p, "C:\\Many\\%d.exe", i); icons_take(p, b64, sizeof b64); }
        {
            int n = 1; const char* q;
            static char all[SD_ICON_WANTS * 40];
            icons_wanted(all, sizeof all);
            for (q = all; (q = strchr(q, '|')) != NULL; q++) n++;
            CHECK(n == SD_ICON_WANTS, "no more than %d are waited for at a time (%d)", SD_ICON_WANTS, n);
        }
        icons_reset();
        CHECK(icons_wanted(list, sizeof list) == 0 && icons_take("C:\\P\\one.exe", b64, sizeof b64) == 0, "forgotten: asked for again");
        icons_reset();
        if (ev) CloseHandle(ev);
    }
    printf("who: the whole command of a detection\n");
    {
        static SdEvent ev, copy;
        static char js[SD_ALERT_JSON_MAX], begin[SD_WHOLE_FROM + 1], want[SD_WHOLE_MAX];
        static SdRule r;
        int n, cut = -1, k;
        const char* at;
        sd_copy(r.id, sizeof r.id, "t_rule"); sd_copy(r.title, sizeof r.title, "t"); sd_copy(r.level, sizeof r.level, "medium");
        /* a command of 5,000 letters; the sensor handed over the first 511 */
        for (k = 0; k < 5000; k++) g_cmd[k] = (wchar_t)(L'A' + k % 26);
        memcpy(g_cmd, L"pwsh -NoProfile -EncodedCommand ", 32 * sizeof(wchar_t));
        g_cmd_n = 5000;
        for (k = 0; k < 5000; k++) want[k] = (char)g_cmd[k];
        want[5000] = 0;
        memcpy(begin, want, SD_WHOLE_FROM); begin[SD_WHOLE_FROM] = 0;
        memset(&ev, 0, sizeof ev);
        sd_copy(ev.category, sizeof ev.category, "process_creation");
        sd_copy(ev.time, sizeof ev.time, "2026-12-29T00:00:00.000Z");
        ev_set(&ev, "Image", self); ev_set(&ev, "CommandLine", "pwsh -c ls"); ev_set(&ev, "ProcessId", "4242"); ev_set(&ev, "Signer", "Test Org K.K.");
        g_who_live = 1; g_cmd_asked = 0;
        CHECK(!sd_whole_read(&ev) && g_cmd_asked == 0, "a command the sensor had room for: the process is not asked");
        sd_copy(ev.fields[1].value, SD_MAX_VALUE, begin);
        g_who_live = 0;
        CHECK(!sd_whole_read(&ev) && g_cmd_asked == 0, "an old log that is read again: no process of this PC, now, is asked");
        g_who_live = 1;
        sd_copy(ev.category, sizeof ev.category, "file_event");
        CHECK(!sd_whole_read(&ev) && g_cmd_asked == 0, "only for a program that was started");
        sd_copy(ev.category, sizeof ev.category, "process_creation");
        CHECK(sd_whole_read(&ev) == 1 && g_cmd_asked == 1 && g_cmd_pid == 4242, "the sensor handed over as much as it can: the process is asked for the rest");
        CHECK(sd_whole_of(&ev, 1, &cut) == NULL, "...which goes out with nothing until it is said with what");
        memcpy(&copy, &ev, sizeof copy);
        ev_set(&copy, "ParentSigner", "Anthropic, PBC");
        sd_whole_show(&copy);
        at = sd_whole_of(&copy, 1, &cut);
        CHECK(at && strcmp(at, want) == 0 && cut == 0 && !sd_whole_of(&ev, 1, &cut) && !sd_whole_of(&copy, 0, &cut) && !sd_whole_of(&copy, 3, &cut),
              "with the copy that is written down: the whole command, for that field of that copy alone");
        n = sd_format_alert_json(js, sizeof js, &r, &copy);
        CHECK(n > 5000 && strstr(js, want) != NULL && strstr(js, "\"CommandLineCut\":\"false\"") != NULL
              && strstr(js, "\"Signer\":\"Test Org K.K.\"") != NULL && strstr(js, "\"ParentSigner\":\"Anthropic, PBC\"") != NULL && js[n - 1] == '}',
              "what is sent has all of it, says that it is all, and has the fields after it (%d bytes)", n);
        CHECK(strcmp(copy.fields[1].value, begin) == 0 && copy.field_count == 5, "the event itself keeps the beginning (the PC's own page shows that)");
        sd_whole_show(NULL);
        n = sd_format_alert_json(js, sizeof js, &r, &copy);
        CHECK(n < 2000 && strstr(js, begin) != NULL && strstr(js, "CommandLineCut") == NULL && !sd_whole_of(&copy, 1, &cut), "afterwards it goes out with nothing any more");

        g_cmd[100] = L'#';
        CHECK(!sd_whole_read(&ev), "a process that shows another command than the sensor saw (its number given out again): not taken");
        g_cmd[100] = (wchar_t)want[100];
        g_cmd_n = 0;
        CHECK(!sd_whole_read(&ev), "a process that has ended: the beginning stays, as before");
        g_cmd_n = SD_WHOLE_FROM;
        CHECK(!sd_whole_read(&ev), "a command of just that length: there is no more of it");
        g_cmd_n = 5000;
        g_cmd[SD_WHOLE_FROM - 1] = 0x3042;        /* the sensor cut a letter in two at its end */
        CHECK(sd_whole_read(&ev) == 1, "the last letters of the beginning are not compared");
        g_cmd[SD_WHOLE_FROM - 1] = (wchar_t)want[SD_WHOLE_FROM - 1];

        /* longer than is kept: 600 letters, then 20,000 of three bytes each */
        for (k = 600; k < 20600; k++) g_cmd[k] = 0x3042;
        g_cmd_n = 20600;
        CHECK(sd_whole_read(&ev) == 1, "a command longer than is kept is taken too");
        sd_whole_show(&ev);
        at = sd_whole_of(&ev, 1, &cut);
        k = at ? (int)strlen(at) : 0;
        CHECK(at && cut == 1 && k < SD_WHOLE_MAX && k > SD_WHOLE_MAX - 4096 && (k - 600) % 3 == 0, "...up to the limit, cut at a whole letter (%d bytes)", k);
        n = sd_format_alert_json(js, sizeof js, &r, &ev);
        CHECK(strstr(js, "\"CommandLineCut\":\"true\"") != NULL && strstr(js, "\"Signer\":\"Test Org K.K.\"") != NULL && js[n - 1] == '}', "...and what is sent says that there was more");
        sd_whole_show(NULL);

        /* every letter needs two in JSON: it still fits, with the fields after it */
        for (k = 600; k < 32767; k++) g_cmd[k] = L'"';
        g_cmd_n = 32767;
        CHECK(sd_whole_read(&ev) == 1, "the longest command Windows takes");
        sd_whole_show(&ev);
        n = sd_format_alert_json(js, sizeof js, &r, &ev);
        CHECK(n > 60000 && n < SD_ALERT_JSON_MAX && strstr(js, "\"CommandLineCut\":\"false\"") != NULL && strstr(js, "\"Signer\":\"Test Org K.K.\"") != NULL && js[n - 1] == '}',
              "...fits what is sent even where every letter of it is written as two (%d bytes)", n);
        {   /* ...and where it does not fit, the fields after it are kept and it says so */
            static char tight[8192];
            n = sd_format_alert_json(tight, sizeof tight, &r, &ev);
            CHECK(n < (int)sizeof tight && strstr(tight, "\"CommandLineCut\":\"true\"") != NULL && strstr(tight, "\"Signer\":\"Test Org K.K.\"") != NULL && tight[n - 1] == '}',
                  "no room for all of it: cut, said so, and the fields after it are there (%d bytes)", n);
        }
        sd_whole_show(NULL);
        {   /* Windows itself, about this very process */
            static wchar_t mine[32768];
            const wchar_t* real = GetCommandLineW();
            int got = who_process_command(GetCurrentProcessId(), mine, 32768);
            CHECK(got == (int)wcslen(real) && memcmp(mine, real, (size_t)got * sizeof(wchar_t)) == 0, "Windows hands over the command of a running process (%d letters)", got);
            CHECK(who_process_command(4, mine, 32768) == 0 && who_process_command(0xFFFFFFF0UL, mine, 32768) == 0, "...and none for the system itself or a process that is not there");
        }
    }
    printf("who: the rules look at the whole command\n");
    {
        static SdEvent ev, other;
        static SdRuleSet rs;
        static char begin[SD_WHOLE_FROM + 1];
        char tmp[MAX_PATH], path[MAX_PATH];
        FILE* f;
        int k, n, hit[4], slow[4];
        GetTempPathA(MAX_PATH, tmp);
        snprintf(path, sizeof path, "%swho_test_%lu.rules", tmp, GetCurrentProcessId());
        f = fopen(path, "w");
        if (f) {
            fputs("[rule]\ntitle = far\nid = t_far\nlevel = medium\ncategory = process_creation\nmatch = CommandLine|contains invoke-needle\n\n"
                  "[rule]\ntitle = end\nid = t_end\nlevel = medium\ncategory = process_creation\nmatch = CommandLine|endswith the-very-end\n\n"
                  "[rule]\ntitle = not\nid = t_not\nlevel = medium\ncategory = process_creation\nmatch = CommandLine|startswith pwsh\nmatchnot = CommandLine|contains invoke-needle\n\n"
                  "[rule]\ntitle = near\nid = t_near\nlevel = medium\ncategory = process_creation\nmatch = CommandLine|contains -encodedcommand\n", f);
            fclose(f);
        }
        n = f ? rules_load(path, &rs) : -1;
        DeleteFileA(path);
        CHECK(n == 4, "four rules to ask (%d)", n);
        /* 5,000 letters: "Invoke-Needle" stands at 4,000, and it ends with "The-Very-End" */
        for (k = 0; k < 5000; k++) g_cmd[k] = (wchar_t)(L'A' + k % 26);
        memcpy(g_cmd, L"pwsh -NoProfile -EncodedCommand ", 32 * sizeof(wchar_t));
        memcpy(g_cmd + 4000, L"Invoke-Needle", 13 * sizeof(wchar_t));
        memcpy(g_cmd + 5000 - 12, L"The-Very-End", 12 * sizeof(wchar_t));
        g_cmd_n = 5000;
        for (k = 0; k < SD_WHOLE_FROM; k++) begin[k] = (char)g_cmd[k];
        begin[SD_WHOLE_FROM] = 0;
        memset(&ev, 0, sizeof ev);
        sd_copy(ev.category, sizeof ev.category, "process_creation");
        ev_set(&ev, "Image", self); ev_set(&ev, "CommandLine", begin); ev_set(&ev, "ProcessId", "4242");
        other = ev;
        g_who_live = 1;
        sd_match_begin(&rs, &ev);
        for (k = 0; k < 4; k++) hit[k] = sd_match_rule(&rs.rules[k]);
        CHECK(n == 4 && !hit[0] && !hit[1] && hit[2] && hit[3], "of the beginning alone, a rule sees what stands in the first 511 letters and no more");
        CHECK(n == 4 && sd_whole_read(&ev) == 1 && sd_whole_text(&ev) != NULL && sd_whole_text(&other) == NULL, "the rest is read for this event, and for no other");
        sd_match_begin(&rs, &ev);
        sd_match_wide(sd_whole_text(&ev));
        for (k = 0; k < 4; k++) { hit[k] = sd_match_rule(&rs.rules[k]); slow[k] = rule_matches(&rs.rules[k], &ev); }
        CHECK(n == 4 && hit[0] && hit[1] && !hit[2] && hit[3], "of all of it: what stands far behind is found, the end is its real end, and a rule's \"not\" looks at all of it too");
        CHECK(n == 4 && slow[0] && slow[1] && !slow[2] && slow[3], "...and the slow way says the same");
        CHECK(n == 4 && !rule_matches(&rs.rules[0], &other) && rule_matches(&rs.rules[2], &other), "another event is judged by its own text meanwhile");
        CHECK(strlen(sd_event_get(&ev, "CommandLine")) == SD_WHOLE_FROM, "the event itself keeps the beginning (the PC's own list shows that)");
        sd_match_wide(NULL);
        CHECK(n == 4 && !rule_matches(&rs.rules[0], &ev), "afterwards an event is judged by its own text again");
        sd_match_begin(&rs, &other);
        CHECK(n == 4 && !sd_match_rule(&rs.rules[0]) && sd_match_rule(&rs.rules[2]), "the next event starts from its own text");
        g_who_live = 0;
    }
    return FINISH("who_test");
}
