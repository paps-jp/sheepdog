/* One program giving many documents a new name (src/manyfiles.c): which names count, whether the
 * document is gone, whether what replaced it is scrambled, and what the rules say of it.
 * Usage: manyfiles_test <scratch folder> <rules file>. The "documents" are made here and hold a line
 * of text or random bytes; nothing is encrypted. It writes only into the scratch folder. Run it in
 * the test VM. */
#include <windows.h>
#include "../../src/sheepdog.h"

static int test_tell(const SdEvent* e);
static void test_signer(const char* place, char* out, int outsz);
static int test_private(const char* low);
#define SD_MF_TELL test_tell
#define SD_MF_SIGNER test_signer
#define SD_MF_PRIVATE test_private
#define MF_SETTLE_MS 20
#include "../../src/manyfiles.c"
#include "t.h"
#include <bcrypt.h>

static SdEvent g_got[8];
static int g_got_n, g_room = 1, g_real_places;
static const char* g_signer = "";
static int test_tell(const SdEvent* e) { if (!g_room) return 0; if (g_got_n < 8) g_got[g_got_n] = *e; g_got_n++; return 1; }
static void test_signer(const char* place, char* out, int outsz) { (void)place; sd_copy(out, outsz, g_signer); }
static int test_private(const char* low) { return g_real_places ? mf_private(low) : 0; }
static const char* got(const char* f) { const char* v = g_got_n ? sd_event_get(&g_got[0], f) : NULL; return v ? v : ""; }

static char g_dir[MAX_PATH];
static char* at(const char* fmt, int i) {
    static char p[8][700]; static int n; char name[300];
    n = (n + 1) % 8;
    snprintf(name, sizeof name, fmt, i);
    snprintf(p[n], sizeof p[n], "%s\\%s", g_dir, name);
    return p[n];
}
enum { TEXT, NOISE };
static void put(const char* path, int what, int hours_old) {
    unsigned char b[6000];
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n, i;
    if (f == INVALID_HANDLE_VALUE) { printf("  (could not write %s)\n", path); return; }
    for (i = 0; i < sizeof b; i++) b[i] = (unsigned char)"Minutes of the meeting. "[i % 24];
    if (what == NOISE) BCryptGenRandom(NULL, b, sizeof b, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    WriteFile(f, b, sizeof b, &n, NULL);
    if (hours_old) {
        FILETIME t; ULARGE_INTEGER u;
        GetSystemTimeAsFileTime(&t);
        u.LowPart = t.dwLowDateTime; u.HighPart = t.dwHighDateTime;
        u.QuadPart -= (ULONGLONG)hours_old * 36000000000ULL;
        t.dwLowDateTime = u.LowPart; t.dwHighDateTime = u.HighPart;
        SetFileTime(f, &t, NULL, &t);
    }
    CloseHandle(f);
}
static void wipe(void) {
    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA(at("*", 0), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { char p[700]; snprintf(p, sizeof p, "%s\\%s", g_dir, fd.cFileName); DeleteFileA(p); } while (FindNextFileA(f, &fd));
    FindClose(f);
}
static void fresh(void) {
    int i;
    for (i = 0; g_mf && i < MF_GROUPS; i++) mf_free(&g_mf[i]);
    g_got_n = 0; g_room = 1; g_signer = "";
    wipe();
}
static void note_by(const char* image, const char* pid, const char* path, int way) { mf_note(path, image, pid, way, GetTickCount64()); }
static void note(const char* path, int way) { note_by("C:\\Users\\x\\Downloads\\a.exe", "100", path, way); }
/* the thread's rounds, until nothing waits or `ms` are over */
static void work(int ms) {
    ULONGLONG end = GetTickCount64() + (ULONGLONG)ms;
    while (mf_round(GetTickCount64()) != INFINITE && GetTickCount64() < end) Sleep(5);
}

static int kind(const char* path, const char* want_ending) {
    char low[MF_PATHSZ], ending[MF_ENDSZ];
    size_t o;
    int k;
    mf_lower(low, sizeof low, path);
    k = mf_name(low, &o, ending);
    return want_ending && strcmp(ending, want_ending) != 0 ? -1 : k;
}

static SdRuleSet* g_rs;
static char g_hits[4096];
static void hits(const char* originals, const char* ending, const char* doer) {
    static SdEngine g;
    SdSink sink;
    SdEvent e;
    char path[700];
    char* d;
    sd_copy(path, sizeof path, at("alerts.jsonl", 0));
    DeleteFileA(path);
    memset(&g, 0, sizeof g); memset(&sink, 0, sizeof sink); memset(&e, 0, sizeof e);
    sink_open(&sink, path, 0);
    g.rs = g_rs; g.sink = &sink;
    sd_copy(e.category, sizeof e.category, "mass_file_change");
    mf_field(&e, "Originals", originals); mf_field(&e, "Ending", ending); mf_field(&e, "Doer", doer);
    engine_on_event(&e, &g);
    sink_close(&sink);
    d = sd_file_tail(path, 200000);
    sd_copy(g_hits, sizeof g_hits, d ? d : "");
    free(d);
}
static int only(const char* id) {       /* this rule and no other */
    char q[80];
    const char* a;
    snprintf(q, sizeof q, "\"rule_id\":\"%s\"", id);
    a = strstr(g_hits, "\"rule_id\"");
    return a && strstr(g_hits, q) == a && !strstr(a + 5, "\"rule_id\"");
}

int main(int argc, char** argv) {
    char self[64];
    int i;
    if (argc < 2) { printf("usage: manyfiles_test <scratch folder> <rules file>\n"); return 2; }
    snprintf(g_dir, sizeof g_dir, "%s\\manyfiles-%lu", argv[1], GetCurrentProcessId());
    CreateDirectoryA(g_dir, NULL);
    snprintf(self, sizeof self, "%lu", GetCurrentProcessId());

    /* --- names --- */
    g_real_places = 1;
    CHECK(kind("C:\\Users\\x\\Documents\\Report.docx.k7q", ".k7q") == MF_STRANGE, "a document with something behind it");
    CHECK(kind("C:\\d\\report.docx.id[1A2B-3].[a@b.com].eking", ".id[1a2b-3].[a@b.com].eking") == MF_STRANGE, "...with a whole address behind it");
    CHECK(kind("C:\\d\\report.docx_locked", "_locked") == MF_STRANGE && kind("C:\\d\\a.b.xlsx-k7q", "-k7q") == MF_STRANGE, "...without a dot");
    CHECK(kind("\\Device\\HarddiskVolume3\\d\\\xE8\xAD\xB0\xE4\xBA\x8B\xE9\x8C\xB2.pdf.k7q", ".k7q") == MF_STRANGE, "a Japanese name, as the sensor gives it");
    CHECK(kind("C:\\d\\data.csv.gz", NULL) == MF_PACKED && kind("C:\\d\\a.docx.gpg", NULL) == MF_PACKED && kind("C:\\d\\a.docx.bak", NULL) == MF_PACKED, "packed, encrypted by hand, put by");
    CHECK(kind("C:\\d\\report.k7q", ".k7q") == MF_SAME && kind("C:\\d\\8f31c0.k7q", ".k7q") == MF_SAME, "a name that says nothing of a document");
    CHECK(!kind("C:\\d\\report.docx", NULL) && !kind("C:\\d\\report.doc.final.pdf", NULL) && !kind("C:\\d\\photo.jpg.webp", NULL), "ordinary documents");
    CHECK(!kind("C:\\d\\report.docx.tmp", NULL) && !kind("C:\\d\\film.mp4.crdownload", NULL) && !kind("C:\\d\\~$report.docx.k7q", NULL), "on the way to somewhere");
    CHECK(!kind("C:\\d\\README", NULL) && !kind("C:\\d\\.gitignore", NULL) && !kind("C:\\d\\log.17", NULL) && !kind("C:\\d\\No. 3 at noon", NULL) && !kind("C:\\d\\a.", NULL) && !kind("", NULL) && !kind("x", NULL),
          "no ending at all, a number, a sentence, nothing");
    CHECK(!kind("C:\\Users\\x\\AppData\\Local\\y\\a.docx.k7q", NULL) && !kind("C:\\w\\.git\\objects\\a.k7q", NULL) && !kind("C:\\Program Files\\y\\a.k7q", NULL), "where programs keep their own");
    g_real_places = 0;

    /* --- what the beginning of a file looks like --- */
    {
        unsigned char b[MF_HEAD];
        int noise = 0, n;
        for (i = 0; i < 2000; i++) { BCryptGenRandom(NULL, b, sizeof b, BCRYPT_USE_SYSTEM_PREFERRED_RNG); noise += mf_scrambled(b, 1024 + i % 3000) == 1; }
        CHECK(noise >= 1995, "scrambled: %d of 2000", noise);      /* (one may begin as a known kind does, by chance) */
        memset(b, 0, 64); memcpy(b, "LOCKED!", 7);
        CHECK(mf_scrambled(b, sizeof b) == 1, "...behind a header of its own");
        for (n = 0; n < (int)sizeof b; n++) b[n] = (unsigned char)"Dear all, thank you for coming. "[n % 32];
        CHECK(mf_scrambled(b, sizeof b) == 0, "text");
        BCryptGenRandom(NULL, b, sizeof b, BCRYPT_USE_SYSTEM_PREFERRED_RNG); memcpy(b, "PK\3\4", 4);
        CHECK(mf_scrambled(b, sizeof b) == 0, "a docx or zip is packed, not scrambled");
        CHECK(mf_scrambled(b, 500) == -1, "too short to say");
    }

    /* --- the two ways --- */
    for (i = 0; i < 12; i++) { put(at("r%d.docx.k7q", i), NOISE, 48); note(at("r%d.docx.k7q", i), MF_RENAMED); }
    work(3000);
    CHECK(g_got_n == 1 && !strcmp(got("Originals"), "gone") && !strcmp(got("Ending"), "unfamiliar") && !strcmp(got("Way"), "renamed") && !strcmp(got("Doer"), "unsigned"),
          "renamed: told once (%d), %s", g_got_n, got("Originals"));
    CHECK(strcmp(g_got[0].category, "mass_file_change") == 0 && atoi(got("Files")) >= MF_ENOUGH && strstr(got("TargetFilename"), "\\*.k7q") && !strstr(got("TargetFilename"), "docx"),
          "...with the folder and the ending, and no document's name");
    for (i = 20; i < 40; i++) { put(at("r%d.docx.k7q", i), NOISE, 48); note(at("r%d.docx.k7q", i), MF_RENAMED); }
    work(3000);
    CHECK(g_got_n == 1, "...and not again for what it does next");

    fresh();
    for (i = 0; i < 12; i++) { put(at("m%d.xlsx", i), TEXT, 48); put(at("m%d.xlsx.k7q", i), NOISE, 0); note(at("m%d.xlsx.k7q", i), MF_MADE); }
    work(60);
    CHECK(g_got_n == 0, "made anew, the documents still there: nothing yet");
    for (i = 0; i < 12; i++) DeleteFileA(at("m%d.xlsx", i));
    work(3000);
    CHECK(g_got_n == 1 && !strcmp(got("Originals"), "gone") && !strcmp(got("Way"), "made"), "...the documents deleted afterwards: told");

    fresh();
    for (i = 0; i < 12; i++) { put(at("n%d.k7q", i), NOISE, 48); note(at("n%d.k7q", i), MF_RENAMED); }
    work(3000);
    CHECK(g_got_n == 1 && !strcmp(got("Originals"), "gone"), "another name altogether, but files of two days ago");
    fresh();
    for (i = 0; i < 12; i++) { put(at("s%d.pdf", i), TEXT, 48); put(at("s%d.k7q", i), NOISE, 0); note(at("s%d.k7q", i), MF_MADE); }
    work(30);
    for (i = 0; i < 12; i++) DeleteFileA(at("s%d.pdf", i));
    work(3000);
    CHECK(g_got_n == 1 && !strcmp(got("Originals"), "gone"), "another ending, the document beside it seen and then gone");

    /* a process for every file */
    fresh();
    for (i = 0; i < 12; i++) { char pid[16]; snprintf(pid, sizeof pid, "%d", 1000 + i); put(at("p%d.docx.k7q", i), NOISE, 48); note_by("C:\\x\\b.exe", pid, at("p%d.docx.k7q", i), MF_RENAMED); }
    work(3000);
    CHECK(g_got_n == 1, "a process for every file: counted together");
    fresh();
    for (i = 0; i < 12; i++) { char im[64]; snprintf(im, sizeof im, "C:\\x\\b%d.exe", i % 2); put(at("p%d.docx.k7q", i), NOISE, 48); note_by(im, "1", at("p%d.docx.k7q", i), MF_RENAMED); }
    work(3000);
    CHECK(g_got_n == 0, "two programs, six each: not enough for either");

    /* --- what people do --- */
    fresh();
    for (i = 0; i < 40; i++) { put(at("b%d.docx", i), TEXT, 48); put(at("b%d.docx.k7q", i), NOISE, 0); note(at("b%d.docx.k7q", i), MF_MADE); }
    work(6000);
    CHECK(g_got_n == 0, "a copy beside each document, which stays: nothing");
    fresh();
    for (i = 0; i < 15; i++) { put(at("t%d.txt.tpl", i), TEXT, 0); note(at("t%d.txt.tpl", i), MF_MADE); }
    work(3000);
    CHECK(g_got_n == 0, "fifteen templates that never had a document: nothing");
    fresh();
    for (i = 0; i < 30; i++) { put(at("t%d.txt.tpl", i), TEXT, 0); note(at("t%d.txt.tpl", i), MF_MADE); }
    work(3000);
    CHECK(g_got_n == 1 && !strcmp(got("Originals"), "unseen"), "...thirty: written down, without proof");
    fresh();
    for (i = 0; i < 15; i++) { put(at("d%d.pdf.done", i), TEXT, 48); note(at("d%d.pdf.done", i), MF_RENAMED); }
    work(3000);
    CHECK(g_got_n == 0, "documents renamed by a person's tool, still readable: nothing");
    fresh();
    for (i = 0; i < 30; i++) note(at("gone%d.docx.k7q", i), MF_MADE);
    work(3000);
    CHECK(g_got_n == 0, "files that are gone again themselves: nothing");
    fresh();
    for (i = 0; i < 12; i++) { put(at("z%d.csv.gz", i), NOISE, 0); note(at("z%d.csv.gz", i), MF_MADE); }
    work(3000);
    CHECK(g_got_n == 1 && !strcmp(got("Ending"), "familiar"), "gzip: packed, the documents deleted: said as what it is");
    fresh();
    for (i = 0; i < MF_ENOUGH - 1; i++) { put(at("f%d.docx.k7q", i), NOISE, 48); note(at("f%d.docx.k7q", i), MF_RENAMED); }
    work(3000);
    CHECK(g_got_n == 0, "one less than enough: nothing");

    /* a disk of another computer is never asked */
    fresh();
    for (i = 0; i < 25; i++) { char p[100]; snprintf(p, sizeof p, "\\Device\\Mup\\nas\\share\\a%d.docx.k7q", i); note(p, MF_RENAMED); }
    work(3000);
    CHECK(g_got_n == 1 && !strcmp(got("Originals"), "remote"), "a shared folder: %s", got("Originals"));

    /* --- a file somebody holds; no room with the rules; who did it --- */
    fresh();
    for (i = 0; i < MF_ENOUGH; i++) { put(at("h%d.docx.k7q", i), NOISE, 48); note(at("h%d.docx.k7q", i), MF_RENAMED); }
    {
        HANDLE h = CreateFileA(at("h%d.docx.k7q", 0), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        work(60);
        CHECK(h != INVALID_HANDLE_VALUE && g_got_n == 0, "one is still being written: asked about again later");
        CloseHandle(h);
        work(3000);
        CHECK(g_got_n == 1, "...and counted then");
    }
    fresh();
    g_room = 0;
    for (i = 0; i < 12; i++) { put(at("o%d.docx.k7q", i), NOISE, 48); note(at("o%d.docx.k7q", i), MF_RENAMED); }
    work(300);
    g_room = 1;
    work(3000);
    CHECK(g_got_n == 1, "no room with the rules at first: told when there is");
    CHECK(!strcmp(mf_doer("C:\\Windows\\System32\\cmd.exe", "Microsoft Windows"), "tool") && !strcmp(mf_doer("C:\\Windows\\explorer.exe", "Microsoft Windows"), "hand")
          && !strcmp(mf_doer("C:\\Users\\x\\explorer.exe", ""), "unsigned") && !strcmp(mf_doer("C:\\Users\\x\\explorer.exe", "Microsoft Corporation"), "signed")
          && !strcmp(mf_doer("C:\\p\\a.exe", "Example K.K."), "signed"), "who did it");

    /* --- from the sensor's event to the count --- */
    {
        SdEvent e;
        SdJudged j;
        int k, inside;
        g_mf_wake = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_mf_on = 1;
        for (inside = 1; inside >= 0; inside--) {
            fresh();
            for (i = 0; i < 12; i++) {
                put(at("e%d.docx.k7q", i), NOISE, 48);
                memset(&e, 0, sizeof e); memset(&j, 0, sizeof j);
                j.inside = inside;
                sd_copy(e.category, sizeof e.category, "file_event");
                mf_field(&e, "TargetFilename", at("e%d.docx.k7q", i));
                if (i % 2) mf_field(&e, "RenameOp", "rename");
                mf_field(&e, "ProcessId", "77"); mf_field(&e, "Image", "C:\\x\\e.exe");
                manyfiles_on_event(&e, &j);
            }
            k = WaitForSingleObject(g_mf_wake, 0) == WAIT_OBJECT_0;
            work(3000);
            if (inside) CHECK(!k && g_got_n == 0, "what a part of sheepdog found is not counted");
            else CHECK(k && g_got_n == 1 && !strcmp(got("Way"), "both") && !strcmp(got("ProcessId"), "77") && !strcmp(got("Image"), "C:\\x\\e.exe"),
                       "what the sensor saw is: the thread is woken, and it says who did it");
        }
        g_mf_on = 0;
    }

    /* --- a very full moment --- */
    fresh();
    {
        LARGE_INTEGER f, a, b;
        int us;
        QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
        for (i = 0; i < 100000; i++) note("C:\\Users\\x\\Documents\\work\\report of the year 2026.docx", MF_MADE);
        QueryPerformanceCounter(&b);
        us = (int)((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart);
        CHECK(us < 1000000, "100000 ordinary files are looked at in %d ms (%d ns each)", us / 1000, us / 100);
        for (i = 0; i < 100000; i++) { char im[64]; snprintf(im, sizeof im, "C:\\x\\c%d.exe", i % 500); note_by(im, "1", at("q%d.docx.k7q", i), MF_MADE); }
        for (i = 0, us = 0; i < MF_GROUPS * MF_ITEMS; i++) us += g_mf[i / MF_ITEMS].item[i % MF_ITEMS].path != NULL;
        CHECK(us <= MF_GROUPS * MF_ITEMS, "100000 that matter, of 500 programs: %d wait", us);
        work(5000);
        CHECK(g_got_n == 0 && mf_round(GetTickCount64() + 200000) == INFINITE, "...and then nothing waits: the thread sleeps");
    }

    /* --- the rules --- */
    fresh();
    g_rs = (SdRuleSet*)calloc(1, sizeof *g_rs);
    if (argc > 2 && g_rs && rules_load(argv[2], g_rs) > 0) {
        hits("gone", "unfamiliar", "unsigned");  CHECK(only("ransom_files_locked") && strstr(g_hits, "\"level\":\"high\""), "rule: proof, by an unsigned program");
        hits("gone", "unfamiliar", "tool");      CHECK(only("ransom_files_locked"), "rule: ...or a shell");
        hits("gone", "unfamiliar", "signed");    CHECK(only("ransom_files_locked_signed"), "rule: ...by a signed one");
        hits("gone", "unfamiliar", "hand");      CHECK(only("ransom_files_locked_signed"), "rule: ...by Explorer");
        hits("remote", "unfamiliar", "unsigned"); CHECK(only("ransom_files_remote"), "rule: a shared folder");
        hits("unseen", "unfamiliar", "tool");    CHECK(only("ransom_files_unproven"), "rule: no proof");
        hits("unseen", "unfamiliar", "signed");  CHECK(!g_hits[0], "rule: no proof, a signed program: nothing");
        hits("gone", "familiar", "signed");      CHECK(only("many_files_packed"), "rule: packed");
    } else CHECK(0, "the rules could not be read");
    wipe();
    RemoveDirectoryA(g_dir);
    return FINISH("manyfiles");
}
