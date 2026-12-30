/* The record of the last days (src/journal.c): what a line looks like, which events are written,
 * that the files stay inside the size and the days they are allowed, the fingerprint of a
 * program's file, and what an asking gets back.
 * Usage: journal_test <scratch folder>. It writes only into <scratch folder>\journal-test. */
#define SD_JOURNAL_SEG_BYTES (64u * 1024)
#define SD_JOURNAL_MAX_BYTES (256ull * 1024)
#include "../../src/journal.c"
#include "t.h"

static void ev(SdEvent* e, const char* category, const char* time) {
    memset(e, 0, sizeof *e);
    sd_copy(e->category, sizeof e->category, category);
    sd_copy(e->time, sizeof e->time, time);
}
static void add(SdEvent* e, const char* name, const char* value) {
    if (e->field_count >= SD_MAX_FIELDS) return;
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, value);
    e->field_count++;
}
static void put(const SdEvent* e, int matched, long long at, const char* hex) {
    int len;
    EnterCriticalSection(&g_cs);
    len = jn_format(g_line, SD_JOURNAL_LINE, e, matched, at, hex);
    jn_write(g_line, len, at);
    LeaveCriticalSection(&g_cs);
}
static void flush(void) {
    EnterCriticalSection(&g_cs);
    if (g_f) fflush(g_f);
    LeaveCriticalSection(&g_cs);
}
static int count_of(const char* hay, const char* needle) {
    int n = 0;
    const char* p;
    for (p = strstr(hay, needle); p; p = strstr(p + 1, needle)) n++;
    return n;
}
/* a JSON text has as many { as } and its quotes close: enough to catch a cut line */
static int whole(const char* s) {
    int depth = 0, in = 0;
    for (; *s; s++) {
        if (in) { if (*s == '\\' && s[1]) s++; else if (*s == '"') in = 0; }
        else if (*s == '"') in = 1;
        else if (*s == '{' || *s == '[') depth++;
        else if (*s == '}' || *s == ']') depth--;
    }
    return depth == 0 && !in;
}
static void touch_seg(long long start, int bytes) {
    wchar_t p[MAX_PATH];
    FILE* f;
    int i;
    seg_path(start, p);
    f = _wfopen(p, L"wb");
    if (!f) return;
    for (i = 0; i < bytes; i += 64) fprintf(f, "{\"u\":%lld,\"t\":\"\",\"c\":\"x\",\"m\":0,\"h\":\"\",\"f\":{\"A\":\"old\"}}\n", start);
    fclose(f);
}
static int seg_count(unsigned long long* total) {
    static long long starts[SD_JOURNAL_SEGS];
    static unsigned long long sizes[SD_JOURNAL_SEGS];
    int n = seg_list(starts, sizes, SD_JOURNAL_SEGS), i;
    if (total) { *total = 0; for (i = 0; i < n; i++) *total += sizes[i]; }
    return n;
}

int main(int argc, char** argv) {
    const long long T = 1800000000LL;
    const char* scratch = argc > 1 ? argv[1] : ".";
    static SdEvent e;
    static char line[SD_JOURNAL_LINE + 8], big[SD_MAX_VALUE];
    char dir[MAX_PATH], file[MAX_PATH], hex[65], hex2[65], me[MAX_PATH];
    wchar_t wdir[MAX_PATH];
    SdJournalFound f;
    char* r;
    unsigned long long total = 0;
    FILE* fp;
    int len, i, n;

    printf("journal_test\n");

    /* ---- nothing is kept before it is started ---- */
    CHECK(journal_query(0, T, "", 10, 4096, &f) == NULL, "before the start no record is kept, and an asking says so");
    ev(&e, "process_creation", "2027-01-15T08:00:00.000Z");
    journal_event(&e, 0);
    CHECK(1, "an event before the start is let go (no crash)");

    /* ---- a line ---- */
    ev(&e, "process_creation", "2027-01-15T08:00:00.000Z");
    add(&e, "Image", "C:\\Users\\a\\Downloads\\tool.exe");
    add(&e, "CommandLine", "tool.exe \"two words\" \t tab \x01 end");
    add(&e, "Empty", "");
    add(&e, "Name", "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E.exe \xFF\xFE cut\xE6\x97");
    len = jn_format(line, SD_JOURNAL_LINE, &e, 2, T, "abc123");
    CHECK(len == (int)strlen(line) && whole(line), "a line is whole JSON");
    {
        const char* head = "{\"u\":1800000000,\"t\":\"2027-01-15T08:00:00.000Z\",\"c\":\"process_creation\",\"m\":2,\"h\":\"abc123\",\"f\":{";
        CHECK(strncmp(line, head, strlen(head)) == 0, "it begins with the time, the kind, how many rules matched and the fingerprint");
    }
    CHECK(strstr(line, "\"Image\":\"C:\\\\Users\\\\a\\\\Downloads\\\\tool.exe\"") != NULL, "a backslash is written as two");
    CHECK(strstr(line, "tool.exe \\\"two words\\\"   tab   end") != NULL, "a quote is escaped, a control character becomes a space");
    CHECK(strstr(line, "Empty") == NULL, "a field without a value is left out");
    CHECK(strstr(line, "\"Name\":\"\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E.exe  cut\"") != NULL, "bytes that are not whole UTF-8 characters are left out");
    CHECK(strchr(line, '\n') == NULL, "no line break inside a line");

    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = 0;
    ev(&e, "registry_event", "t");
    for (i = 0; i < SD_MAX_FIELDS; i++) { char name[16]; snprintf(name, sizeof name, "F%d", i); add(&e, name, big); }
    len = jn_format(line, SD_JOURNAL_LINE, &e, 0, T, "");
    CHECK(len < SD_JOURNAL_LINE && whole(line), "an event too large for a line is cut to one that is still whole JSON (%d bytes)", len);
    CHECK(strstr(line, "\"F0\":\"xxxx") != NULL && strstr(line, "\"F39\"") == NULL, "...the first fields stay, the last are left out");

    ev(&e, "file_event", "t");
    add(&e, "TargetFilename", "\\??\\C:\\Temp\\a.exe");
    jn_format(line, SD_JOURNAL_LINE, &e, 0, T, "");
    CHECK(strstr(line, "\"TargetFilename\":\"C:\\\\Temp\\\\a.exe\"") != NULL, "a place the way the kernel names it is written the way people know it");

    /* ---- which events are written ---- */
    ev(&e, "process_creation", "t"); add(&e, "Image", "C:\\a.exe");
    CHECK(jn_wants(&e, 0, T) && jn_wants(&e, 0, T + 1), "every start of a program is written");
    ev(&e, "file_event", "t"); add(&e, "TargetFilename", "C:\\Users\\a\\report.docx");
    CHECK(!jn_wants(&e, 0, T), "a document being saved is not written");
    CHECK(jn_wants(&e, 1, T), "...unless a rule matched it");
    ev(&e, "file_event", "t"); add(&e, "TargetFilename", "C:\\Users\\a\\AppData\\x.PS1");
    CHECK(jn_wants(&e, 0, T), "a file that can run being made is written (.PS1)");
    ev(&e, "file_event", "t"); add(&e, "TargetFilename", "C:\\Users\\a.b\\noext");
    CHECK(!jn_wants(&e, 0, T), "a dot in a folder's name is not an ending");
    ev(&e, "process_access", "t"); add(&e, "SourceImage", "C:\\a.exe"); add(&e, "TargetImage", "C:\\b.exe");
    CHECK(jn_wants(&e, 0, T), "one program reaching into another is written the first time");
    CHECK(!jn_wants(&e, 0, T + 5), "...not again five seconds later");
    CHECK(jn_wants(&e, 0, T + SD_JOURNAL_PAIR_SECS), "...and again after ten minutes");
    ev(&e, "process_access", "t"); add(&e, "SourceImage", "C:\\a.exe"); add(&e, "TargetImage", "C:\\c.exe");
    CHECK(jn_wants(&e, 0, T + 6), "another pair is its own");
    ev(&e, "registry_event", "t"); add(&e, "TargetObject", "HKLM\\x");
    CHECK(jn_wants(&e, 0, T), "a change of a watched setting is written");

    /* ---- the files ---- */
    snprintf(dir, sizeof dir, "%s\\journal-test", scratch);
    MultiByteToWideChar(CP_UTF8, 0, dir, -1, wdir, MAX_PATH);
    CHECK(jn_begin(wdir) == 1, "the record starts in a folder of its own");
    CHECK((r = journal_query(0, T * 2, "", 10, 4096, &f)) != NULL && strcmp(r, "[]") == 0 && f.matched == 0 && f.oldest == 0,
          "an empty record answers with an empty list");
    free(r);

    ev(&e, "process_creation", "2027-01-15T08:00:00.000Z");
    add(&e, "Image", "C:\\Users\\a\\Downloads\\Tool.exe");
    add(&e, "CommandLine", "Tool.exe /quiet");
    put(&e, 0, T, "1111111111111111111111111111111111111111111111111111111111111111");
    ev(&e, "process_creation", "2027-01-15T08:01:00.000Z");
    add(&e, "Image", "C:\\Windows\\System32\\cmd.exe");
    add(&e, "CommandLine", "cmd /c echo Image");
    add(&e, "ParentImage", "C:\\Users\\a\\Downloads\\Tool.exe");
    put(&e, 1, T + 60, "2222222222222222222222222222222222222222222222222222222222222222");
    ev(&e, "registry_event", "2027-01-15T08:02:00.000Z");
    add(&e, "TargetObject", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
    add(&e, "Details", "updater");
    put(&e, 0, T + 120, "");
    flush();

    r = journal_query(0, T * 2, "", 10, 65536, &f);
    CHECK(r && whole(r) && f.scanned == 3 && f.matched == 3 && f.sent == 3 && !f.cut && f.oldest == T, "everything: three lines, oldest first");
    CHECK(r && strstr(r, "\"u\":1800000000") < strstr(r, "\"u\":1800000060") && strstr(r, "\"u\":1800000060") < strstr(r, "\"u\":1800000120"), "...in the order of time");
    free(r);
    r = journal_query(T + 30, T + 90, "", 10, 65536, &f);
    CHECK(r && f.scanned == 1 && f.sent == 1 && strstr(r, "cmd.exe") != NULL, "a span of time gets the lines of that time only");
    free(r);
    r = journal_query(0, T * 2, "tool.EXE", 10, 65536, &f);
    CHECK(r && f.matched == 2 && count_of(r, "\"u\":") == 2, "words are found in the values, letters of either case alike");
    free(r);
    r = journal_query(0, T * 2, "downloads\\tool", 10, 65536, &f);
    CHECK(r && f.matched == 2, "a part of a place, with its backslash, is found");
    free(r);
    r = journal_query(0, T * 2, "Image", 10, 65536, &f);
    CHECK(r && f.matched == 1 && strstr(r, "echo Image") != NULL, "the name of a field is not a find; the same word in a value is");
    free(r);
    r = journal_query(0, T * 2, "2222222222222222222222222222222222222222222222222222222222222222", 10, 65536, &f);
    CHECK(r && f.matched == 1 && strstr(r, "cmd.exe") != NULL, "a fingerprint is found");
    free(r);
    r = journal_query(0, T * 2, "process_creation", 10, 65536, &f);
    CHECK(r && f.matched == 0 && strcmp(r, "[]") == 0, "the kind of an event is not a find");
    free(r);
    r = journal_query(0, T * 2, "no such thing", 10, 65536, &f);
    CHECK(r && f.scanned == 3 && f.matched == 0, "words that are nowhere: looked at three, found none");
    free(r);
    r = journal_query(0, T * 2, "", 2, 65536, &f);
    CHECK(r && f.matched == 3 && f.sent == 2 && f.cut && strstr(r, "\"u\":1800000000") == NULL && strstr(r, "\"u\":1800000120") != NULL,
          "of more than were asked for, the newest come");
    free(r);
    r = journal_query(0, T * 2, "", 10, 420, &f);
    CHECK(r && whole(r) && f.sent >= 1 && f.sent < 3 && f.cut && (int)strlen(r) <= 420 && strstr(r, "\"u\":1800000120") != NULL,
          "of more than fit, the newest come, and the answer is whole JSON (%d of 3)", f.sent);
    free(r);

    /* a line still being written (no line break yet) and lines that are not the record's */
    EnterCriticalSection(&g_cs);
    fputs("garbage\n{\"x\":1}\n{\"u\":1800000130,\"t\":\"\",\"c\":\"x\",\"m\":0,\"h\":\"\",\"f\":{\"A\":\"half", g_f);
    fflush(g_f);
    LeaveCriticalSection(&g_cs);
    r = journal_query(0, T * 2, "", 10, 65536, &f);
    CHECK(r && whole(r) && f.matched == 3, "a half-written line and lines of another shape are passed over");
    free(r);
    EnterCriticalSection(&g_cs);
    fputs("\"}}\n", g_f);
    LeaveCriticalSection(&g_cs);

    /* ---- the size: many lines, small files ---- */
    ev(&e, "process_creation", "t");
    add(&e, "Image", "C:\\fill\\fill.exe");
    memset(big, 'y', 900); big[900] = 0;
    add(&e, "CommandLine", big);
    for (i = 0; i < 1000; i++) put(&e, 0, T + 1000 + i, "");
    flush();
    n = seg_count(&total);
    CHECK(n >= 3, "a full file is followed by a new one (%d files)", n);
    CHECK(total <= SD_JOURNAL_MAX_BYTES + SD_JOURNAL_SEG_BYTES, "all together stay inside what is allowed (%llu KB of %llu KB)", total / 1024, SD_JOURNAL_MAX_BYTES / 1024);
    r = journal_query(0, T * 2, "", 5, 65536, &f);
    CHECK(r && f.oldest > T && strstr(r, "\"u\":1800001999") != NULL, "the oldest lines went, the newest are there");
    free(r);
    r = journal_query(0, T * 2, "Tool.exe", 5, 65536, &f);
    CHECK(r && f.matched == 0, "...and what went is not found any more");
    free(r);

    /* ---- the days ---- */
    EnterCriticalSection(&g_cs);
    if (g_f) { fclose(g_f); g_f = NULL; }
    LeaveCriticalSection(&g_cs);
    {   /* start again in an empty folder: three old files and one of today */
        long long now = sd_unix_now();
        snprintf(dir, sizeof dir, "%s\\journal-test\\days", scratch);
        MultiByteToWideChar(CP_UTF8, 0, dir, -1, wdir, MAX_PATH);
        CHECK(jn_begin(wdir) == 1, "a second folder");
        touch_seg(now - 10 * 86400, 1024);
        touch_seg(now - 9 * 86400, 1024);
        touch_seg(now - 8 * 86400, 1024);       /* its lines reach up to the next file: 2 days ago, so it stays */
        touch_seg(now - 2 * 86400, 1024);
        CHECK(seg_count(NULL) == 4, "four files to begin with");
        jn_tidy(now);
        CHECK(seg_count(NULL) == 2, "the files whose every line is older than %d days are gone", SD_JOURNAL_DAYS);
        r = journal_query(0, now, "old", 2000, 400 * 1024, &f);
        CHECK(r && f.oldest == now - 8 * 86400, "the record now begins with the file that still reaches into the %d days", SD_JOURNAL_DAYS);
        free(r);
        ev(&e, "process_creation", "t");
        add(&e, "Image", "C:\\today.exe");
        put(&e, 0, now, "");
        flush();
        r = journal_query(now - 60, now + 60, "today.exe", 10, 65536, &f);
        CHECK(r && f.matched == 1, "a line of today is written after the old ones and found");
        free(r);
    }

    /* ---- the fingerprint ---- */
    snprintf(file, sizeof file, "%s\\journal-test\\abc.bin", scratch);
    fp = fopen(file, "wb");
    if (fp) { fputs("abc", fp); fclose(fp); }
    jn_hash_of(file, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0, "the fingerprint of a file is its SHA-256");
    EnterCriticalSection(&g_hcs);
    CHECK(hash_find(file) != NULL, "...and it is remembered");
    LeaveCriticalSection(&g_hcs);
    Sleep(30);
    fp = fopen(file, "wb");
    if (fp) { fputs("abcd", fp); fclose(fp); }
    jn_hash_of(file, hex2);
    CHECK(strlen(hex2) == 64 && strcmp(hex, hex2) != 0, "a changed file is worked out again");
    snprintf(file, sizeof file, "%s\\journal-test\\nothing-here.exe", scratch);
    jn_hash_of(file, hex);
    CHECK(hex[0] == 0, "a file that is not there has none");
    jn_hash_of(dir, hex);
    CHECK(hex[0] == 0, "a folder has none");

    /* the whole way: a program that starts gets its line, with its fingerprint */
    GetModuleFileNameA(NULL, me, sizeof me);
    ev(&e, "process_creation", "2027-01-15T09:00:00.000Z");
    add(&e, "Image", me);
    add(&e, "CommandLine", "journal_test whole-way");
    journal_event(&e, 0);
    ev(&e, "file_event", "t");
    add(&e, "TargetFilename", "C:\\Users\\a\\whole-way-letter.docx");
    journal_event(&e, 0);
    flush();
    r = journal_query(sd_unix_now() - 60, sd_unix_now() + 60, "whole-way", 10, 65536, &f);
    CHECK(r && f.matched == 1, "an event from the sensor is in the record; the saved document is not");
    {
        const char* h = r ? strstr(r, "\"h\":\"") : NULL;
        CHECK(h && strspn(h + 5, "0123456789abcdef") == 64 && h[69] == '"', "...with the fingerprint of the program's file");
    }
    free(r);

    return FINISH("journal_test");
}
