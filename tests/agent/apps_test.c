/* The list of running programs (src/apps.c) and what it is made from (sd_file_trust and
 * sd_file_description in src/verify.c): which program counts as the same one, what is on record
 * after a restart, what the page is given - and, against this PC's own files, that Windows'
 * own programs are told from one nobody signed, and that a look at what is running finds this
 * test itself.
 * Usage: apps_test <scratch folder>. It reads files and the list of processes; it writes only
 * into the scratch folder and into a block of memory of its own (not the product's). */
#define SD_APPS_NAME "Local\\sheepdog-apps-test"
#include "../../src/apps.c"
#include "../../src/verify.c"
#include "t.h"

static SdKnownSet set_of(long long since) {
    SdKnownSet s;
    memset(&s, 0, sizeof s);
    s.since = since;
    return s;
}
static int note(SdKnownSet* s, long long now, const char* path, int sig, const char* org, int* is_new) {
    return known_note(s, now, path, sig, SD_APPK_OTHER, org, "", is_new, NULL);
}

int main(int argc, char** argv) {
    const long long T = 1800000000LL;
    const char* scratch = argc > 1 ? argv[1] : ".";
    char file[MAX_PATH], text[256];
    SdKnownSet s, r;
    int i, a, b, is_new, evicted;

    printf("apps_test\n");

    /* --- text from somewhere else --- */
    sd_clean_utf8("  Google\tChrome \x01", text, sizeof text);          CHECK(strcmp(text, "Google Chrome") == 0, "a description is trimmed, and a control character is a space");
    sd_clean_utf8("a\xff" "b\xe8\xab" "c", text, sizeof text);          CHECK(strcmp(text, "abc") == 0, "bytes that are not text are left out");
    sd_clean_utf8("\xe8\xab\x8b\xe6\xb1\x82\xe6\x9b\xb8", text, 8);     CHECK(strcmp(text, "\xe8\xab\x8b\xe6\xb1\x82") == 0, "a long one is cut between characters");
    sd_clean_utf8(NULL, text, sizeof text);                             CHECK(text[0] == 0, "nothing in, nothing out");

    /* --- which program is the same program --- */
    s = set_of(T - 86400);
    a = note(&s, T, "C:\\Program Files\\App\\1.0\\app.exe", SD_SIG_OK, "App Corp", &is_new);
    CHECK(a == 0 && is_new && s.n == 1 && s.k[0].first == T && !s.k[0].base, "a program not seen before is put on record, with the time");
    b = note(&s, T + 50, "C:\\Program Files\\App\\2.0\\APP.EXE", SD_SIG_OK, "App Corp", &is_new);
    CHECK(b == a && !is_new && s.n == 1 && s.k[0].first == T && s.k[0].last == T + 50 && strstr(s.k[0].path, "2.0"),
          "the same signer and file name in another folder (an update) is the same program; the record keeps the first day");
    b = note(&s, T + 60, "C:\\Program Files\\App\\2.0\\app.exe", SD_SIG_OK, "Other Corp", &is_new);
    CHECK(b != a && is_new && s.n == 2, "the same file name signed by somebody else is another program");
    b = note(&s, T + 70, "C:\\Program Files\\App\\2.0\\app.exe", SD_SIG_NONE, "", &is_new);
    CHECK(is_new && s.n == 3, "...and so is a file there that has lost its signature");
    b = note(&s, T + 80, "C:\\Users\\a\\Downloads\\tool.exe", SD_SIG_NONE, "", &is_new);
    i = note(&s, T + 90, "c:\\users\\A\\downloads\\TOOL.exe", SD_SIG_NONE, "", &is_new);
    CHECK(i == b && !is_new, "an unsigned program is the same one only at the same path (however the path is spelled)");
    i = note(&s, T + 91, "C:\\Users\\a\\Desktop\\tool.exe", SD_SIG_NONE, "", &is_new);
    CHECK(i != b && is_new, "...a copy of it somewhere else is new");
    i = note(&s, T + 92, "C:\\Users\\a\\Downloads\\tool.exe", SD_SIG_BAD, "", &is_new);
    CHECK(i == b && !is_new && s.k[b].sig == SD_SIG_BAD, "a signature that turns out broken does not make it another program; the record says what it is now");
    b = note(&s, T + 100, "D:\\share\\viewer.exe", SD_SIG_UNKNOWN, "", &is_new);
    i = note(&s, T + 700, "D:\\share\\viewer.exe", SD_SIG_OK, "Viewer Inc", &is_new);
    CHECK(i == b && !is_new && s.k[b].sig == SD_SIG_OK && strcmp(s.k[b].org, "Viewer Inc") == 0 && s.k[b].first == T + 100,
          "a file that could not be read at first is the same file once it can");
    b = known_note(&s, T + 750, "C:\\Program Files\\WindowsApps\\Fake.App_1.0.0.0_x64__abc\\app.exe", SD_SIG_OK, SD_APPK_STORE, "App Corp", "", &is_new, NULL);
    CHECK(b != a && is_new, "a program out of a package that calls its publisher by a signer's name is not that signer's program");
    i = known_note(&s, T + 760, "C:\\Program Files\\WindowsApps\\Fake.App_2.0.0.0_x64__abc\\app.exe", SD_SIG_OK, SD_APPK_STORE, "App Corp", "", &is_new, NULL);
    CHECK(i == b && !is_new, "...and stays the same program when the package is updated");
    b = note(&s, T + 800, "C:\\x\\noname.exe", SD_SIG_OK, "", &is_new);
    i = note(&s, T + 801, "C:\\y\\noname.exe", SD_SIG_OK, "", &is_new);
    CHECK(i != b && is_new, "a signer without a name tells nothing apart: such a program is its path");
    free(s.k);

    /* --- the baseline --- */
    s = set_of(T);
    note(&s, T + 5, "C:\\a\\old.exe", SD_SIG_NONE, "", NULL);
    note(&s, T + SD_APPS_BASE_SECS + 5, "C:\\a\\new.exe", SD_SIG_NONE, "", NULL);
    CHECK(s.k[0].base == 1 && s.k[1].base == 0, "what is seen as the record begins was there before; what comes later is new");

    /* --- the file --- */
    snprintf(file, sizeof file, "%s\\apps-test.jsonl", scratch);
    DeleteFileA(file);
    r = set_of(0);
    CHECK(!known_load(file, &r) && r.n == 0 && r.since == 0, "no file: no record yet");
    note(&s, T + 900, "C:\\Users\\\xe7\x94\xb0\xe4\xb8\xad\\\"q\" tool\\a.exe", SD_SIG_OK, "\xe6\xa0\xaa\xe5\xbc\x8f\xe4\xbc\x9a\xe7\xa4\xbe \"X\" \\ Y", NULL);
    sd_copy(s.k[2].name, sizeof s.k[2].name, "\"f\":1,\"p\":\"C:\\\\evil\"");      /* a name that looks like a line of the file */
    s.k[2].kind = SD_APPK_MS;
    CHECK(known_write(file, &s) && s.lines == 4, "the record is written whole");
    CHECK(known_load(file, &r) && r.n == 3 && r.since == T && r.lines == 4, "...and read back");
    CHECK(strcmp(r.k[2].path, s.k[2].path) == 0 && strcmp(r.k[2].org, s.k[2].org) == 0 && strcmp(r.k[2].name, s.k[2].name) == 0
          && r.k[2].first == T + 900 && r.k[2].kind == SD_APPK_MS && r.k[2].sig == SD_SIG_OK && r.k[0].base == 1 && r.k[1].base == 0,
          "a path, a signer and a name with quotes, backslashes and Japanese in them come back as they were");
    /* later lines: the same program again (kept in use), one more, and some that are no lines */
    s.k[1].last = T + 30 * 86400;
    CHECK(known_append(file, &s.k[1]), "a line is added");
    {
        SdKnown k;
        FILE* f;
        memset(&k, 0, sizeof k);
        k.first = k.last = T + 5000; k.sig = SD_SIG_NONE;
        sd_copy(k.path, sizeof k.path, "C:\\a\\third.exe");
        known_append(file, &k);
        f = fopen(file, "ab");
        fputs("not a line\n{\"f\":0,\"p\":\"C:\\\\zero.exe\"}\n{\"f\":5}\n{\"f\":9,\"s\":77,\"k\":9,\"p\":\"C:\\\\odd.exe\",\"o\":\"Somebody\"}\n\n", f);
        fclose(f);
    }
    free(r.k);
    r = set_of(0);
    known_load(file, &r);
    CHECK(r.n == 5 && r.k[1].last == T + 30 * 86400 && r.k[1].first == s.k[1].first && strcmp(r.k[3].path, "C:\\a\\third.exe") == 0,
          "a later line about a program replaces the earlier one and keeps its first day; a new program is added");
    CHECK(strcmp(r.k[4].path, "C:\\odd.exe") == 0 && r.k[4].sig == SD_SIG_UNKNOWN && r.k[4].kind == SD_APPK_OTHER && r.k[4].org[0] == 0,
          "what is no line is left out; marks out of range are read as 'not known', and only a signature names a signer");
    free(r.k); free(s.k);

    /* --- a file with more programs than are remembered: the ones seen last are kept --- */
    {
        FILE* f;
        snprintf(file, sizeof file, "%s\\apps-many.jsonl", scratch);
        f = fopen(file, "wb");
        fprintf(f, "{\"since\":%lld}\n", T);
        for (i = 0; i < SD_KNOWN_MAX + 50; i++)
            fprintf(f, "{\"f\":%lld,\"l\":%lld,\"b\":0,\"s\":1,\"k\":0,\"p\":\"C:\\\\m\\\\q%04d.exe\",\"n\":\"\",\"o\":\"\"}\n", T + i, T + i, i);
        fclose(f);
        r = set_of(0);
        known_load(file, &r);
        CHECK(r.n == SD_KNOWN_MAX && r.lines == SD_KNOWN_MAX + 51 && known_find(&r, SD_SIG_NONE, SD_APPK_OTHER, "", "C:\\m\\q0049.exe") < 0
              && known_find(&r, SD_SIG_NONE, SD_APPK_OTHER, "", "C:\\m\\q0050.exe") >= 0 && known_find(&r, SD_SIG_NONE, SD_APPK_OTHER, "", "C:\\m\\q2049.exe") >= 0,
              "a longer file than is remembered: the programs seen longest ago are the ones left out");
        free(r.k);
        DeleteFileA(file);
    }

    /* --- more programs than are remembered --- */
    s = set_of(T - 86400);
    for (i = 0; i < SD_KNOWN_MAX; i++) {
        snprintf(text, sizeof text, "C:\\many\\p%04d.exe", i);
        known_note(&s, T + i, text, SD_SIG_NONE, SD_APPK_OTHER, "", "", &is_new, &evicted);
    }
    known_note(&s, T + 2, "C:\\many\\p0001.exe", SD_SIG_NONE, SD_APPK_OTHER, "", "", &is_new, &evicted);
    s.k[0].last = T + 99999;                         /* the oldest entry is in use every day */
    a = known_note(&s, T + 5000, "C:\\many\\one-more.exe", SD_SIG_NONE, SD_APPK_OTHER, "", "", &is_new, &evicted);
    CHECK(s.n == SD_KNOWN_MAX && is_new && evicted == 2 && a == SD_KNOWN_MAX - 1 && strcmp(s.k[a].path, "C:\\many\\one-more.exe") == 0
          && strcmp(s.k[1].path, "C:\\many\\p1999.exe") == 0
          && strcmp(s.k[0].path, "C:\\many\\p0000.exe") == 0 && known_find(&s, SD_SIG_NONE, SD_APPK_OTHER, "", "C:\\many\\p0001.exe") < 0
          && known_find(&s, SD_SIG_NONE, SD_APPK_OTHER, "", "C:\\many\\p0002.exe") >= 0,
          "past the limit the program unseen for the longest goes, not the one first seen the longest ago");
    free(s.k);

    /* --- what the page is given --- */
    {
        static SdApp rows[SD_APPS_MAX];
        static SdSeen seen[4];
        unsigned cut = 9;
        int n;
        s = set_of(T - 30 * 86400);
        note(&s, T - 20 * 86400, "C:\\p\\chrome.exe", SD_SIG_OK, "Google LLC", NULL);        /* 0: running, old */
        note(&s, T - 3600, "C:\\dl\\setup.exe", SD_SIG_NONE, "", NULL);                       /* 1: first seen an hour ago, gone */
        note(&s, T - 2 * 86400, "C:\\dl\\older.exe", SD_SIG_NONE, "", NULL);                  /* 2: two days ago, gone */
        note(&s, T - 9 * 86400, "C:\\dl\\ancient.exe", SD_SIG_NONE, "", NULL);                /* 3: too long ago to be new */
        note(&s, T - 100, "C:\\dl\\base.exe", SD_SIG_NONE, "", NULL);                         /* 4: there when the record began */
        s.k[4].base = 1;
        note(&s, T - 50, "C:\\dl\\running-new.exe", SD_SIG_NONE, "", NULL);                   /* 5: new, and running */
        memset(seen, 0, sizeof seen);
        sd_copy(seen[0].path, sizeof seen[0].path, "C:\\p\\chrome.exe");   seen[0].known = 0; seen[0].tick = 7; seen[0].n = 14; seen[0].started = T - 500;
        sd_copy(seen[1].path, sizeof seen[1].path, "C:\\dl\\running-new.exe"); seen[1].known = 5; seen[1].tick = 7; seen[1].n = 1;
        sd_copy(seen[2].path, sizeof seen[2].path, "C:\\dl\\older.exe");   seen[2].known = 2; seen[2].tick = 6; seen[2].n = 3;      /* ran at the look before */
        sd_copy(seen[3].path, sizeof seen[3].path, "C:\\gone.exe");        seen[3].known = 99; seen[3].tick = 7; seen[3].n = 1;     /* an entry that is not there */
        n = apps_rows(rows, &cut, &s, seen, 4, 7, T);
        CHECK(n == 4 && cut == 0 && strcmp(rows[0].path, "C:\\p\\chrome.exe") == 0 && rows[0].n == 14 && rows[0].started == T - 500
              && rows[0].sig == SD_SIG_OK && strcmp(rows[0].org, "Google LLC") == 0 && rows[1].n == 1,
              "every program that runs now: how many, since when, who made it");
        CHECK(strcmp(rows[2].path, "C:\\dl\\setup.exe") == 0 && rows[2].n == 0 && strcmp(rows[3].path, "C:\\dl\\older.exe") == 0 && rows[3].n == 0,
              "then the ones first seen lately that do not run now, newest first - not the old ones, not what was there before the record");
        free(s.k);
    }

    /* --- which program started which --- */
    {
        static SdApp rows[SD_APPS_MAX];
        static SdApps blk;
        SdSeen seen[4];
        SdKnownSet s, r2;
        SdKnown back;
        char line[2 * (SD_APP_PATHSZ + SD_APP_NAMESZ + SD_APP_ORGSZ) + 200], js[160], file2[MAX_PATH];
        unsigned cut = 0;
        unsigned long long claude_id;
        int n, claude, cmd, awk, expl, bash, x, i;
        s = set_of(T - 30 * 86400);
        claude = note(&s, T - 900, "C:\\Users\\a\\AppData\\Roaming\\Claude\\1.0\\claude.exe", SD_SIG_OK, "Anthropic, PBC", NULL);
        cmd = known_note(&s, T - 800, "C:\\Windows\\System32\\cmd.exe", SD_SIG_OK, SD_APPK_WINDOWS, "Microsoft Windows", "", NULL, NULL);
        expl = known_note(&s, T - 700, "C:\\Windows\\explorer.exe", SD_SIG_OK, SD_APPK_WINDOWS, "Microsoft Windows", "", NULL, NULL);
        bash = note(&s, T - 600, "C:\\Program Files\\Git\\usr\\bin\\bash.exe", SD_SIG_NONE, "", NULL);
        awk = note(&s, T - 500, "C:\\Program Files\\Git\\usr\\bin\\awk.exe", SD_SIG_NONE, "", NULL);
        claude_id = known_id(&s.k[claude]);
        CHECK(known_by(&s.k[cmd], &s.k[claude]) == 1 && s.k[cmd].by[0] == claude_id && s.k[cmd].by[1] == 0, "a program that started another is remembered with it");
        CHECK(known_by(&s.k[cmd], &s.k[claude]) == 0 && s.k[cmd].by[1] == 0, "...once: the second time changes nothing (nothing to write)");
        CHECK(known_by(&s.k[cmd], &s.k[expl]) == 0 && known_by(&s.k[cmd], &s.k[cmd]) == 0 && s.k[cmd].by[1] == 0,
              "the desktop of Windows starts nearly everything: it is not named. Nor is a program named as starting itself");
        CHECK(known_by(&s.k[awk], &s.k[cmd]) == 1 && known_by(&s.k[awk], &s.k[bash]) == 1 && s.k[awk].by[0] == known_id(&s.k[bash]) && s.k[awk].by[1] == known_id(&s.k[cmd]),
              "a shell of Windows that started something is named; the one noticed last comes first");
        known_by(&s.k[bash], &s.k[claude]);
        sd_copy(s.k[claude].path, sizeof s.k[claude].path, "C:\\Users\\a\\AppData\\Roaming\\Claude\\2.0\\CLAUDE.exe");
        CHECK(known_id(&s.k[claude]) == claude_id && known_id(&s.k[bash]) != known_id(&s.k[awk]), "an update that moves the program does not change what it is called here");
        x = note(&s, T - 400, "C:\\t\\one.exe", SD_SIG_NONE, "", NULL);
        known_by(&s.k[awk], &s.k[x]);
        i = note(&s, T - 300, "C:\\t\\two.exe", SD_SIG_NONE, "", NULL);
        CHECK(known_by(&s.k[awk], &s.k[i]) == 1 && s.k[awk].by[0] == known_id(&s.k[i]) && s.k[awk].by[1] == known_id(&s.k[x]) && s.k[awk].by[2] == known_id(&s.k[bash]),
              "only the last few are kept: the one noticed longest ago goes");
        /* the file */
        known_line(&s.k[awk], line, sizeof line);
        CHECK(known_parse(line, &back) && memcmp(back.by, s.k[awk].by, sizeof back.by) == 0 && strcmp(back.path, s.k[awk].path) == 0, "a line of the file keeps what started the program");
        known_line(&s.k[claude], line, sizeof line);
        CHECK(!strstr(line, "\"y\":") && known_parse(line, &back) && back.by[0] == 0, "...and a program nothing is known about has no such part");
        i = note(&s, T - 200, "C:\\t\\\"y\":\"0123456789abcdef\",.exe", SD_SIG_NONE, "", NULL);
        known_line(&s.k[i], line, sizeof line);
        CHECK(known_parse(line, &back) && back.by[0] == 0, "a file name that looks like that part is not read as it");
        snprintf(file2, sizeof file2, "%s\\apps-by-test.jsonl", scratch);
        DeleteFileA(file2);
        r2 = set_of(0);
        CHECK(known_write(file2, &s) && known_load(file2, &r2) && r2.n == s.n && memcmp(r2.k[awk].by, s.k[awk].by, sizeof r2.k[awk].by) == 0
              && r2.k[cmd].by[0] == claude_id, "written and read again whole, it is all there");
        free(r2.k);
        DeleteFileA(file2);
        /* the rows */
        memset(seen, 0, sizeof seen);
        sd_copy(seen[0].path, sizeof seen[0].path, s.k[claude].path); seen[0].known = claude; seen[0].tick = 3; seen[0].n = 2;
        sd_copy(seen[1].path, sizeof seen[1].path, s.k[cmd].path);    seen[1].known = cmd;    seen[1].tick = 3; seen[1].n = 1;
        sd_copy(seen[2].path, sizeof seen[2].path, s.k[awk].path);    seen[2].known = awk;    seen[2].tick = 3; seen[2].n = 1;
        s.k[awk].by[0] = known_id(&s.k[bash]); s.k[awk].by[1] = known_id(&s.k[cmd]); s.k[awk].by[2] = 0x1234;      /* bash: not running, too old to be listed */
        for (i = 0; i < s.n; i++) if (i != claude && i != cmd && i != awk) s.k[i].first = T - 20 * 86400;     /* the rest: neither running nor new */
        n = apps_rows(rows, &cut, &s, seen, 3, 3, T);
        CHECK(n == 3 && rows[0].by[0] == 0 && rows[1].by[0] == 1 && rows[1].by[1] == 0 && rows[2].by[0] == 2 && rows[2].by[1] == 0,
              "a row says which rows started it; a program that is not on the list (or not known any more) is not named");
        memset(&blk, 0, sizeof blk);
        blk.magic = SD_APPS_MAGIC; blk.size = sizeof blk; blk.n = (unsigned)n;
        memcpy(blk.app, rows, sizeof(SdApp) * (size_t)n);
        CHECK(apps_by_json(&blk, &blk.app[2], sd_icon_key, NULL, NULL, js, sizeof js) > 0 && strstr(js, ",\"y\":[\"") == js && strlen(js) == 7 + 16 + 2
              && _strtoui64(js + 7, NULL, 16) == sd_icon_key(s.k[cmd].path), "for a page: the key of the picture of the program that started it");
        CHECK(apps_by_json(&blk, &blk.app[0], sd_icon_key, NULL, NULL, js, sizeof js) == 0 && js[0] == 0, "...and nothing where none is known");
        blk.app[0].by[0] = 1; blk.app[1].by[0] = 9; blk.app[2].by[1] = 0xffff;
        CHECK(apps_sane(&blk) && blk.app[0].by[0] == 0 && blk.app[1].by[0] == 0 && blk.app[2].by[0] == 2 && blk.app[2].by[1] == 0,
              "whatever a block says, a reader gets rows that are there, and no row that started itself");
        free(s.k);
    }

    /* --- whatever is in the block, a reader gets a list within bounds --- */
    {
        static SdApps blk;
        memset(&blk, 0xff, sizeof blk);
        CHECK(!apps_sane(&blk), "a block that is not a list is not read as one");
        blk.magic = SD_APPS_MAGIC; blk.size = (unsigned int)sizeof blk;
        CHECK(apps_sane(&blk) && blk.n == SD_APPS_MAX && strlen(blk.app[0].path) == SD_APP_PATHSZ - 1 && strlen(blk.app[SD_APPS_MAX - 1].name) == SD_APP_NAMESZ - 1
              && blk.app[5].sig == SD_SIG_UNKNOWN && blk.app[5].kind == SD_APPK_OTHER && blk.app[5].org[0] == 0,
              "a block of nonsense: the count is capped, every text ends, no mark is one the page does not know, and nobody is named as signer");
    }

    /* --- this PC's own files --- */
    {
        SdTrust t;
        wchar_t sys[MAX_PATH], w[MAX_PATH], me[MAX_PATH];
        char org[SD_APP_ORGSZ], name[SD_APP_NAMESZ];
        int kind = -1, sig;
        memset(&t, 0, sizeof t);
        GetSystemDirectoryW(sys, MAX_PATH);
        swprintf(w, MAX_PATH, L"%ls\\cmd.exe", sys);
        sig = sd_file_trust(&t, w, org, sizeof org, &kind);
        CHECK(sig == SD_SIG_OK && kind == SD_APPK_WINDOWS && strstr(org, "Microsoft") != NULL,
              "cmd.exe: signed (through Windows' catalog) by Microsoft, as a part of Windows  [sig %d, kind %d, '%s']", sig, kind, org);
        sd_file_description(w, name, sizeof name);
        CHECK(name[0] != 0, "...and it says what it is  ['%s']", name);
        swprintf(w, MAX_PATH, L"%ls\\ntdll.dll", sys);
        sig = sd_file_trust(&t, w, org, sizeof org, &kind);
        CHECK(sig == SD_SIG_OK && kind == SD_APPK_WINDOWS, "ntdll.dll: the same  [sig %d, kind %d]", sig, kind);
        GetModuleFileNameW(NULL, me, MAX_PATH);
        sig = sd_file_trust(&t, me, org, sizeof org, &kind);
        CHECK(sig == SD_SIG_NONE && kind == SD_APPK_OTHER && org[0] == 0, "this test: nobody signed it, and nobody is named  [sig %d]", sig);
        {
            char txt[MAX_PATH];
            FILE* f;
            snprintf(txt, sizeof txt, "%s\\not-a-program.exe", scratch);
            f = fopen(txt, "wb");
            if (f) { fputs("just text", f); fclose(f); }
            MultiByteToWideChar(CP_ACP, 0, txt, -1, w, MAX_PATH);
            sig = sd_file_trust(&t, w, org, sizeof org, &kind);
            sd_file_description(w, name, sizeof name);
            CHECK(sig == SD_SIG_NONE && name[0] == 0, "a file that is no program: unsigned, and with no description  [sig %d]", sig);
            DeleteFileA(txt);
        }
        swprintf(w, MAX_PATH, L"%ls\\no-such-file-%lu.exe", sys, GetTickCount());
        sig = sd_file_trust(&t, w, org, sizeof org, &kind);
        CHECK(sig == SD_SIG_UNKNOWN, "a file that is not there: not known (not 'unsigned')");
        /* a copy of a part of Windows with one byte more at its end: no catalog knows it any more */
        {
            char src[MAX_PATH], dst[MAX_PATH];
            FILE* f;
            GetSystemDirectoryA(src, MAX_PATH);
            strcat(src, "\\cmd.exe");
            snprintf(dst, sizeof dst, "%s\\cmd-changed.exe", scratch);
            if (CopyFileA(src, dst, FALSE) && (f = fopen(dst, "ab")) != NULL) {
                fputc('x', f);
                fclose(f);
                MultiByteToWideChar(CP_ACP, 0, dst, -1, w, MAX_PATH);
                sig = sd_file_trust(&t, w, org, sizeof org, &kind);
                CHECK(sig == SD_SIG_NONE && kind == SD_APPK_OTHER, "a changed copy of cmd.exe is nobody's: not Microsoft's, whatever it calls itself  [sig %d, kind %d]", sig, kind);
                DeleteFileA(dst);
            } else SKIP("could not make a copy of cmd.exe in the scratch folder");
        }
        /* programs that came as packages: <scratch>\packaged.txt names one file of each of some
         * (scripts\vm-agent-tests.ps1 writes it; the folder they are in cannot be listed from here) */
        {
            char list[MAX_PATH], line[1024];
            FILE* f;
            int n = 0, ok = 0, ms = 0, store = 0, named = 0, none = 0;
            snprintf(list, sizeof list, "%s\\packaged.txt", scratch);
            f = fopen(list, "rb");
            while (f && fgets(line, sizeof line, f)) {
                size_t l = strlen(line);
                while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
                if (!l || !MultiByteToWideChar(CP_UTF8, 0, line, -1, w, MAX_PATH)) continue;
                sig = sd_file_trust(&t, w, org, sizeof org, &kind);
                if (sig == SD_SIG_UNKNOWN) continue;
                n++;
                if (sig == SD_SIG_OK) { ok++; if (kind == SD_APPK_STORE) store++; else if (kind != SD_APPK_OTHER) ms++; if (org[0] && !looks_like_id(org)) named++; }
                else none++;
                if (sig != SD_SIG_OK || kind == SD_APPK_STORE || kind == SD_APPK_OTHER)
                    printf("  note  package: sig %d kind %d [%s] %s\n", sig, kind, org, strrchr(line, '\\') ? strrchr(line, '\\') + 1 : line);
            }
            if (f) fclose(f);
            if (n == 0) SKIP("no programs in packages to ask about here");
            else {
                printf("  note  packages: %d asked, %d signed (%d Microsoft's, %d others' through the Store), %d not\n", n, ok, ms, store, none);
                CHECK(ok * 10 >= n * 9, "a program in a package is signed through its package's catalog  [%d of %d]", ok, n);
                CHECK(named == ok, "...and each has a name for who it is from, not a number  [%d of %d]", named, ok);
            }
            CHECK(looks_like_id("24803D75-212C-471A-BC57-9EF86AB91435") && !looks_like_id("Microsoft Corporation") && !looks_like_id("24803D75-212C-471A-BC57-9EF86AB9143")
                  && !looks_like_id("24803D75x212C-471A-BC57-9EF86AB91435"), "the number the Store signs under is told from a name");
        }
        {
            wchar_t root[MAX_PATH], in[MAX_PATH], pf[MAX_PATH];
            char pkg[64];
            if (!GetEnvironmentVariableW(L"ProgramW6432", pf, MAX_PATH)) GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
            swprintf(in, MAX_PATH, L"%ls\\WindowsApps\\Vendor.App_1.2.3.0_x64__abcdefgh12345\\bin\\app.exe", pf);
            CHECK(package_of(in, root, MAX_PATH, pkg, sizeof pkg) && strcmp(pkg, "Vendor.App") == 0 && wcsstr(root, L"__abcdefgh12345") && !wcsstr(root, L"\\bin"),
                  "a file in a package: which package, and where the package is");
            swprintf(in, MAX_PATH, L"%ls\\WindowsApps\\app.exe", pf);
            CHECK(!package_of(in, root, MAX_PATH, pkg, sizeof pkg), "a file beside the packages is in none");
            swprintf(in, MAX_PATH, L"%ls\\WindowsAppsX\\Vendor.App_1\\app.exe", pf);
            CHECK(!package_of(in, root, MAX_PATH, pkg, sizeof pkg) && !package_of(L"C:\\Users\\a\\WindowsApps\\Vendor.App_1\\app.exe", root, MAX_PATH, pkg, sizeof pkg),
                  "a folder of the same name somewhere else is not where packages live");
        }
        sd_trust_close(&t);
        CHECK(t.cat[0] == NULL && t.cat[1] == NULL, "the catalogs are let go");
    }

    {
        wchar_t sys[MAX_PATH];
        GetSystemDirectoryW(sys, MAX_PATH);
        CHECK(on_own_drive(sys) && !on_own_drive(L"\\\\server\\share\\a.exe") && !on_own_drive(L"\\\\?\\C:\\a.exe") && !on_own_drive(L"C:a.exe") && !on_own_drive(L""),
              "a file on this PC's own drive is opened; one in a shared folder on another computer is not");
    }

    /* --- a real look at what is running, and the block the page reads --- */
    {
        static SdApp rows[SD_APPS_MAX];
        static SdApps got;
        char me[MAX_PATH * 3];
        wchar_t wme[MAX_PATH];
        unsigned cut = 0;
        long long now = sd_unix_now(), checked = 0;
        int n, mine = -1;
        GetModuleFileNameW(NULL, wme, MAX_PATH);
        WideCharToMultiByte(CP_UTF8, 0, wme, -1, me, sizeof me, NULL, NULL);
        g_seen = (SdSeen*)calloc(SD_SEEN_MAX, sizeof(SdSeen));
        memset(&g_set, 0, sizeof g_set);
        g_set.since = now - 86400;
        CHECK(!apps_read(&got), "before the first look there is no list to read");
        apps_scan(now);
        n = apps_rows(rows, &cut, &g_set, g_seen, g_nseen, g_tick, now);
        for (i = 0; i < n; i++) if (_stricmp(rows[i].path, me) == 0) mine = i;
        CHECK(n > 0 && mine >= 0 && rows[mine].n >= 1 && rows[mine].sig == SD_SIG_NONE && rows[mine].first == now && rows[mine].started > 0 && rows[mine].started <= now,
              "a look at what is running finds this test: unsigned, running, first seen now  [%d programs]", n);
        for (i = 0, a = 0; i < n; i++) if (rows[i].sig == SD_SIG_OK && rows[i].kind == SD_APPK_WINDOWS) a++;
        CHECK(a > 0, "...and parts of Windows among the rest  [%d]", a);
        for (i = 0; i < g_nseen; i++) if (_stricmp(g_seen[i].path, me) == 0) { checked = g_seen[i].checked; g_seen[i].checked = 1; }
        b = g_set.n;
        apps_scan(now + 10);
        for (i = 0, a = 0; i < g_nseen; i++) if (_stricmp(g_seen[i].path, me) == 0) a = g_seen[i].checked == 1;
        CHECK(checked == now && a && g_set.n >= b, "at the next look a file that has not changed is not asked about again");
        apps_saw("\\??\\C:\\no\\such\\thing.exe", NULL);          /* not started: nothing is queued, nothing crashes */
        g_block = (SdApps*)sd_shared_make(SD_APPS_NAME, (unsigned)sizeof(SdApps));
        if (!g_block) SKIP("the block could not be made here");
        else {
            CHECK(!apps_read(&got), "a block nothing was written to yet is not a list");
            apps_publish(now + 10);
            CHECK(apps_read(&got) && got.n == (unsigned)apps_rows(rows, &cut, &g_set, g_seen, g_nseen, g_tick, now + 10) && got.at == now + 10
                  && got.since == now - 86400 && !(got.seq & 1), "what the monitoring side publishes is what the page side reads");
            for (i = 0, mine = -1; i < (int)got.n; i++) if (_stricmp(got.app[i].path, me) == 0) mine = i;
            CHECK(mine >= 0 && got.app[mine].n >= 1, "...this test among it");
            InterlockedIncrement(&g_block->seq);
            CHECK(!apps_read(&got), "while the list is being written a reader takes nothing");
            InterlockedIncrement(&g_block->seq);
            CHECK(apps_read(&got), "...and takes it again when the writing is done");
        }
        /* --- which started which, for real: this test starts a program and looks --- */
        {
            wchar_t cmdline[MAX_PATH + 40], sysdir[MAX_PATH];
            char ping[MAX_PATH * 3], nt_me[MAX_PATH * 3 + 8], nt_who[MAX_PATH * 3 + 8], who[MAX_PATH * 3];
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            int kme = -1, kping = -1, kwho = -1, rme = -1, rping = -1;
            GetSystemDirectoryW(sysdir, MAX_PATH);
            _snwprintf(cmdline, sizeof cmdline / sizeof cmdline[0], L"\"%ls\\ping.exe\" -n 8 127.0.0.1", sysdir);
            WideCharToMultiByte(CP_UTF8, 0, sysdir, -1, ping, sizeof ping, NULL, NULL);
            sd_copy(who, sizeof who, ping);
            strcat(ping, "\\ping.exe");
            strcat(who, "\\whoami.exe");
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
            if (!CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) SKIP("no program could be started here");
            else {
                Sleep(300);
                apps_scan(now + 20);
                for (i = 0; i < g_set.n; i++) {
                    if (_stricmp(g_set.k[i].path, me) == 0) kme = i;
                    if (_stricmp(g_set.k[i].path, ping) == 0) kping = i;
                }
                CHECK(kme >= 0 && kping >= 0 && g_set.k[kping].by[0] == known_id(&g_set.k[kme]) && g_set.k[kme].by[0] != known_id(&g_set.k[kping]),
                      "a program this test started is on record as started by it (and not the other way round)");
                n = apps_rows(rows, &cut, &g_set, g_seen, g_nseen, g_tick, now + 20);
                for (i = 0; i < n; i++) {
                    if (_stricmp(rows[i].path, me) == 0) rme = i;
                    if (_stricmp(rows[i].path, ping) == 0) rping = i;
                }
                CHECK(rme >= 0 && rping >= 0 && rows[rping].by[0] == (unsigned short)(rme + 1), "...and its row names this test's row");
                for (i = 0, a = 0; i < n; i++) {
                    int j;
                    for (j = 0; j < SD_APP_BY; j++) {
                        const char* f;
                        if (!rows[i].by[j]) continue;
                        f = file_of(rows[rows[i].by[j] - 1].path);
                        if (_stricmp(f, "explorer.exe") == 0 || _stricmp(f, "services.exe") == 0 || _stricmp(f, "svchost.exe") == 0 || rows[i].by[j] == i + 1) a++;
                    }
                }
                CHECK(a == 0, "nothing on this PC is said to be started by the desktop or the services of Windows, or by itself");
                TerminateProcess(pi.hProcess, 0);
                CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            }
            /* one that ends at once is known from the sensor's word: the two names it gives */
            g_q = (SdStarted*)calloc(SD_APPS_QUEUE, sizeof(SdStarted));
            InitializeCriticalSection(&g_q_cs);
            InterlockedExchange(&g_apps_started, 1);
            snprintf(nt_me, sizeof nt_me, "\\??\\%s", me);
            snprintf(nt_who, sizeof nt_who, "\\??\\%s", who);
            apps_saw(nt_who, nt_me);
            apps_saw(nt_who, nt_me);
            apps_saw(nt_who, "");
            apps_saw(nt_who, NULL);
            CHECK(g_q_n == 2, "the same start told twice is queued once  [%d]", g_q_n);
            apps_drain(now + 21);
            for (i = 0, kme = -1; i < g_set.n; i++) {
                if (_stricmp(g_set.k[i].path, me) == 0) kme = i;
                if (_stricmp(g_set.k[i].path, who) == 0) kwho = i;
            }
            CHECK(g_q_n == 0 && kme >= 0 && kwho >= 0 && g_set.k[kwho].by[0] == known_id(&g_set.k[kme]) && g_set.k[kwho].by[1] == 0,
                  "a start the sensor told of: the program and what started it are on record, though it is not running");
            InterlockedExchange(&g_apps_started, 0);
        }
    }
    return FINISH("apps_test");
}
