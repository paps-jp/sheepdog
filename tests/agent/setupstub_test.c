/* The one-file installer (src/setupstub.c) without its main: the registration code in the
 * file name, the checks on the package inside, unpacking into a scratch folder and removing
 * it. Not elevated; starts nothing and installs nothing.
 *   setupstub_test <scratch dir> */
#define SD_STUB_TEST
#include "../../src/setupstub.c"
#include "t.h"

static BYTE g_buf[4096];
static DWORD g_len;
static void pk_begin(DWORD count) { memcpy(g_buf, STUB_MAGIC, 8); memcpy(g_buf + 8, &count, 4); g_len = 12; }
static void pk_add(const char* path, const char* data) {
    WORD pl = (WORD)strlen(path); DWORD dl = (DWORD)strlen(data);
    memcpy(g_buf + g_len, &pl, 2); g_len += 2;
    memcpy(g_buf + g_len, path, pl); g_len += pl;
    memcpy(g_buf + g_len, &dl, 4); g_len += 4;
    memcpy(g_buf + g_len, data, dl); g_len += dl;
}
static int file_is(const wchar_t* dir, const wchar_t* rel, const char* want) {
    wchar_t p[MAX_PATH]; char got[200]; DWORD n = 0; HANDLE h;
    _snwprintf(p, MAX_PATH, L"%s\\%s", dir, rel);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, got, sizeof got - 1, &n, NULL); CloseHandle(h);
    got[n] = 0;
    return strcmp(got, want) == 0;
}

int wmain(int argc, wchar_t** argv) {
    static const struct { const wchar_t* name; const char* want; } NAMES[] = {
        { L"C:\\Users\\a\\Downloads\\sheepdog-setup-1.0.0-ABCDEFGHJKMNPQRSTUVWXYZ234.exe", "ABCDEFGHJKMNPQRSTUVWXYZ234" },
        { L"sheepdog-setup-1.0.0-ABCDEFGHJKMNPQRSTUVWXYZ234 (1).exe", "ABCDEFGHJKMNPQRSTUVWXYZ234" },      /* Edge, Chrome */
        { L"sheepdog-setup-1.0.0-ABCDEFGHJKMNPQRSTUVWXYZ234(2).exe", "ABCDEFGHJKMNPQRSTUVWXYZ234" },       /* Firefox */
        { L"sheepdog-setup-1.10.3-abcdefghjkmnpqrstuvwxyz234.EXE", "ABCDEFGHJKMNPQRSTUVWXYZ234" },         /* retyped in lower case */
        { L"D:\\some folder.v2\\sheepdog-setup-1.0.0-ABCDEFGHJKMNPQRSTUVWXYZ234 - コピー.exe", "ABCDEFGHJKMNPQRSTUVWXYZ234" },
        { L"ABCDEFGHJKMNPQRSTUVWXYZ234", "ABCDEFGHJKMNPQRSTUVWXYZ234" },                                    /* no extension at all */
        { L"sheepdog-setup-1.0.0.exe", NULL },                                                             /* the plain download */
        { L"sheepdog-setup-1.0.0-ABCDEFGHJKMNPQRSTUVWXYZ23.exe", NULL },                                   /* 25: too short */
        { L"sheepdog-setup-1.0.0-ABCDEFGHJKMNPQRSTUVWXYZ2345.exe", NULL },                                 /* 27: too long */
        { L"sheepdog-setup-1.0.0-ABCDEFGHJKMNPQRSTUVWXYZ2O1.exe", NULL },                                  /* O and 1 are not in the alphabet */
        { L"sheepdog-setup-1.0.0-ABCDEFGHJKMNP-QRSTUVWXYZ234.exe", NULL },                                 /* broken in two */
        { L"C:\\ABCDEFGHJKMNPQRSTUVWXYZ234\\sheepdog-setup-1.0.0.exe", NULL },                             /* a folder's name is not the file's */
        { L"setup.exe", NULL }, { L"", NULL } };
    static const struct { const char* path; int ok; } PATHS[] = {
        { "sheepdog.exe", 1 }, { "rules/sheepdog.rules", 1 }, { "driver/sheepdog-sensor.sys", 1 }, { "a/b/c_d-1.txt", 1 },
        { "", 0 }, { "/x", 0 }, { "x/", 0 }, { "a//b", 0 }, { "../x", 0 }, { "a/../x", 0 }, { "a/./x", 0 }, { ".hidden", 0 },
        { "a\\b", 0 }, { "C:x", 0 }, { "a b", 0 }, { "x.", 0 }, { "a/x.", 0 }, { "con:", 0 }, { "x%2e", 0 }, { "a/..", 0 } };
    StubEntry e[STUB_MAX_FILES];
    wchar_t dir[MAX_PATH], sub[MAX_PATH];
    char code[40], tiny[20];
    int i, n;
    DWORD keep;
    if (argc < 2) { printf("usage: setupstub_test <scratch dir>\n"); return 2; }
    printf("setupstub_test\n");

    for (i = 0; i < (int)(sizeof NAMES / sizeof NAMES[0]); i++) {
        int r = stub_code_from_name(NAMES[i].name, code, sizeof code);
        if (NAMES[i].want) CHECK(r == 1 && strcmp(code, NAMES[i].want) == 0, "file name #%d carries the code", i);
        else CHECK(r == 0 && code[0] == 0, "file name #%d carries no code", i);
    }
    CHECK(stub_code_from_name(NAMES[0].name, tiny, sizeof tiny) == 0 && tiny[0] == 0, "a code that does not fit the buffer is refused, not cut");

    for (i = 0; i < (int)(sizeof PATHS / sizeof PATHS[0]); i++)
        CHECK(stub_path_ok(PATHS[i].path, (int)strlen(PATHS[i].path)) == PATHS[i].ok, "path [%s] is %s", PATHS[i].path, PATHS[i].ok ? "accepted" : "refused");

    CHECK(stub_arg_ok(L"https://console.example.org:8443/a_b~c", 256) && stub_arg_ok(L"ABCD-EFGH-JKMN", 256), "an address and a code may be handed on to the installer");
    CHECK(!stub_arg_ok(L"", 256) && !stub_arg_ok(NULL, 256) && !stub_arg_ok(L"a b", 256) && !stub_arg_ok(L"a\"b", 256)
          && !stub_arg_ok(L"a\\b", 256) && !stub_arg_ok(L"x&calc", 256) && !stub_arg_ok(L"%TEMP%", 256) && !stub_arg_ok(L"abcdef", 5),
          "a value with a space, a quote, a backslash, a shell sign, or too long is not");

    /* a well-formed package */
    pk_begin(3); pk_add("sheepdogw.exe", "MZw"); pk_add("rules/sheepdog.rules", "[rule]\n"); pk_add("driver/x.sys", "");
    n = stub_parse(g_buf, g_len, e, STUB_MAX_FILES);
    CHECK(n == 3 && e[1].pathlen == 20 && e[1].size == 7 && e[2].size == 0, "a well-formed package is read (3 files, one of them empty)");
    CHECK(stub_has(e, n, "RULES/sheepdog.rules") && !stub_has(e, n, "rules") && !stub_has(e, n, "enroll.txt"), "files are found by name, whatever the case");
    keep = g_len;

    /* damaged or hostile packages: refused as a whole, before anything is written */
    CHECK(stub_parse(g_buf, keep - 1, e, STUB_MAX_FILES) == -1, "a package cut short is refused");
    g_buf[g_len++] = 'x';
    CHECK(stub_parse(g_buf, g_len, e, STUB_MAX_FILES) == -1, "bytes after the last file are refused");
    CHECK(stub_parse(g_buf, 11, e, STUB_MAX_FILES) == -1 && stub_parse(NULL, 0, e, STUB_MAX_FILES) == -1, "an empty or missing package is refused");
    g_buf[0] = 'X';
    CHECK(stub_parse(g_buf, keep, e, STUB_MAX_FILES) == -1, "a package with another signature word is refused");
    pk_begin(0);
    CHECK(stub_parse(g_buf, g_len, e, STUB_MAX_FILES) == -1, "a package with no files is refused");
    pk_begin(2); pk_add("a.txt", "1"); pk_add("../b.txt", "2");
    CHECK(stub_parse(g_buf, g_len, e, STUB_MAX_FILES) == -1, "a package with a path that climbs out is refused");
    pk_begin(2); pk_add("a.txt", "1"); pk_add("A.TXT", "2");
    CHECK(stub_parse(g_buf, g_len, e, STUB_MAX_FILES) == -1, "the same name twice is refused");
    pk_begin(3); pk_add("a.txt", "1"); pk_add("b.txt", "2");
    CHECK(stub_parse(g_buf, g_len, e, STUB_MAX_FILES) == -1, "a count larger than the files present is refused");
    pk_begin(2); pk_add("a.txt", "1"); pk_add("b.txt", "2");
    CHECK(stub_parse(g_buf, g_len, e, 1) == -1, "more files than the program allows is refused");
    pk_begin(1); pk_add("a.txt", "12345");
    { DWORD huge = 0xFFFFFFF0u; memcpy(g_buf + 12 + 2 + 5, &huge, 4); }
    CHECK(stub_parse(g_buf, g_len, e, STUB_MAX_FILES) == -1, "a file size that runs past the end is refused (no overflow)");

    /* unpack and remove */
    _snwprintf(dir, MAX_PATH, L"%s\\stub unpack (x)", argv[1]);
    stub_remove_tree(dir);
    CHECK(CreateDirectoryW(dir, NULL), "the scratch folder is new");
    pk_begin(4); pk_add("sheepdogw.exe", "MZw"); pk_add("rules/sheepdog.rules", "[rule]\n"); pk_add("driver/a.inf", "inf"); pk_add("driver/b.sys", "");
    n = stub_parse(g_buf, g_len, e, STUB_MAX_FILES);
    CHECK(n == 4 && stub_unpack(e, n, dir) == 1, "the package is unpacked");
    CHECK(file_is(dir, L"sheepdogw.exe", "MZw") && file_is(dir, L"rules\\sheepdog.rules", "[rule]\n")
          && file_is(dir, L"driver\\a.inf", "inf") && file_is(dir, L"driver\\b.sys", ""), "every file has its content, in its folder");
    CHECK(stub_unpack(e, n, dir) == 0 && file_is(dir, L"sheepdogw.exe", "MZw"), "a file that is already there is never written over");
    _snwprintf(sub, MAX_PATH, L"%s\\driver\\a.inf", dir);
    SetFileAttributesW(sub, FILE_ATTRIBUTE_READONLY);
    stub_remove_tree(dir);
    CHECK(GetFileAttributesW(dir) == INVALID_FILE_ATTRIBUTES, "the working folder is removed with everything in it (a read-only file too)");
    return FINISH("setupstub_test");
}
