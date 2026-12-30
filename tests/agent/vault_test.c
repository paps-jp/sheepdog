/* Files put away (src/vault.c): which files are taken and which are refused, that a file put
 * away is gone from its place and cannot run where it is kept, that it comes back as it was,
 * and that neither way goes through a link.
 * Usage: vault_test <scratch folder>. It writes only into <scratch folder>\vault-test, stops
 * only a copy of itself that it started there, and reads (never changes) two files of Windows.
 * Run it in the test VM, not on a PC in use. */
#define SD_VAULT_MAX_FILE (4ull * 1024 * 1024)
#define SD_VAULT_MAX_ALL  (6ull * 1024 * 1024)
#include "../../src/vault.c"
#include "t.h"

static char g_root[MAX_PATH];
static unsigned long g_stopped_pid;
static void on_stop(unsigned long pid) { g_stopped_pid = pid; }

static const char* at(const char* rel) {
    static char p[8][MAX_PATH];
    static int i;
    char* out = p[i++ & 7];
    snprintf(out, MAX_PATH, "%s\\%s", g_root, rel);
    return out;
}
static int exists(const char* path) { return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES; }
static int write_file(const char* path, const void* data, size_t n) {
    FILE* f = fopen(path, "wb");
    if (!f) return 0;
    fwrite(data, 1, n, f);
    return fclose(f) == 0;
}
static int write_big(const char* path, size_t n) {
    FILE* f = fopen(path, "wb");
    static char block[65536];
    size_t done;
    if (!f) return 0;
    memset(block, 'Z', sizeof block);
    block[0] = 'M';
    fwrite(block, 1, sizeof block, f);
    block[0] = 'Z';
    for (done = sizeof block; done < n; done += sizeof block) fwrite(block, 1, sizeof block, f);
    return fclose(f) == 0;
}
static int same_as(const char* path, const void* data, size_t n) {
    char buf[4096];
    FILE* f = fopen(path, "rb");
    size_t got;
    if (!f) return 0;
    got = fread(buf, 1, sizeof buf, f);
    fclose(f);
    return got == n && memcmp(buf, data, n) == 0;
}
static int vault_has(const char* id, const char* ext) {
    wchar_t p[MAX_PATH];
    wchar_t wext[8];
    MultiByteToWideChar(CP_UTF8, 0, ext, -1, wext, 8);
    vault_file(id, wext, p);
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}
static int vault_count(void) {
    wchar_t find[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;
    _snwprintf(find, MAX_PATH, L"%ls\\*", g_vdir);
    h = FindFirstFileW(find, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) n++; while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}
static int junction(const char* link, const char* target) {
    char cmd[MAX_PATH * 2 + 64];
    snprintf(cmd, sizeof cmd, "cmd /c mklink /J \"%s\" \"%s\" >nul 2>&1", link, target);
    return system(cmd) == 0;
}
static int starts(const char* s, const char* with) { return strncmp(s, with, strlen(with)) == 0; }

int main(int argc, char** argv) {
    const char* scratch = argc > 1 ? argv[1] : ".";
    char why[200], id[17], id2[17], me[MAX_PATH], win[MAX_PATH], path[MAX_PATH], cmd[MAX_PATH + 32];
    wchar_t w[SD_VAULT_PATH], wdir[MAX_PATH];
    const char* p;
    const char* q;
    FILETIME before, after;
    HANDLE h;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;

    if (argc > 1 && strcmp(argv[1], "--sleep") == 0) { Sleep(120000); return 0; }

    printf("vault_test\n");
    snprintf(g_root, sizeof g_root, "%s\\vault-test", scratch);
    CreateDirectoryA(g_root, NULL);
    CreateDirectoryA(at("files"), NULL);
    CreateDirectoryA(at("files\\sub"), NULL);
    CreateDirectoryA(at("files\\swap"), NULL);
    CreateDirectoryA(at("elsewhere"), NULL);
    GetWindowsDirectoryA(win, sizeof win);

    /* ---- nothing works without a place to keep files ---- */
    CHECK(vault_put(at("files\\a.ps1"), id, why, sizeof why) != 0 && starts(why, "vault: no place"), "without a vault nothing is put away");
    MultiByteToWideChar(CP_UTF8, 0, at("vault"), -1, wdir, MAX_PATH);
    CHECK(vault_begin(wdir) == 1, "the vault is a folder of its own");

    /* ---- the place that is named ---- */
    CHECK(named_path("C:\\a\\..\\b\\x.exe", w, SD_VAULT_PATH) && wcscmp(w, L"C:\\b\\x.exe") == 0, "a place is made whole before it is used");
    CHECK(named_path("\\??\\C:\\x\\a.exe", w, SD_VAULT_PATH) && wcscmp(w, L"C:\\x\\a.exe") == 0, "the kernel's way of naming a place is understood");
    CHECK(!named_path("\\\\server\\share\\x.exe", w, SD_VAULT_PATH), "a place on another computer is not taken");
    CHECK(!named_path("x.exe", w, SD_VAULT_PATH) && !named_path("", w, SD_VAULT_PATH), "a name without its place is not taken");
    CHECK(id_ok("0123456789abcdef") && !id_ok("..\\..\\x") && !id_ok("0123") && !id_ok("0123456789ABCDEF") && !id_ok(""), "a name in the vault is 8 to 32 hex digits, nothing else");

    /* ---- what is refused ---- */
    CHECK(vault_put(at("files\\not-there.exe"), id, why, sizeof why) != 0 && strcmp(why, "vault: no such file") == 0 && !id[0], "a file that is not there: said so");
    CHECK(vault_put(at("files\\sub"), id, why, sizeof why) != 0 && strcmp(why, "vault: a folder, not a file") == 0 && exists(at("files\\sub")), "a folder is not taken");
    write_file(at("files\\letter.docx"), "Dear all,", 9);
    CHECK(vault_put(at("files\\letter.docx"), id, why, sizeof why) != 0 && strcmp(why, "vault: not a file that runs") == 0 && same_as(at("files\\letter.docx"), "Dear all,", 9),
          "a document is not taken, whatever the server asks");
    snprintf(path, sizeof path, "%s\\System32\\whoami.exe", win);
    CHECK(vault_put(path, id, why, sizeof why) != 0 && strcmp(why, "vault: part of Windows") == 0 && exists(path), "a file in the Windows folder is not taken");
    if (CopyFileA(path, at("files\\copy-of-whoami.exe"), FALSE)) {
        CHECK(vault_put(at("files\\copy-of-whoami.exe"), id, why, sizeof why) != 0 && strcmp(why, "vault: part of Windows") == 0 && exists(at("files\\copy-of-whoami.exe")),
              "a copy of a Windows program somewhere else is still Windows' own, and not taken");
    } else SKIP("no whoami.exe to copy");
    {
        char own[MAX_PATH];
        wchar_t wown[MAX_PATH];
        const char* no;
        sd_install_dir(own, sizeof own);
        strcat(own, "\\sheepdog.exe");
        MultiByteToWideChar(CP_UTF8, 0, own, -1, wown, MAX_PATH);
        no = protected_file(wown);
        CHECK(no && strcmp(no, "vault: part of sheepdog") == 0, "sheepdog's own files are not taken");
        _snwprintf(wown, MAX_PATH, L"%ls\\0123456789abcdef.bin", g_vdir);
        no = protected_file(wown);
        CHECK(no && strcmp(no, "vault: part of sheepdog") == 0, "...nor what is in the vault");
    }
    write_file(at("files\\real.ps1"), "abc", 3);
    if (junction(at("jn"), at("files"))) {
        CHECK(vault_put(at("jn\\real.ps1"), id, why, sizeof why) != 0 && strcmp(why, "vault: a link, not a file") == 0 && same_as(at("files\\real.ps1"), "abc", 3),
              "a file reached through a link is not taken (the file itself stays)");
    } else SKIP("no junction could be made");
    CHECK(vault_count() == 0, "nothing is in the vault after all those");

    /* ---- put away, and back ---- */
    h = CreateFileA(at("files\\real.ps1"), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    GetFileTime(h, NULL, NULL, &before);
    CloseHandle(h);
    CHECK(vault_put(at("files\\real.ps1"), id, why, sizeof why) == 0, "a script is put away (%s)", why);
    snprintf(path, sizeof path, "vault: put %s ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad 3 stopped=0", id);
    CHECK(strcmp(why, path) == 0 && id_ok(id), "the answer names it, with its SHA-256 and size, and not its place");
    CHECK(!exists(at("files\\real.ps1")), "it is gone from its place");
    CHECK(vault_has(id, ".bin") && vault_has(id, ".txt") && !vault_has(id, ".tmp") && vault_count() == 2, "it is in the vault, with a note of where it was");
    {
        wchar_t bin[MAX_PATH];
        char raw[8] = { 0 };
        FILE* f;
        vault_file(id, L".bin", bin);
        f = _wfopen(bin, L"rb");
        if (f) { fread(raw, 1, 3, f); fclose(f); }
        CHECK(raw[0] == ('a' ^ SD_VAULT_KEY) && raw[1] == ('b' ^ SD_VAULT_KEY) && raw[2] == ('c' ^ SD_VAULT_KEY), "what is kept is not the file as it was (it cannot run there)");
    }
    write_file(at("files\\real.ps1"), "new", 3);
    CHECK(vault_back(id, why, sizeof why) != 0 && strcmp(why, "vault: something is at its place") == 0 && same_as(at("files\\real.ps1"), "new", 3) && vault_has(id, ".bin"),
          "it is not put back over another file that is there now");
    DeleteFileA(at("files\\real.ps1"));
    CHECK(vault_back(id, why, sizeof why) == 0 && starts(why, "vault: back "), "it is put back (%s)", why);
    CHECK(same_as(at("files\\real.ps1"), "abc", 3), "...as it was");
    h = CreateFileA(at("files\\real.ps1"), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    GetFileTime(h, NULL, NULL, &after);
    CloseHandle(h);
    CHECK(CompareFileTime(&before, &after) == 0, "...with the time it had");
    CHECK(vault_count() == 0, "...and out of the vault");
    CHECK(vault_back(id, why, sizeof why) != 0 && strcmp(why, "vault: not in the vault") == 0, "a second time there is nothing to put back");
    CHECK(vault_back("..\\..\\files\\real", why, sizeof why) != 0 && vault_drop("..\\x", why, sizeof why) != 0, "a name that is not one of the vault's is refused");

    /* ---- a program by what is in it, whatever it is called; a read-only file ---- */
    write_file(at("files\\tool"), "MZ\x90\x00plain", 9);
    SetFileAttributesA(at("files\\tool"), FILE_ATTRIBUTE_READONLY);
    CHECK(vault_put(at("files\\tool"), id, why, sizeof why) == 0 && !exists(at("files\\tool")), "a program without an ending, marked read-only, is put away (%s)", why);
    CHECK(vault_drop(id, why, sizeof why) == 0 && starts(why, "vault: dropped ") && vault_count() == 0 && !exists(at("files\\tool")), "deleted for good: gone from the vault, and not back");
    CHECK(vault_drop(id, why, sizeof why) != 0 && strcmp(why, "vault: not in the vault") == 0, "...once");

    /* ---- the folder it was in ---- */
    write_file(at("files\\sub\\in-sub.bat"), "echo", 4);
    CHECK(vault_put(at("files\\sub\\in-sub.bat"), id, why, sizeof why) == 0, "a file in a folder is put away");
    RemoveDirectoryA(at("files\\sub"));
    CHECK(vault_back(id, why, sizeof why) != 0 && starts(why, "vault: its folder is gone") && vault_has(id, ".bin"), "its folder gone: it stays in the vault (%s)", why);
    CreateDirectoryA(at("files\\sub"), NULL);
    CHECK(vault_back(id, why, sizeof why) == 0 && same_as(at("files\\sub\\in-sub.bat"), "echo", 4), "the folder there again: it is put back");

    write_file(at("files\\swap\\x.cmd"), "rem", 3);
    CHECK(vault_put(at("files\\swap\\x.cmd"), id, why, sizeof why) == 0, "another file is put away");
    RemoveDirectoryA(at("files\\swap"));
    if (junction(at("files\\swap"), at("elsewhere"))) {
        CHECK(vault_back(id, why, sizeof why) != 0 && strcmp(why, "vault: its folder is a link now") == 0, "its folder swapped for a link: it is not put back (%s)", why);
        CHECK(!exists(at("elsewhere\\x.cmd")) && vault_has(id, ".bin"), "...nothing was written where the link points, and it stays in the vault");
        RemoveDirectoryA(at("files\\swap"));
    } else SKIP("no junction could be made");
    CreateDirectoryA(at("files\\swap"), NULL);

    /* ---- what is kept, damaged ---- */
    {
        wchar_t bin[MAX_PATH];
        FILE* f;
        vault_file(id, L".bin", bin);
        f = _wfopen(bin, L"r+b");
        if (f) { fputc('!', f); fclose(f); }
        CHECK(vault_back(id, why, sizeof why) != 0 && strcmp(why, "vault: what was kept is damaged") == 0 && !exists(at("files\\swap\\x.cmd")),
              "what is kept no longer being what was put away: nothing is put back");
        vault_drop(id, why, sizeof why);
    }

    /* ---- a program that is running ---- */
    GetModuleFileNameA(NULL, me, sizeof me);
    p = at("files\\sleeper.exe");
    if (CopyFileA(me, p, FALSE)) {
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        snprintf(cmd, sizeof cmd, "\"%s\" --sleep", p);
        if (CreateProcessA(p, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            Sleep(500);
            g_vault_stop_hook = on_stop;
            CHECK(vault_put(p, id, why, sizeof why) == 0 && strstr(why, " stopped=1") != NULL, "a program that is running is stopped and put away (%s)", why);
            CHECK(g_stopped_pid == pi.dwProcessId && WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0, "...the one started from that file, and no other");
            CHECK(!exists(p), "...and its file is gone from its place");
            CHECK(vault_back(id, why, sizeof why) == 0 && exists(p), "put back, the file is there again (nothing starts it)");
            g_vault_stop_hook = NULL;
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else SKIP("the copy could not be started (err %lu)", GetLastError());
    } else SKIP("no copy of this test could be made");

    /* ---- room ---- */
    write_big(at("files\\big.exe"), 5u * 1024 * 1024);
    CHECK(vault_put(at("files\\big.exe"), id, why, sizeof why) != 0 && starts(why, "vault: too large") && exists(at("files\\big.exe")), "a file larger than is taken stays (%s)", why);
    write_big(at("files\\m1.exe"), 3500u * 1024);
    write_big(at("files\\m2.exe"), 3500u * 1024);
    CHECK(vault_count() == 0 && vault_put(at("files\\m1.exe"), id, why, sizeof why) == 0, "a first large file fits");
    CHECK(vault_put(at("files\\m2.exe"), id2, why, sizeof why) != 0 && strcmp(why, "vault: no room") == 0 && exists(at("files\\m2.exe")), "a second would be more than the vault holds: it stays");
    vault_drop(id, why, sizeof why);

    /* ---- the server's words ---- */
    q = at("files\\by-word.js");
    write_file(q, "var a", 5);
    snprintf(cmd, sizeof cmd, "put %s", q);
    CHECK(vault_command(cmd, why, sizeof why) == 0 && starts(why, "vault: put ") && !exists(q), "\"put <place>\" puts away");
    memcpy(id, why + 11, 16);
    id[16] = 0;
    snprintf(cmd, sizeof cmd, "back %s", id);
    CHECK(vault_command(cmd, why, sizeof why) == 0 && same_as(q, "var a", 5), "\"back <id>\" puts back");
    snprintf(cmd, sizeof cmd, "put %s", q);
    vault_command(cmd, why, sizeof why);
    memcpy(id, why + 11, 16);
    snprintf(cmd, sizeof cmd, "drop %s", id);
    CHECK(vault_command(cmd, why, sizeof why) == 0 && !exists(q) && vault_count() == 0, "\"drop <id>\" deletes for good");
    CHECK(vault_command("erase everything", why, sizeof why) != 0 && strcmp(why, "vault: bad request") == 0
          && vault_command("put", why, sizeof why) != 0 && vault_command("", why, sizeof why) != 0, "other words do nothing");

    return FINISH("vault_test");
}
