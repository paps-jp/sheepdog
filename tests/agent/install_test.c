/* The file handling of the installer (src/install.c) in a scratch folder:
 * replacing a file that is in use, closing data\, and removing a folder that
 * something still runs from. Not elevated; touches no service, no driver, no
 * HKLM, and never calls install_all / uninstall_all.
 *   install_test <scratch dir> <sheepdog.exe> <sheepdogw.exe> */
#include "../../src/install.c"
#include "t.h"

static void put(const char* dir, const char* rel, const char* from) {
    char p[MAX_PATH];
    snprintf(p, sizeof p, "%s\\%s", dir, rel);
    if (from) CopyFileA(from, p, FALSE);
    else { FILE* f = fopen(p, "wb"); if (f) { fputs("x\n", f); fclose(f); } }
}
static long fsize(const char* dir, const char* rel) {
    char p[MAX_PATH]; FILE* f; long n;
    snprintf(p, sizeof p, "%s\\%s", dir, rel);
    f = fopen(p, "rb"); if (!f) return -1;
    fseek(f, 0, SEEK_END); n = ftell(f); fclose(f);
    return n;
}
static int count_matching(const char* dir, const char* pat_tail, char* first, int firstsz) {
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h; int n = 0;
    snprintf(pat, sizeof pat, "%s\\%s", dir, pat_tail);
    if (first) first[0] = 0;
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (first && !n) snprintf(first, firstsz, "%s", fd.cFileName);
        n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}
/* test only: data\ is made for SYSTEM and Administrators. This test is usually
 * neither, so as the folder's owner it opens the ACL again to look and to clean up. */
static void open_data(const char* dst) {
    char p[MAX_PATH]; PSECURITY_DESCRIPTOR sd = NULL; PACL dacl = NULL; BOOL present = FALSE, def = FALSE;
    snprintf(p, sizeof p, "%s\\data", dst);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;OICI;FA;;;WD)", SDDL_REVISION_1, &sd, NULL)) return;
    GetSecurityDescriptorDacl(sd, &present, &dacl, &def);
    SetNamedSecurityInfoA(p, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL);
    LocalFree(sd);
}

int main(int argc, char** argv) {
    static const struct { const char* url; int safe; } URLS[] = {
        { "https://sheepdog.example", 1 }, { "HTTPS://Console.Example.org/", 1 }, { "https://", 0 },
        { "http://127.0.0.1:8099", 1 }, { "http://localhost", 1 }, { "http://localhost/x", 1 },
        { "http://127.0.0.1.evil.example", 0 }, { "http://localhost.evil.example:8099", 0 },
        { "http://10.0.0.5:8099", 0 }, { "ftp://x", 0 }, { "", 0 },
        /* what stands before an @ is a user name: these name another host */
        { "http://127.0.0.1:80@evil.example/", 0 }, { "http://localhost:8099@evil.example", 0 }, { "http://localhost@evil.example", 0 },
        { "http://127.0.0.1:8099/a@b", 1 } };
    char src[MAX_PATH], dst[MAX_PATH], sub[MAX_PATH], cmd[MAX_PATH * 2], ping[MAX_PATH], dir[MAX_PATH], name[MAX_PATH];
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    int i, admin = test_is_elevated();
    FILE* f;
    if (argc < 4) { printf("usage: install_test <scratch dir> <sheepdog.exe> <sheepdogw.exe>\n"); return 2; }
    printf("install_test (%s)\n", admin ? "elevated" : "not elevated");

    for (i = 0; i < (int)(sizeof URLS / sizeof URLS[0]); i++)
        CHECK(server_is_safe(URLS[i].url) == URLS[i].safe, "server address %s: [%s]", URLS[i].safe ? "accepted" : "refused", URLS[i].url);
    g_allow_http = 1;
    CHECK(server_is_safe("http://10.0.0.5:8099") == 1, "--allow-http accepts a plain http address");
    g_allow_http = 0;
    CHECK(sd_install_dir(dir, sizeof dir) && strlen(dir) > 9 && _stricmp(dir + strlen(dir) - 9, "\\sheepdog") == 0,
          "the install folder comes from the system (%s)", dir);
    CHECK(service_pending_delete("no-such-service-xyz") == 0, "a service that does not exist is not 'waiting for a restart'");

    /* what a package says beside the exe: the console's address (server.txt) and, in a package
     * from a personal setup link, that person's registration code (enroll.txt) */
    {
        static const struct { const char* text; const char* want; } CODES[] = {
            { "ABCDEFGHJKMNPQRSTUVWXYZ234\r\n", "ABCDEFGHJKMNPQRSTUVWXYZ234" },      /* as the console writes it */
            { "\xEF\xBB\xBF  abcd-EFGH_2345 \t\r\nsecond line\r\n", "abcd-EFGH_2345" },   /* BOM, blanks, more lines */
            { "ABCD-EFGH-JKMN", "ABCD-EFGH-JKMN" },                                    /* no line end */
            { "", NULL }, { "\r\n", NULL }, { "short", NULL },                         /* empty, too short */
            { "ABCD EFGH JKMN\r\n", NULL }, { "ABCDEFGH\"},\"x\":\"1\r\n", NULL },      /* anything that is not a code */
            { "ABCDEFGH%0d%0aX\r\n", NULL }, { "https://evil.example/abcdefgh\r\n", NULL },
            { "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", NULL } };
        char pk[MAX_PATH], got[130], tiny[10];
        snprintf(pk, sizeof pk, "%s\\pkg text", argv[1]);
        CreateDirectoryA(pk, NULL);
        CHECK(package_code_in(pk, got, sizeof got) == 0 && got[0] == 0, "a package without enroll.txt brings no code");
        for (i = 0; i < (int)(sizeof CODES / sizeof CODES[0]); i++) {
            int r;
            snprintf(sub, sizeof sub, "%s\\enroll.txt", pk);
            f = fopen(sub, "wb"); if (f) { fputs(CODES[i].text, f); fclose(f); }
            r = package_code_in(pk, got, sizeof got);
            if (CODES[i].want) CHECK(r == 1 && strcmp(got, CODES[i].want) == 0, "enroll.txt #%d: the code is read as [%s]", i, CODES[i].want);
            else CHECK(r == 0 && got[0] == 0, "enroll.txt #%d: refused (not shaped like a code)", i);
        }
        f = fopen(sub, "wb"); if (f) { fputs("ABCDEFGHJKMNPQRSTUVWXYZ234\r\n", f); fclose(f); }
        CHECK(package_code_in(pk, tiny, sizeof tiny) == 0 && tiny[0] == 0, "a code that does not fit the buffer is refused, not cut");
        DeleteFileA(sub);
        snprintf(sub, sizeof sub, "%s\\server.txt", pk);
        f = fopen(sub, "wb"); if (f) { fputs("\xEF\xBB\xBFhttps://console.example.org \r\n", f); fclose(f); }
        CHECK(package_server_in(pk, name, sizeof name) == 1 && strcmp(name, "https://console.example.org") == 0, "server.txt: the address is read (%s)", name);
        f = fopen(sub, "wb"); if (f) { fputs("console.example.org\r\n", f); fclose(f); }
        CHECK(package_server_in(pk, name, sizeof name) == 0 && name[0] == 0, "server.txt without http(s):// is not an address");
        DeleteFileA(sub);
        RemoveDirectoryA(pk);
    }

    /* does the installed copy say that the server refuses this PC's registration? (setup then
     * asks for a new code instead of keeping what is saved) */
    {
        static const struct { const char* text; int refused; } ST[] = {
            { "{\"sensor\":\"kernel\",\"auth\":\"rejected\",\"pending\":\"0\"}", 1 },
            { "{\"sensor\":\"kernel\",\"auth\":\"ok\"}", 0 },
            { "{\"sensor\":\"kernel\"}", 0 },                          /* never asked the server yet */
            { "{\"note\":\"auth rejected\",\"auth\":\"\"}", 0 },   /* the word in another value */
            { "", 0 }, { "not json", 0 } };
        char sd[MAX_PATH];
        snprintf(sd, sizeof sd, "%s\\st dir", argv[1]);
        CreateDirectoryA(sd, NULL);
        CHECK(sd_registration_refused_in(sd) == 0, "no status file: nothing says the registration is refused");
        snprintf(sub, sizeof sub, "%s\\status.json", sd);
        for (i = 0; i < (int)(sizeof ST / sizeof ST[0]); i++) {
            f = fopen(sub, "wb"); if (f) { fputs(ST[i].text, f); fclose(f); }
            CHECK(sd_registration_refused_in(sd) == ST[i].refused, "status #%d: the registration is %s", i, ST[i].refused ? "refused" : "not known to be refused");
        }
        DeleteFileA(sub);
        RemoveDirectoryA(sd);
    }

    /* which packages in the driver store are older copies of the kernel sensor */
    {
        static const char INF_A[] = "; kernel sensor\r\n[Version]\r\nSignature = \"$WINDOWS NT$\"\r\nDriverVer   = 12/06/2026,1.0.0.0\r\n"
                                    "[DefaultInstall.NTamd64.Services]\r\nAddService = sheepdogsensor,,S\r\n[S]\r\nServiceBinary = %13%\\sheepdog-sensor.sys\r\n";
        static const char INF_B[] = "[Version]\r\n; DriverVer = 01/01/2020,0.0.0.1 (a comment, not the value)\r\n\tDriverVer=12/25/2026, 1.1.0.0 ; new\r\n"
                                    "[S]\r\nAddService = sheepdogsensor\r\nServiceBinary = %13%\\sheepdog-sensor.sys\r\n";
        static const char INF_X[] = "[Version]\r\nDriverVer = 12/25/2026,1.1.0.0\r\n[S]\r\nServiceBinary = %13%\\other.sys\r\n";
        char infdir[MAX_PATH], p1[MAX_PATH], ver[64], names[8][64];
        int same = -1, n;
        size_t k;
        snprintf(infdir, sizeof infdir, "%s\\inf store", argv[1]);
        CreateDirectoryA(infdir, NULL);
        snprintf(p1, sizeof p1, "%s\\oem10.inf", infdir);       /* UTF-16, as some tools write it */
        f = fopen(p1, "wb");
        if (f) { fputc(0xFF, f); fputc(0xFE, f); for (k = 0; k < sizeof INF_A - 1; k++) { fputc(INF_A[k], f); fputc(0, f); } fclose(f); }
        snprintf(p1, sizeof p1, "%s\\oem11.inf", infdir);
        f = fopen(p1, "wb"); if (f) { fwrite(INF_B, 1, sizeof INF_B - 1, f); fclose(f); }
        snprintf(p1, sizeof p1, "%s\\oem12.inf", infdir);
        f = fopen(p1, "wb"); if (f) { fwrite(INF_X, 1, sizeof INF_X - 1, f); fclose(f); }
        snprintf(p1, sizeof p1, "%s\\other.inf", infdir);       /* not an oemNN.inf: never looked at */
        f = fopen(p1, "wb"); if (f) { fwrite(INF_A, 1, sizeof INF_A - 1, f); fclose(f); }

        snprintf(p1, sizeof p1, "%s\\oem10.inf", infdir);
        CHECK(inf_is_sensor(p1, ver, sizeof ver) == 1 && strcmp(ver, "12/06/2026,1.0.0.0") == 0, "a UTF-16 INF of the kernel sensor is recognised, with its version (%s)", ver);
        snprintf(p1, sizeof p1, "%s\\oem11.inf", infdir);
        CHECK(inf_is_sensor(p1, ver, sizeof ver) == 1 && strcmp(ver, "12/25/2026,1.1.0.0") == 0, "the version is read without blanks, not from a comment (%s)", ver);
        snprintf(p1, sizeof p1, "%s\\oem12.inf", infdir);
        CHECK(inf_is_sensor(p1, ver, sizeof ver) == 0, "another vendor's INF is not ours");
        snprintf(p1, sizeof p1, "%s\\oem99.inf", infdir);
        CHECK(inf_is_sensor(p1, ver, sizeof ver) == 0 && ver[0] == 0, "an INF that is not there is not ours");

        n = sensor_packages(infdir, "12/25/2026,1.1.0.0", names, 8, &same);
        CHECK(n == 1 && same == 1 && _stricmp(names[0], "oem10.inf") == 0, "with 1.1.0.0 going in, only the 1.0.0.0 package is to be taken out (%d, kept %d)", n, same);
        n = sensor_packages(infdir, "12/06/2026,1.0.0.0", names, 8, &same);
        CHECK(n == 1 && same == 1 && _stricmp(names[0], "oem11.inf") == 0, "going back to 1.0.0.0, it is the 1.1.0.0 package that goes");
        n = sensor_packages(infdir, "01/01/2030,9.9.9.9", names, 8, &same);
        CHECK(n == 2 && same == 0, "a version the store does not show matches nothing (the caller then deletes nothing)");
        n = sensor_packages(infdir, NULL, names, 8, &same);
        CHECK(n == 2, "with nothing to keep, every sensor package is listed (the removal)");
        n = sensor_packages(infdir, NULL, names, 1, NULL);
        CHECK(n == 1, "and never more than the caller has room for");

        snprintf(p1, sizeof p1, "%s\\oem10.inf", infdir); DeleteFileA(p1);
        snprintf(p1, sizeof p1, "%s\\oem11.inf", infdir); DeleteFileA(p1);
        snprintf(p1, sizeof p1, "%s\\oem12.inf", infdir); DeleteFileA(p1);
        snprintf(p1, sizeof p1, "%s\\other.inf", infdir); DeleteFileA(p1);
        RemoveDirectoryA(infdir);
    }

    /* a path with a space and parentheses, like "Program Files (x86)" */
    snprintf(src, sizeof src, "%s\\inst src", argv[1]);
    snprintf(dst, sizeof dst, "%s\\inst dst (x)", argv[1]);
    CreateDirectoryA(dst, NULL);
    snprintf(dst, sizeof dst, "%s\\inst dst (x)\\sheepdog", argv[1]);
    CreateDirectoryA(src, NULL); CreateDirectoryA(dst, NULL);
    open_data(dst);
    snprintf(sub, sizeof sub, "%s\\rules", src); CreateDirectoryA(sub, NULL);
    put(src, "sheepdog.exe", argv[2]);
    put(src, "sheepdogw.exe", argv[3]);
    put(src, "rules\\sheepdog.rules", NULL);

    /* an "old tray" that keeps sheepdogw.exe open: any program started from that path */
    system_tool(ping, sizeof ping, "ping.exe");
    put(dst, "sheepdogw.exe", ping);
    snprintf(cmd, sizeof cmd, "\"%s\\sheepdogw.exe\" -n 120 127.0.0.1", dst);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CHECK(0, "the stand-in for a running tray starts");
        return FINISH("install_test");
    }
    Sleep(500);

    CHECK(install_files(src, dst) == 0, "files are installed over a file that is in use");
    CHECK(fsize(dst, "sheepdogw.exe") == fsize(src, "sheepdogw.exe") && fsize(dst, "sheepdog.exe") == fsize(src, "sheepdog.exe"),
          "both exes are the new ones");
    CHECK(count_matching(dst, "sheepdogw.exe.old-*", name, sizeof name) == 1, "the copy in use was set aside (%s)", name);

    /* the package goes away in the middle (a share that dropped, a file another program holds):
     * what is installed must stay as it is */
    {
        char p[MAX_PATH], shortp[MAX_PATH];
        long before = fsize(dst, "sheepdog.exe");
        HANDLE hold;
        snprintf(p, sizeof p, "%s\\sheepdog.exe", src);
        hold = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);   /* nobody else may read it */
        CHECK(hold != INVALID_HANDLE_VALUE && install_files(src, dst) != 0, "a package file that cannot be read fails the install");
        if (hold != INVALID_HANDLE_VALUE) CloseHandle(hold);
        CHECK(before > 0 && fsize(dst, "sheepdog.exe") == before, "and the installed sheepdog.exe is still there, unchanged");
        CHECK(count_matching(dst, "*.new-*", NULL, 0) == 0, "with no half-copied file left behind");
        CHECK(sd_same_dir(dst, dst) && !sd_same_dir(src, dst), "two different folders are told apart");
        if (GetShortPathNameA(dst, shortp, sizeof shortp) && _stricmp(shortp, dst) != 0)
            CHECK(sd_same_dir(shortp, dst), "the install folder under its short name is the same folder (%s)", shortp);
        else SKIP("short-name spelling of the folder (this volume has no short names)");
    }

    /* data\ left open by an older version, with something in it */
    open_data(dst);
    snprintf(sub, sizeof sub, "%s\\data\\probe.txt", dst);
    f = fopen(sub, "wb"); if (f) { fputs("x", f); fclose(f); }
    CHECK(install_files(src, dst) == 0, "installing again works while the set-aside copy is still in use");
    CHECK(count_matching(dst, "sheepdogw.exe.old-*", NULL, 0) == 1, "and does not pile up more set-aside copies");
    if (!admin) {
        f = fopen(sub, "rb");
        CHECK(f == NULL, "data\\ is closed again: a user who is not an administrator cannot read what is inside");
        if (f) fclose(f);
    } else SKIP("data\\ refusal for non-administrators (this run is elevated)");

    open_data(dst);
    DeleteFileA(sub);
    /* files no list knows about: a rotated alert file, a half-written queue, a set-aside file in a subfolder */
    {
        static const char* const EXTRA[] = { "data\\alerts.jsonl.old", "data\\spool.jsonl.tmp", "data\\sheepdog.log.old",
                                             "data\\x.old-1-1", "rules\\local.rules", "status.json" };
        char parent[MAX_PATH], keep[MAX_PATH];
        int e;
        for (e = 0; e < 6; e++) {
            snprintf(sub, sizeof sub, "%s\\%s", dst, EXTRA[e]);
            f = fopen(sub, "wb"); if (f) { fputs("x", f); fclose(f); }
        }
        /* never anything but the product's own folder */
        snprintf(parent, sizeof parent, "%s\\inst dst (x)", argv[1]);
        snprintf(keep, sizeof keep, "%s\\keep.txt", parent);
        f = fopen(keep, "wb"); if (f) { fputs("x", f); fclose(f); }
        remove_tree_files(parent);
        CHECK(GetFileAttributesA(keep) != INVALID_FILE_ATTRIBUTES && GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES,
              "a folder that is not the product's own is not emptied");
        DeleteFileA(keep);
    }
    remove_tree_files(dst);
    CHECK(count_matching(dst, "*", name, sizeof name) == 1 && strstr(name, ".old-") != NULL,
          "removal takes everything in the folder and leaves only the copy that is still running (%s)", name);
    cleanup_later(dst);
    Sleep(4000);
    CHECK(GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES, "the folder waits while that copy runs");
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    for (i = 0; i < 20 && GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES; i++) Sleep(1000);
    CHECK(GetFileAttributesA(dst) == INVALID_FILE_ATTRIBUTES, "and is gone once it has exited (after %d s)", i);

    /* removed, and installed again while the cleanup of the removal is still waiting for a file:
     * the cleanup must leave the new copy alone (its data\ is empty until the service first writes) */
    {
        char p2[MAX_PATH];
        CreateDirectoryA(dst, NULL);
        put(dst, "sheepdogw.exe", ping);
        snprintf(cmd, sizeof cmd, "\"%s\\sheepdogw.exe\" -n 120 127.0.0.1", dst);
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            Sleep(500);
            remove_tree_files(dst);
            cleanup_later(dst);
            Sleep(1000);
            CHECK(install_files(src, dst) == 0, "installing again right after a removal works");
            Sleep(5000);                    /* two rounds of the cleanup */
            snprintf(p2, sizeof p2, "%s\\data", dst);
            CHECK(GetFileAttributesA(p2) != INVALID_FILE_ATTRIBUTES, "the waiting cleanup does not take the new copy's empty data\\ away");
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            Sleep(4000);
            snprintf(p2, sizeof p2, "%s\\sheepdog.exe", dst);
            CHECK(GetFileAttributesA(p2) != INVALID_FILE_ATTRIBUTES, "nor anything else of it once the old file is free");
            open_data(dst);
            remove_tree_files(dst);
            CHECK(GetFileAttributesA(dst) == INVALID_FILE_ATTRIBUTES, "and a later removal still takes everything");
        } else CHECK(0, "the second stand-in starts");
    }

    snprintf(sub, sizeof sub, "%s\\rules\\sheepdog.rules", src); DeleteFileA(sub);
    snprintf(sub, sizeof sub, "%s\\rules", src); RemoveDirectoryA(sub);
    snprintf(sub, sizeof sub, "%s\\sheepdog.exe", src); DeleteFileA(sub);
    snprintf(sub, sizeof sub, "%s\\sheepdogw.exe", src); DeleteFileA(sub);
    RemoveDirectoryA(src);
    snprintf(sub, sizeof sub, "%s\\inst dst (x)", argv[1]); RemoveDirectoryA(sub);
    return FINISH("install_test");
}
