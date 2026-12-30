/* Programs a person does not want to start (src/stops.c) and what the page of the PC may ask of
 * the monitoring process (src/ask.c): what goes on the list and what is refused, that the list is
 * a person's own, that a program on it is ended when that person starts it and left alone when it
 * is somebody else's or was started with an administrator's rights, and that a file is put away
 * for a person only when they could have deleted it themselves (and put back only where they
 * could put a file themselves).
 * Usage: stops_test <scratch folder>. It writes only into <scratch folder>\stops-test and ends
 * only copies of itself that it started there. The pipe has a name of its own (not the
 * product's). Run it in the test VM, not on a PC in use. */
#define SD_ASK_PIPE "\\\\.\\pipe\\sheepdog-ask-test"
#include "../../src/stops.c"
#include "../../src/ask.c"
#include "t.h"
#define SD_VAULT_NOT_YOURS "vault: no such file, or not yours to move"      /* as src/vault.c says it */

static char g_root[MAX_PATH];
static const char* at(const char* rel) {
    static char p[8][MAX_PATH];
    static int i;
    char* out = p[i++ & 7];
    snprintf(out, MAX_PATH, "%s\\%s", g_root, rel);
    return out;
}
static int exists(const char* path) { return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES; }
static int has(const char* hay, const char* needle) { return strstr(hay, needle) != NULL; }
static int starts(const char* s, const char* with) { return strncmp(s, with, strlen(with)) == 0; }
static int write_file(const char* path, const char* text) {
    FILE* f = fopen(path, "wb");
    if (!f) return 0;
    fputs(text, f);
    return fclose(f) == 0;
}
static void add(SdEvent* e, const char* name, const char* value) {
    sd_copy(e->fields[e->field_count].name, SD_MAX_NAME, name);
    sd_copy(e->fields[e->field_count].value, SD_MAX_VALUE, value);
    e->field_count++;
}
/* a copy of this test, sleeping; its handle (NULL = it did not start) */
static HANDLE sleeper(const char* exe, DWORD* pid) {
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char cmd[MAX_PATH + 32];
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    snprintf(cmd, sizeof cmd, "\"%s\" --sleep", exe);
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    *pid = pi.dwProcessId;
    Sleep(300);
    return pi.hProcess;
}
static int gone(HANDLE p, DWORD ms) { return WaitForSingleObject(p, ms) == WAIT_OBJECT_0; }
/* the sensor's word that a program was started */
static void saw(const char* image, DWORD pid) {
    static SdEvent e;
    char num[16];
    memset(&e, 0, sizeof e);
    sd_copy(e.category, sizeof e.category, "process_creation");
    add(&e, "Image", image);
    snprintf(num, sizeof num, "%lu", pid);
    add(&e, "ProcessId", num);
    stops_saw(&e);
}
static void my_sid(char* out, int sz) {
    HANDLE tok;
    union { TOKEN_USER u; unsigned char b[128]; } tu;
    DWORD got;
    char* s = NULL;
    out[0] = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return;
    if (GetTokenInformation(tok, TokenUser, &tu, sizeof tu, &got) && ConvertSidToStringSidA(tu.u.User.Sid, &s)) { sd_copy(out, sz, s); LocalFree(s); }
    CloseHandle(tok);
}
/* this process's token without its administrator's rights, to ask Windows "may this person?" with */
static HANDLE plain_token(void) {
    HANDLE tok = NULL, low = NULL, imp = NULL;
    SID_AND_ATTRIBUTES off;
    BYTE admins[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof admins;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &n)) return NULL;
    off.Sid = admins; off.Attributes = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &tok)) return NULL;
    if (CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE, 1, &off, 0, NULL, 0, NULL, &low))
        DuplicateTokenEx(low, TOKEN_QUERY | TOKEN_IMPERSONATE, NULL, SecurityIdentification, TokenImpersonation, &imp);
    if (low) CloseHandle(low);
    CloseHandle(tok);
    return imp;
}
static HANDLE own_token(void) {
    HANDLE tok = NULL, imp = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &tok)) return NULL;
    DuplicateTokenEx(tok, TOKEN_QUERY | TOKEN_IMPERSONATE, NULL, SecurityIdentification, TokenImpersonation, &imp);
    CloseHandle(tok);
    return imp;
}

int main(int argc, char** argv) {
    const char* scratch = argc > 1 ? argv[1] : ".";
    char why[200], me[SD_SID_SZ], exe[MAX_PATH], win[MAX_PATH], id[17], id2[17], cmd[MAX_PATH * 2 + 200], sleeper_at[MAX_PATH];
    static char js[SD_ASK_ANSWER];
    const char* other = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const char* p;
    HANDLE child, tok;
    DWORD pid = 0;
    FILE* f;
    int n, elevated = test_is_elevated();

    if (argc > 1 && strcmp(argv[1], "--sleep") == 0) { Sleep(120000); return 0; }

    printf("stops_test\n");
    snprintf(g_root, sizeof g_root, "%s\\stops-test", scratch);
    CreateDirectoryA(g_root, NULL);
    CreateDirectoryA(at("apps"), NULL);
    GetWindowsDirectoryA(win, sizeof win);
    my_sid(me, sizeof me);
    snprintf(g_spool_path, MAX_PATH, "%s", at("spool.jsonl"));      /* the vault goes beside it */
    DeleteFileA(at("stops.tsv"));
    stops_begin(at("stops.tsv"));
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(sleeper_at, sizeof sleeper_at, "%s", at("apps\\sleeper.exe"));
    p = sleeper_at;
    CopyFileA(exe, p, FALSE);
    CHECK(sid_ok(me) && sid_ok(other) && !sid_ok("") && !sid_ok("Everyone") && !sid_ok("S-1-5-21-1\tx") && !sid_ok(NULL), "who asks is a SID as Windows writes it (%s)", me);

    /* ---- what does not go on the list ---- */
    CHECK(stops_add("somebody", p, why, sizeof why) != 0 && starts(why, "stops: bad request"), "nobody's list is nobody's");
    snprintf(cmd, sizeof cmd, "%s\\System32\\notepad.exe", win);
    CHECK(stops_add(me, cmd, why, sizeof why) != 0 && strcmp(why, "stops: part of Windows") == 0, "a part of Windows is not stopped (%s)", why);
    snprintf(cmd, sizeof cmd, "%s\\explorer.exe", win);
    CHECK(stops_add(me, cmd, why, sizeof why) != 0 && strcmp(why, "stops: part of Windows") == 0, "...the desktop itself least of all");
    {
        char own[MAX_PATH];
        if (sd_install_dir(own, sizeof own)) {
            snprintf(cmd, sizeof cmd, "%s\\sheepdogw.exe", own);
            CHECK(stops_add(me, cmd, why, sizeof why) != 0 && strcmp(why, "stops: part of sheepdog") == 0, "sheepdog itself is not stopped (%s)", why);
        }
    }
    CHECK(stops_add(me, "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", why, sizeof why) != 0 && strcmp(why, "stops: shows this page") == 0,
          "the browser the page is shown in is not stopped: nobody could take the entry off again");
    CHECK(stops_add(me, "sleeper.exe", why, sizeof why) != 0 && stops_add(me, "\\\\server\\share\\a.exe", why, sizeof why) != 0
          && stops_add(me, "", why, sizeof why) != 0 && stops_add(me, "C:\\a\tb.exe", why, sizeof why) != 0, "a name without its place, a place on another computer, a place with a tab in it: not taken");
    CHECK(g_stop_n == 0 && !exists(at("stops.tsv")), "nothing of that reached the list");

    /* ---- a program of one's own ---- */
    child = sleeper(p, &pid);
    if (!child) SKIP("a copy of this test could not be started here");
    else {
        if (elevated) {
            CHECK(stops_add(me, p, why, sizeof why) == 0 && starts(why, "stops: on ") && has(why, " stopped=0") && !gone(child, 300),
                  "a program started with an administrator's rights is left alone, though it is on the list now (%s)", why);
            saw(p, pid);
            CHECK(!gone(child, 300), "...also when the sensor reports its start");
            memcpy(id, why + 10, 16); id[16] = 0;
            CHECK(stops_remove(me, id, why, sizeof why) == 0, "taken off again (%s)", why);
        } else SKIP("this run has no administrator's rights: the part about programs started with them is not run");
        g_stop_any_rights = 1;          /* from here on as a person without them would see it */
        CHECK(stops_add(me, p, why, sizeof why) == 0 && starts(why, "stops: on ") && has(why, " stopped=1") && gone(child, 3000),
              "put on the list, the one that is running is ended (%s)", why);
        memcpy(id, why + 10, 16); id[16] = 0;
        CloseHandle(child);
        CHECK(g_stop_n == 1 && exists(at("stops.tsv")) && stops_add(me, p, why, sizeof why) == 0 && g_stop_n == 1 && has(why, id), "twice is once");
        CHECK(stops_add(me, at("apps\\..\\apps\\.\\SLEEPER.exe"), why, sizeof why) == 0 && g_stop_n == 1 && has(why, id), "...however the place is written");
        n = stops_json_for(me, js, sizeof js);
        CHECK(n > 20 && js[0] == '[' && js[n - 1] == ']' && has(js, id) && has(js, "sleeper.exe\"") && has(js, "\"n\":0,\"l\":0}") && has(js, "\\\\"), "the list as the page gets it (%s)", js);
        CHECK(stops_json_for(other, js, sizeof js) == 2 && strcmp(js, "[]") == 0 && stops_last_for(me, why, sizeof why, NULL) == 0, "somebody else sees nothing of it; nothing was stopped at its start yet");

        child = sleeper(p, &pid);
        if (child) {
            snprintf(cmd, sizeof cmd, "\\??\\%s", p);
            saw(cmd, pid);
            CHECK(gone(child, 3000), "started again, it is ended as soon as the sensor says so (named the kernel's way)");
            CloseHandle(child);
            n = stops_json_for(me, js, sizeof js);
            CHECK(has(js, "\"n\":1,\"l\":1") && stops_last_for(me, why, sizeof why, NULL) > 0 && strcmp(why, "sleeper.exe") == 0, "...counted, with the time, and which one it was (%s)", why);
        }
        /* somebody else's list does not reach this person's programs */
        CHECK(stops_remove(other, id, why, sizeof why) != 0 && strcmp(why, "stops: not on the list") == 0 && g_stop_n == 1, "an entry is taken off only by the person whose it is");
        CHECK(stops_remove(me, id, why, sizeof why) == 0 && g_stop_n == 0, "taken off (%s)", why);
        CHECK(stops_add(other, p, why, sizeof why) == 0 && has(why, " stopped=0") && g_stop_n == 1, "another person puts the same program on their list");
        memcpy(id2, why + 10, 16); id2[16] = 0;
        CHECK(strcmp(id, id2) != 0, "...an entry of its own");
        child = sleeper(p, &pid);
        if (child) {
            saw(p, pid);
            CHECK(!gone(child, 500), "this person's program is not ended by it");
            /* ...and a program at another place is nobody's business */
            saw(exe, GetCurrentProcessId());
            saw(at("apps\\other.exe"), pid);
            CHECK(!gone(child, 200), "nor is one at another place, whatever number comes with it");
            TerminateProcess(child, 0);
            CloseHandle(child);
        }
        CHECK(stops_remove(me, id2, why, sizeof why) != 0 && stops_remove(other, id2, why, sizeof why) == 0 && g_stop_n == 0, "and takes it off again");
        g_stop_any_rights = 0;

        /* ---- the contact's list (made from the console): it holds for everybody, whatever their rights ---- */
        child = sleeper(p, &pid);
        if (child) {
            int org = 0;
            CHECK(stops_add(SD_STOP_ALL, p, why, sizeof why) == 0 && starts(why, "stops: on ") && has(why, " stopped=1") && gone(child, 3000),
                  "the contact's entry ends the one that is running, with whatever rights it was started (%s)", why);
            memcpy(id2, why + 10, 16); id2[16] = 0;
            CloseHandle(child);
            CHECK(strcmp(id, id2) != 0 && g_stop_n == 1, "an entry of its own, not this person's");
            CHECK(stops_remove(me, id2, why, sizeof why) != 0 && strcmp(why, "stops: not on the list") == 0 && g_stop_n == 1, "nobody at the PC takes it off");
            CHECK(stops_json_for(me, js, sizeof js) == 2 && stops_end_own(SD_STOP_ALL, L"C:\\x.exe") == 0, "it is on nobody's own list, and \"everybody\" is not a person");
            n = stops_json_for(SD_STOP_ALL, js, sizeof js);
            CHECK(n > 20 && has(js, id2) && has(js, "sleeper.exe\""), "the list as the console gets it (%s)", js);
            n = stops_json_org(me, js, sizeof js);
            CHECK(n > 20 && has(js, id2), "the page of the PC shows it to the person signed in (%s)", js);
            CHECK(stops_json_org(other, js, sizeof js) == 2 && stops_json_org(NULL, js, sizeof js) == 2, "...not to one whose own folder is not known: which folders are somebody else's cannot be told");
            child = sleeper(p, &pid);
            if (child) {
                saw(p, pid);
                CHECK(gone(child, 3000), "started again, by whoever and with whatever rights, it is ended");
                CloseHandle(child);
                CHECK(stops_last_for(me, why, sizeof why, &org) > 0 && org == 1 && strcmp(why, "sleeper.exe") == 0, "the person is told so, and that it was the contact's entry (%s)", why);
                CHECK(stops_last_for(other, why, sizeof why, &org) == 0 && org == 0 && !why[0], "...the one who may not see the entry is not");
                n = stops_json_for(SD_STOP_ALL, js, sizeof js);
                CHECK(has(js, "\"n\":1,\"l\":1"), "counted on the contact's entry (%s)", js);
            }
            /* both lists name it: the contact's holds */
            g_stop_any_rights = 1;
            CHECK(stops_add(me, p, why, sizeof why) == 0 && g_stop_n == 2, "the person puts it on their own list as well");
            child = sleeper(p, &pid);
            if (child) {
                saw(p, pid);
                n = stops_json_for(SD_STOP_ALL, js, sizeof js);
                CHECK(gone(child, 3000) && has(js, "\"n\":2,"), "ended once, counted on the contact's entry (%s)", js);
                CloseHandle(child);
            }
            g_stop_any_rights = 0;
            CHECK(stops_remove(me, id, why, sizeof why) == 0 && g_stop_n == 1, "the person's own goes, the contact's stays");
            stops_on_heartbeat("{}", "https://c.example", "KEY-abc");
            CHECK(g_stop_n == 1, "a registered PC keeps the contact's list");
            {
                static Stop kept[1];
                kept[0] = g_stops[0];
                stops_on_heartbeat("{}", "https://c.example", "local-ab");
                CHECK(g_stop_n == 0, "used without registering: there is no contact, so the contact's list goes");
                g_stops[0] = kept[0]; g_stop_n = 1;
            }
            CHECK(stops_remove(SD_STOP_ALL, id2, why, sizeof why) == 0 && strcmp(why + 11, id2) == 0 && g_stop_n == 0, "the console takes it off (%s)", why);
        }
        snprintf(cmd, sizeof cmd, "%s\\System32\\notepad.exe", win);
        CHECK(stops_add(SD_STOP_ALL, cmd, why, sizeof why) != 0 && strcmp(why, "stops: part of Windows") == 0
              && stops_add(SD_STOP_ALL, "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", why, sizeof why) != 0 && g_stop_n == 0,
              "the contact cannot stop a part of Windows or the browser the page is shown in either");
    }
    CHECK(stops_remove(me, "..\\..\\x", why, sizeof why) != 0 && stops_remove(me, "0123456789ABCDEF", why, sizeof why) != 0 && starts(why, "stops: bad request"), "an id is sixteen hex digits");

    /* ---- the file ---- */
    stops_add(me, at("apps\\one.exe"), why, sizeof why);
    stops_add(other, at("apps\\two.exe"), why, sizeof why);
    f = fopen(at("stops.tsv"), "ab");
    if (f) {
        fprintf(f, "ffffffffffffffff\tEveryone\t1\t0\t0\tC:\\x\\bad-sid.exe\n");
        fprintf(f, "not a line at all\n");
        fprintf(f, "0000000000000000\t%s\t5\t7\t9\t%s\n", me, at("apps\\three.exe"));
        fclose(f);
    }
    stops_begin(at("stops.tsv"));
    n = stops_json_for(me, js, sizeof js);
    CHECK(g_stop_n == 3 && has(js, "one.exe") && has(js, "three.exe") && has(js, "\"a\":5,\"n\":7,\"l\":9") && !has(js, "two.exe") && !has(js, "bad-sid") && !has(js, "0000000000000000"),
          "read again: each person's own, a broken line left out, an id made from who and where (not taken from the file)");
    for (n = 0; n < SD_STOPS_MAX + 5; n++) {
        snprintf(cmd, sizeof cmd, "%s\\apps\\many-%d.exe", g_root, n);
        if (stops_add(me, cmd, why, sizeof why) != 0) break;
    }
    CHECK(n == SD_STOPS_MAX - SD_STOPS_ORG_ROOM - 3 && strcmp(why, "stops: the list is full") == 0 && g_stop_n == SD_STOPS_MAX - SD_STOPS_ORG_ROOM,
          "the list has an end for the people at the PC (%d more fitted)", n);
    for (n = 0; n < SD_STOPS_MAX; n++) {
        snprintf(cmd, sizeof cmd, "%s\\apps\\org-%d.exe", g_root, n);
        if (stops_add(SD_STOP_ALL, cmd, why, sizeof why) != 0) break;
    }
    CHECK(n == SD_STOPS_ORG_ROOM && strcmp(why, "stops: the list is full") == 0 && g_stop_n == SD_STOPS_MAX, "...with room kept for the contact's entries (%d fitted)", n);
    DeleteFileA(at("stops.tsv"));
    stops_begin(at("stops.tsv"));
    CHECK(g_stop_n == 0, "an empty list again");

    /* ---- a file is put away for a person only when they could have deleted it ---- */
    CreateDirectoryA(at("locked"), NULL);
    CreateDirectoryA(at("open"), NULL);
    CreateDirectoryA(at("folder"), NULL);
    /* locked: SYSTEM and administrators only. open: everybody may change the files in it.
     * folder: everybody may do everything in the folder, and the files in it say nothing of everybody
     * (so a file there is theirs to take away by the folder's word, not by its own). The files are made
     * afterwards and get what their folder hands down. */
    snprintf(cmd, sizeof cmd, "icacls \"%s\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F /grant *S-1-5-32-544:(OI)(CI)F /grant *S-1-5-32-545:(OI)(CI)RX >nul 2>&1", at("locked"));
    n = system(cmd);
    snprintf(cmd, sizeof cmd, "icacls \"%s\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F /grant *S-1-5-32-544:(OI)(CI)F /grant *S-1-1-0:(OI)(CI)M >nul 2>&1", at("open"));
    n |= system(cmd);
    snprintf(cmd, sizeof cmd, "icacls \"%s\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F /grant *S-1-5-32-544:(OI)(CI)F /grant *S-1-1-0:F >nul 2>&1", at("folder"));
    n |= system(cmd);
    write_file(at("locked\\tool.ps1"), "Write-Host locked\r\n");
    write_file(at("open\\tool.ps1"), "Write-Host open\r\n");
    write_file(at("folder\\tool.ps1"), "Write-Host folder\r\n");
    tok = plain_token();
    if (n != 0 || !tok || !elevated) SKIP("the folders with access lists of their own could not be made here (or no administrator's rights to drop)");
    else {
        CHECK(vault_put_for(at("locked\\tool.ps1"), tok, me, id, why, sizeof why) != 0 && strcmp(why, SD_VAULT_NOT_YOURS) == 0 && exists(at("locked\\tool.ps1")),
              "a file in a folder only administrators may change is not moved for a person without their rights (%s)", why);
        /* ...and nothing is told about a place before it is known to be theirs: one answer for all of it */
        CHECK(vault_put_for(at("locked\\nothing.ps1"), tok, me, id, why, sizeof why) != 0 && strcmp(why, SD_VAULT_NOT_YOURS) == 0
              && vault_put_for(at("locked"), tok, me, id, why, sizeof why) != 0 && strcmp(why, SD_VAULT_NOT_YOURS) == 0
              && vault_put_for(at("open\\nothing.ps1"), tok, me, id, why, sizeof why) != 0 && strcmp(why, SD_VAULT_NOT_YOURS) == 0,
              "a file that is not there, a folder, a file out of reach: the person asking cannot tell which");
        snprintf(cmd, sizeof cmd, "cmd /c mklink /J \"%s\" \"%s\" >nul 2>&1", at("open\\way"), at("locked"));
        if (system(cmd) == 0) {
            CHECK(vault_put_for(at("open\\way\\tool.ps1"), tok, me, id, why, sizeof why) != 0 && strcmp(why, SD_VAULT_NOT_YOURS) == 0
                  && vault_put_for(at("open\\way\\nothing.ps1"), tok, me, id, why, sizeof why) != 0 && strcmp(why, SD_VAULT_NOT_YOURS) == 0 && exists(at("locked\\tool.ps1")),
                  "...nor by a link of their own into the folder that is out of reach");
            RemoveDirectoryA(at("open\\way"));
        }
        CHECK(vault_put(at("locked\\nothing.ps1"), id, why, sizeof why) != 0 && strcmp(why, "vault: no such file") == 0, "(the contact is told what is there)");
        CHECK(vault_put_for(at("open\\tool.ps1"), tok, me, id, why, sizeof why) == 0 && starts(why, "vault: put ") && !exists(at("open\\tool.ps1")),
              "a file they could have deleted themselves is (%s)", why);
        CHECK(vault_put_for(at("folder\\tool.ps1"), tok, me, id2, why, sizeof why) == 0 && !exists(at("folder\\tool.ps1"))
              && vault_back_for(id2, tok, me, why, sizeof why) == 0 && exists(at("folder\\tool.ps1")), "...or that their folder lets them take away, though the file itself does not say so (%s)", why);
        n = vault_json_for(me, js, sizeof js);
        CHECK(has(js, id) && has(js, "open\\\\tool.ps1") && has(js, "\"m\":1}") && vault_json_for(other, js + 4096, 4096) == 2, "it is on their list of files put away, and on nobody else's");
        CHECK(vault_back_for(id, tok, other, why, sizeof why) != 0 && strcmp(why, "vault: not yours to put back") == 0 && !exists(at("open\\tool.ps1")), "another person does not put it back");
        CHECK(vault_back_for(id, tok, "", why, sizeof why) != 0, "nor somebody who is nobody");
        /* the folder is closed to them meanwhile: the monitoring process does not write there for them */
        snprintf(cmd, sizeof cmd, "icacls \"%s\" /remove:g *S-1-1-0 /grant *S-1-5-32-545:(OI)(CI)RX >nul 2>&1", at("open"));
        if (system(cmd) == 0) {
            CHECK(vault_back_for(id, tok, me, why, sizeof why) != 0 && strcmp(why, "vault: not yours to put back") == 0 && !exists(at("open\\tool.ps1")),
                  "into a folder they may no longer put a file into, it is not put back for them (%s)", why);
            snprintf(cmd, sizeof cmd, "icacls \"%s\" /grant *S-1-1-0:(OI)(CI)M >nul 2>&1", at("open"));
            system(cmd);
        }
        CHECK(vault_back_for(id, tok, me, why, sizeof why) == 0 && exists(at("open\\tool.ps1")), "they do (%s)", why);
        /* what the contact put away from the console is not a person's to put back */
        CHECK(vault_put(at("open\\tool.ps1"), id, why, sizeof why) == 0 && vault_json_for(me, js, sizeof js) == 2 && vault_back_for(id, tok, me, why, sizeof why) != 0
              && vault_back(id, why, sizeof why) == 0 && exists(at("open\\tool.ps1")), "what the contact put away is the contact's to put back (%s)", why);
        snprintf(cmd, sizeof cmd, "%s\\System32\\whoami.exe", win);
        CHECK(vault_put_for(cmd, tok, me, id, why, sizeof why) != 0 && strcmp(why, "vault: part of Windows") == 0, "a file of Windows stays what it is, whoever asks");
    }
    if (tok) CloseHandle(tok);
    tok = own_token();
    if (tok && elevated) {
        CHECK(vault_put_for(at("locked\\tool.ps1"), tok, me, id, why, sizeof why) == 0 && vault_back_for(id, tok, me, why, sizeof why) == 0 && exists(at("locked\\tool.ps1")),
              "with an administrator's rights the locked folder is theirs to change, and so the file is moved (%s)", why);
    }
    if (tok) CloseHandle(tok);

    /* ---- over the pipe, as the tray asks ---- */
    CHECK(sd_ask("list", js, sizeof js) == -1, "with no monitoring process, nobody answers");
    ask_start();
    for (n = 0; n < 50 && sd_ask("list", js, sizeof js) < 0; n++) Sleep(100);
    CHECK(starts(js, "{\"last\":0,\"last_name\":\"\",\"org\":[],\"stops\":[],\"kept\":[]}"), "list: nothing yet (%s)", js);
    CHECK(sd_ask("last", js, sizeof js) > 0 && strcmp(js, "+0 ") == 0, "last: nothing was stopped (%s)", js);
    snprintf(cmd, sizeof cmd, "stop %s", at("apps\\one.exe"));
    CHECK(sd_ask(cmd, js, sizeof js) > 0 && starts(js, "+stops: on ") && has(js, " stopped=0"), "stop <place>: on this person's list (%s)", js);
    memcpy(id, js + 11, 16); id[16] = 0;
    CHECK(sd_ask("list", js, sizeof js) > 0 && has(js, id) && has(js, "one.exe"), "...and listed");
    snprintf(cmd, sizeof cmd, "stop %s\\System32\\notepad.exe", win);
    CHECK(sd_ask(cmd, js, sizeof js) > 0 && strcmp(js, "-stops: part of Windows") == 0, "what is refused comes back with its reason (%s)", js);
    snprintf(cmd, sizeof cmd, "unstop %s", id);
    CHECK(sd_ask(cmd, js, sizeof js) > 0 && starts(js, "+stops: off ") && sd_ask(cmd, js, sizeof js) > 0 && strcmp(js, "-stops: not on the list") == 0, "unstop <id>: off, once");
    snprintf(cmd, sizeof cmd, "keep %s", at("open\\tool.ps1"));
    if (elevated && exists(at("open\\tool.ps1"))) {
        CHECK(sd_ask(cmd, js, sizeof js) > 0 && starts(js, "+vault: put ") && !exists(at("open\\tool.ps1")), "keep <place>: put away (%s)", js);
        memcpy(id, js + 12, 16); id[16] = 0;
        CHECK(sd_ask("list", js, sizeof js) > 0 && has(js, "\"kept\":[{\"i\":\"") && has(js, id), "...and listed as this person's");
        snprintf(cmd, sizeof cmd, "back %s", id);
        CHECK(sd_ask(cmd, js, sizeof js) > 0 && starts(js, "+vault: back ") && exists(at("open\\tool.ps1")), "back <id>: where it was (%s)", js);
    }
    CHECK(sd_ask("drop 0123456789abcdef", js, sizeof js) > 0 && strcmp(js, "-ask: bad request") == 0 && sd_ask("put C:\\x.exe", js, sizeof js) > 0 && js[0] == '-'
          && sd_ask("x", js, sizeof js) > 0 && js[0] == '-', "nothing else is understood: deleting for good is not asked from the page (%s)", js);
    {   /* the programs' pictures (icons.c): a tray asks which are wanted, takes them as the person signed in, hands them over */
        static char pic[SD_ICON_B64_MAX + 8], req[SD_ICON_B64_MAX + MAX_PATH + 64];
        char self[MAX_PATH];
        GetModuleFileNameA(NULL, self, MAX_PATH);
        icons_reset();
        CHECK(sd_ask("want", js, sizeof js) == 1 && strcmp(js, "+") == 0, "want: nothing is wanted (%s)", js);
        snprintf(req, sizeof req, "icon %s %s", "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB", self);
        CHECK(sd_ask(req, js, sizeof js) == 1 && strcmp(js, "-") == 0, "icon: a picture of a file nobody wants is not taken");
        CHECK(icons_take(self, pic, sizeof pic) == 0 && icons_take("C:\\Windows\\no-such-program-here.exe", pic, sizeof pic) == 0, "the monitoring process wants two pictures");
        CHECK(sd_ask("want", js, sizeof js) > 1 && js[0] == '+' && has(js, self) && has(js, "|"), "want: which ones");
        n = icons_feed_once();
        CHECK(n == 2, "a tray's round: both handed over (%d)", n);
        n = icons_take(self, pic, sizeof pic);
        CHECK(n == 1 && strncmp(pic, "AAABAAEA", 8) == 0 && strlen(pic) > 1000 && sd_icon_b64_ok(pic), "this program's picture, as an .ico in base64 (%d letters)", (int)strlen(pic));
        n = icons_take("C:\\Windows\\no-such-program-here.exe", pic, sizeof pic);
        CHECK(n == 1, "a file that is not there: the picture Windows has for its kind, or none (%d letters)", (int)strlen(pic));
        CHECK(sd_ask("want", js, sizeof js) == 1 && icons_feed_once() == 0, "nothing is wanted any more: a round hands over nothing");
        snprintf(req, sizeof req, "icon not-a-picture %s", self);
        icons_reset(); icons_take(self, pic, sizeof pic);
        CHECK(sd_ask(req, js, sizeof js) == 1 && strcmp(js, "-") == 0 && sd_ask("icon", js, sizeof js) > 0 && js[0] == '-' && sd_ask("icon x", js, sizeof js) > 0 && js[0] == '-',
              "icon: what is not a picture's text is not taken");
        icons_reset();
    }
    {   /* somebody who connects and says nothing does not keep the others waiting for long */
        HANDLE quiet = INVALID_HANDLE_VALUE;
        ULONGLONG t;
        for (n = 0; n < 20 && quiet == INVALID_HANDLE_VALUE; n++) {     /* the pipe is listening again a moment after the last answer */
            quiet = CreateFileA(SD_ASK_PIPE, FILE_READ_DATA | FILE_WRITE_DATA, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (quiet == INVALID_HANDLE_VALUE) WaitNamedPipeA(SD_ASK_PIPE, 500);
        }
        t = GetTickCount64();
        n = sd_ask("last", js, sizeof js);
        CHECK(quiet != INVALID_HANDLE_VALUE && n > 0 && GetTickCount64() - t < 4500, "a silent caller is let go, and the next one is answered (%d ms)", (int)(GetTickCount64() - t));
        if (quiet != INVALID_HANDLE_VALUE) CloseHandle(quiet);
    }
    {   /* a long request is not taken in pieces */
        static char big[SD_ASK_REQ + 64];
        memset(big, 'a', sizeof big - 1);
        memcpy(big, "stop C:\\", 8);
        CHECK(sd_ask(big, js, sizeof js) == -1 && sd_ask("last", js, sizeof js) > 0, "a request longer than a place can be is not sent at all");
    }
    ask_stop();
    Sleep(700);
    CHECK(sd_ask("list", js, sizeof js) == -1, "the pipe is gone with the monitoring process");
    return FINISH("stops_test");
}
