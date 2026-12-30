/* What the agent takes as an update, and what it refuses (src/update.c,
 * src/verify.c), against stand-in files. Nothing is downloaded, nothing is
 * installed and no installer is run: only the checks that come before.
 *
 *   update_test <scratch dir> <fixtures dir> [<signed dir>]
 *
 * <fixtures dir> holds the unsigned stand-ins tests\run-agent-tests.bat builds
 * (fx-*.exe, fx-*.dll). <signed dir> holds the same files signed with three
 * test certificates, made in the test VM by scripts\vm-agent-tests.ps1:
 *   a-*   signed by organisation A (registration number TEST-0001)
 *   b-*   signed by organisation B
 *   c-*   signed with A's name but no registration number
 * Without <signed dir> the checks that need a signature Windows accepts are
 * skipped. */
#include "../../src/sheepdog.h"
#include "t.h"
#include <string.h>
#include <stdlib.h>

static char g_scratch[MAX_PATH], g_fx[MAX_PATH], g_signed[MAX_PATH];

static const char* in(const char* dir, const char* name) {
    static char buf[8][MAX_PATH + 64];
    static int k;
    char* p = buf[k++ & 7];
    snprintf(p, MAX_PATH + 64, "%s\\%s", dir, name);
    return p;
}
static SdOffer offer_for(const char* path, const char* version) {
    SdOffer o;
    memset(&o, 0, sizeof o);
    sd_copy(o.version, sizeof o.version, version);
    sd_file_sha256(path, o.sha256);
    return o;
}
static void write_text(const char* path, const char* text) {
    FILE* f = fopen(path, "wb");
    if (f) { fputs(text, f); fclose(f); }
}
static int file_has(const char* path, const char* needle) {
    FILE* f = fopen(path, "rb");
    static char buf[400000];
    size_t n;
    if (!f) return 0;
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    return strstr(buf, needle) != NULL;
}
static int exists(const char* path) { return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES; }

int main(int argc, char** argv) {
    unsigned v[4], w[4];
    char hex[65], orig[64], ver[32];
    SdSigner a, b, c, none;
    SdOffer o;
    unsigned long err = 0;
    char rules_live[MAX_PATH + 64];      /* its own buffer: in() hands out only eight at a time */
    const char *p, *q;

    if (argc < 3) { fprintf(stderr, "usage: update_test <scratch dir> <fixtures dir> [<signed dir>]\n"); return 2; }
    sd_copy(g_scratch, sizeof g_scratch, argv[1]);
    sd_copy(g_fx, sizeof g_fx, argv[2]);
    if (argc > 3) sd_copy(g_signed, sizeof g_signed, argv[3]);
    printf("update_test\n");

    /* ---- versions ---- */
    CHECK(sd_version_parse("1.0.2", v) && v[0] == 1 && v[1] == 0 && v[2] == 2 && v[3] == 0, "\"1.0.2\" is 1.0.2.0");
    CHECK(sd_version_parse("2026.12.26.1", v) && v[0] == 2026 && v[3] == 1, "\"2026.12.26.1\" has four numbers");
    CHECK(!sd_version_parse("", v) && !sd_version_parse("1.", v) && !sd_version_parse(".1", v) && !sd_version_parse("1..2", v),
          "empty, \"1.\", \".1\" and \"1..2\" are not versions");
    CHECK(!sd_version_parse("1.0.2-beta", v) && !sd_version_parse("1.0.2 ", v) && !sd_version_parse("v1.0", v) && !sd_version_parse("1.2.3.4.5", v),
          "a suffix, a space, a letter or a fifth number are refused");
    CHECK(!sd_version_parse("70000.1", v) && !sd_version_parse("1.123456", v), "a number above 65535 is refused");
    sd_version_parse("1.0.10", v); sd_version_parse("1.0.9", w);
    CHECK(sd_version_cmp(v, w) > 0 && sd_version_cmp(w, v) < 0, "1.0.10 is newer than 1.0.9 (numbers, not text)");
    sd_version_parse("1.0", v); sd_version_parse("1.0.0.0", w);
    CHECK(sd_version_cmp(v, w) == 0, "1.0 and 1.0.0.0 are the same version");
    CHECK(strcmp(sd_upd_word(SD_UPD_OK), "") == 0 && strcmp(sd_upd_word(SD_UPD_PUBLISHER), "publisher") == 0
          && strcmp(sd_upd_word(SD_UPD_UNSIGNED), "unsigned") == 0 && strcmp(sd_upd_word(99), "?") == 0,
          "the words the server is told");

    /* ---- hash, version resource ---- */
    p = in(g_scratch, "abc.txt");
    write_text(p, "abc");
    CHECK(sd_file_sha256(p, hex) == 0 && strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "SHA-256 of \"abc\"");
    CHECK(sd_file_sha256(in(g_scratch, "no-such-file"), hex) != 0, "a file that is not there has no hash");
    p = in(g_fx, "fx-setup.exe");
    CHECK(sd_file_version(p, v, orig, sizeof orig) == 0 && v[0] == 9 && v[1] == 9 && v[2] == 9 && strcmp(orig, "sheepdog-setup.exe") == 0,
          "the stand-in installer says 9.9.9, sheepdog-setup.exe (%u.%u.%u %s)", v[0], v[1], v[2], orig);
    p = in(g_fx, "fx-rules.dll");
    CHECK(sd_file_version(p, v, orig, sizeof orig) == 0 && v[0] == 2099 && v[3] == 1 && strcmp(orig, "sheepdog-rules.dll") == 0,
          "the stand-in rules pack says 2099.1.1.1, sheepdog-rules.dll (%u.%u.%u.%u %s)", v[0], v[1], v[2], v[3], orig);
    CHECK(sd_file_version(in(g_scratch, "abc.txt"), v, orig, sizeof orig) != 0, "a text file has no version");

    /* ---- the tray notices that the exe at its own path has been replaced ---- */
    {
        SdFileId started, other;
        char mine[MAX_PATH + 40], aside[MAX_PATH + 40];
        snprintf(mine, sizeof mine, "%s\\tray-self.exe", g_scratch);
        snprintf(aside, sizeof aside, "%s\\tray-self.exe.old", g_scratch);
        DeleteFileA(aside);
        CopyFileA(in(g_fx, "fx-setup-old.exe"), mine, FALSE);
        CHECK(sd_file_id(mine, &started) == 1 && sd_file_id(in(g_fx, "fx-setup.exe"), &other) == 1, "a file has an identity");
        CHECK(tray_exe_replaced(mine, &started) == 0, "tray: the file it started from is still there: not replaced");
        /* what the installer does to an exe in use: move it aside, put the new one in its place */
        MoveFileA(mine, aside);
        CHECK(tray_exe_replaced(mine, &started) == 0, "tray: nothing at its path for a moment (being swapped): not yet");
        CHECK(tray_exe_replaced(aside, &started) == 0, "tray: the file moved aside is still the one it started from");
        CopyFileA(in(g_fx, "fx-setup.exe"), mine, FALSE);
        CHECK(tray_exe_replaced(mine, &started) == 1, "tray: another file at its path: replaced, whatever version it says");
        CHECK(tray_exe_replaced("", &started) == 0 && tray_exe_replaced(mine, NULL) == 0, "tray: an unknown path or an unknown start never restarts it");
        DeleteFileA(mine); DeleteFileA(aside);
    }

    /* ---- which issue a rules file is ---- */
    p = in(g_scratch, "r-new.rules");
    write_text(p, "\xEF\xBB\xBF# rules\r\n#   rules-version: 1.1.1.1 (not this: it does not start the line)\r\n# rules-version: 2026.12.27.3  \r\n[rule]\r\n");
    CHECK(rules_peek_version(p, ver, sizeof ver) == 1 && strcmp(ver, "2026.12.27.3") == 0, "the version line is read, after a byte-order mark (\"%s\")", ver);
    q = in(g_scratch, "r-old.rules");
    write_text(q, "# rules-version: 2026.12.26.1\n[rule]\n");
    CHECK(sd_rules_keep_installed(q, p) == 1, "install: rules here that are newer than the package's stay");
    CHECK(sd_rules_keep_installed(p, q) == 0, "install: older rules here are replaced");
    CHECK(sd_rules_keep_installed(p, p) == 0, "install: the same issue is replaced (a repair)");
    write_text(q, "[rule]\n");
    CHECK(rules_peek_version(q, ver, sizeof ver) == 0 && ver[0] == 0, "a rules file without the line has no version");
    CHECK(sd_rules_keep_installed(q, p) == 0 && sd_rules_keep_installed(p, q) == 0 && sd_rules_keep_installed(p, in(g_scratch, "no-such-file")) == 0,
          "install: without a version on either side, or without a file, the package's rules go in");

    /* ---- unsigned files are never taken ---- */
    memset(&none, 0, sizeof none);
    memset(&a, 0, sizeof a);
    sd_copy(a.org, sizeof a.org, "SD TEST ORG"); sd_copy(a.serial, sizeof a.serial, "TEST-0001"); sd_copy(a.country, sizeof a.country, "JP");
    p = in(g_fx, "fx-setup.exe");
    CHECK(sd_file_signer(p, &b, &err) != 0 && b.org[0] == 0, "an unsigned file has no signer (0x%08lx)", err);
    o = offer_for(p, "9.9.9");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_SIGNATURE, "an unsigned installer is refused: signature");
    o.sha256[0] = o.sha256[0] == '0' ? '1' : '0';
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_HASH, "a file that is not the one described is refused first: hash");
    o = offer_for(p, "9.9.9"); o.sha256[5] = 'G';
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_VERSION, "an offer whose hash is not 64 hex digits is refused");
    o = offer_for(p, "9.9.9x");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_VERSION, "an offer whose version is not a version is refused");
    snprintf(rules_live, sizeof rules_live, "%s\\live.rules", g_scratch);
    write_text(rules_live, "# rules-version: 2026.1.1.1\n[rule]\nid = keep_me\ntitle = t\nlevel = low\nmatch = Image|endswith \\x.exe\n");
    p = in(g_fx, "fx-rules.dll");
    o = offer_for(p, "2099.1.1.1");
    CHECK(update_check_rules(p, &o, &a, "2026.1.1.1", rules_live) == SD_UPD_SIGNATURE && file_has(rules_live, "keep_me"),
          "an unsigned rules pack is refused, the rules in use are untouched");
    CHECK(!sd_same_signer(&none, &none), "nobody is not the same publisher as nobody");
    b = a; b.serial[0] = 0;
    CHECK(!sd_same_signer(&b, &b) && !sd_same_signer(&a, &b), "a publisher without a registration number is nobody's equal");
    b = a; sd_copy(b.serial, sizeof b.serial, "TEST-0002");
    CHECK(sd_same_signer(&a, &a) && !sd_same_signer(&a, &b), "the same name with another registration number is another publisher");

    if (!g_signed[0] || !exists(in(g_signed, "a-own.exe"))) {
        SKIP("the checks against signed files (no signed stand-ins here: they are made in the test VM)");
        return FINISH("update_test");
    }

    /* ---- who signed ---- */
    CHECK(sd_file_signer(in(g_signed, "a-own.exe"), &a, &err) == 0 && strcmp(a.org, "SD TEST ORG") == 0
          && strcmp(a.serial, "TEST-0001") == 0 && strcmp(a.country, "JP") == 0,
          "the signer of a-own.exe is read: \"%s\" %s %s (0x%08lx)", a.org, a.serial, a.country, err);
    CHECK(sd_file_signer(in(g_signed, "b-setup.exe"), &b, &err) == 0 && strcmp(b.org, "SD OTHER ORG") == 0, "b-setup.exe: \"%s\" %s", b.org, b.serial);
    CHECK(sd_file_signer(in(g_signed, "c-setup.exe"), &c, &err) == 0 && strcmp(c.org, "SD TEST ORG") == 0 && c.serial[0] == 0,
          "c-setup.exe: A's name, no registration number (\"%s\" \"%s\")", c.org, c.serial);
    {
        SdSigner ms;
        char win[MAX_PATH], exp[MAX_PATH + 20];
        GetWindowsDirectoryA(win, sizeof win);
        snprintf(exp, sizeof exp, "%s\\explorer.exe", win);
        if (sd_file_signer(exp, &ms, &err) == 0)
            CHECK(ms.org[0] && !sd_same_signer(&ms, &a) && !sd_same_signer(&a, &ms),
                  "a file Microsoft signed (\"%s\") is not this publisher's", ms.org);
        else SKIP("explorer.exe carries no signature of its own here (0x%08lx)", err);
    }

    /* ---- the installer ---- */
    p = in(g_signed, "a-setup.exe");
    o = offer_for(p, "9.9.9");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_OK, "signed by this program's publisher, the offered version, newer: taken");
    CHECK(update_check_installer(p, &o, &a, "9.9.9") == SD_UPD_NOT_NEWER, "the same version as here: not taken");
    CHECK(update_check_installer(p, &o, &a, "10.0.0") == SD_UPD_NOT_NEWER, "older than what is here: not taken (no way back)");
    CHECK(update_check_installer(p, &o, &b, "1.0.2") == SD_UPD_PUBLISHER, "this program signed by somebody else: publisher");
    CHECK(update_check_installer(p, &o, &none, "1.0.2") == SD_UPD_PUBLISHER, "this program's signer unknown: publisher");
    o = offer_for(p, "9.9.8");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_VERSION, "offered as 9.9.8 but the signed file says 9.9.9: version");
    p = in(g_signed, "b-setup.exe");
    o = offer_for(p, "9.9.9");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_PUBLISHER, "a valid signature of another organisation: publisher");
    p = in(g_signed, "c-setup.exe");
    o = offer_for(p, "9.9.9");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_PUBLISHER, "the right name without the registration number: publisher");
    p = in(g_signed, "a-setup-old.exe");
    o = offer_for(p, "0.0.1");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_NOT_NEWER, "a genuine but old installer (0.0.1): not taken");
    o = offer_for(p, "9.9.9");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_VERSION, "the old installer offered under a new number: version");
    p = in(g_signed, "a-other.exe");
    o = offer_for(p, "9.9.9");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_VERSION, "a signed file that is not an installer (sheepdog.exe): version");
    {
        /* one byte changed after signing */
        const char* t = in(g_scratch, "tampered.exe");
        FILE* f;
        long n;
        int ch;
        CopyFileA(in(g_signed, "a-setup.exe"), t, FALSE);
        f = fopen(t, "r+b");
        if (f) {
            fseek(f, 0, SEEK_END); n = ftell(f);
            fseek(f, n / 3, SEEK_SET); ch = fgetc(f);
            fseek(f, n / 3, SEEK_SET); fputc(ch ^ 0x55, f);
            fclose(f);
        }
        o = offer_for(t, "9.9.9");
        CHECK(update_check_installer(t, &o, &a, "1.0.2") == SD_UPD_SIGNATURE, "one byte changed after signing: signature");
        o = offer_for(in(g_signed, "a-setup.exe"), "9.9.9");
        CHECK(update_check_installer(t, &o, &a, "1.0.2") == SD_UPD_HASH, "...and with the genuine file's hash in the offer: hash");
    }

    /* ---- the rules pack ---- */
    p = in(g_signed, "a-rules.dll");
    o = offer_for(p, "2099.1.1.1");
    CHECK(update_check_rules(p, &o, &b, "2026.1.1.1", rules_live) == SD_UPD_PUBLISHER && file_has(rules_live, "keep_me"),
          "rules: this program signed by somebody else: publisher, nothing changed");
    CHECK(update_check_rules(p, &o, &a, "2099.1.1.1", rules_live) == SD_UPD_NOT_NEWER && file_has(rules_live, "keep_me"),
          "rules: the issue that is here already is not taken");
    CHECK(update_check_rules(p, &o, &a, "2099.1.1.2", rules_live) == SD_UPD_NOT_NEWER, "rules: an older issue is not taken");
    CHECK(update_check_rules(p, &o, &a, "2026.1.1.1", rules_live) == SD_UPD_OK, "rules: signed, newer: taken");
    CHECK(rules_peek_version(rules_live, ver, sizeof ver) && strcmp(ver, "2099.1.1.1") == 0 && !file_has(rules_live, "keep_me"),
          "rules: the file in use is now issue %s", ver);
    {
        char bak[MAX_PATH + 80], tmp[MAX_PATH + 80];
        SdRuleSet* rs = (SdRuleSet*)malloc(sizeof *rs);
        int n = rs ? rules_load(rules_live, rs) : -1;
        snprintf(bak, sizeof bak, "%s.bak", rules_live);
        snprintf(tmp, sizeof tmp, "%s.new", rules_live);
        CHECK(n > 10 && strcmp(rs->version, "2099.1.1.1") == 0, "rules: it loads (%d rules)", n);
        CHECK(file_has(bak, "keep_me"), "rules: the file that was in use is kept as .bak");
        CHECK(!exists(tmp), "rules: no .new file is left");
        free(rs);
    }
    write_text(rules_live, "[rule]\nid = no_version\ntitle = t\nlevel = low\nmatch = Image|endswith \\x.exe\n");
    CHECK(update_check_rules(p, &o, &a, "", rules_live) == SD_UPD_OK && !file_has(rules_live, "no_version"),
          "rules: rules that do not say their issue are older than any pack");
    write_text(rules_live, "# rules-version: 2026.1.1.1\n[rule]\nid = keep_me\ntitle = t\nlevel = low\nmatch = Image|endswith \\x.exe\n");
    p = in(g_signed, "b-rules.dll");
    o = offer_for(p, "2099.1.1.1");
    CHECK(update_check_rules(p, &o, &a, "2026.1.1.1", rules_live) == SD_UPD_PUBLISHER && file_has(rules_live, "keep_me"),
          "rules: a pack another organisation signed: publisher");
    p = in(g_signed, "a-rules-empty.dll");
    o = offer_for(p, "2099.1.1.2");
    CHECK(update_check_rules(p, &o, &a, "2026.1.1.1", rules_live) == SD_UPD_CONTENT && file_has(rules_live, "keep_me"),
          "rules: a signed pack with no usable rule in it: content, nothing changed");
    p = in(g_signed, "a-rules-mislabel.dll");
    o = offer_for(p, "2099.1.1.3");
    CHECK(update_check_rules(p, &o, &a, "2026.1.1.1", rules_live) == SD_UPD_CONTENT && file_has(rules_live, "keep_me"),
          "rules: the pack says 2099.1.1.3, the rules inside say another issue: content");
    CHECK(!exists(in(g_scratch, "live.rules.new")), "rules: a refused pack leaves no .new file");
    p = in(g_signed, "a-setup.exe");
    o = offer_for(p, "9.9.9");
    CHECK(update_check_rules(p, &o, &a, "2026.1.1.1", rules_live) == SD_UPD_VERSION, "rules: an installer offered as rules: version");
    p = in(g_signed, "a-rules.dll");
    o = offer_for(p, "2099.1.1.1");
    CHECK(update_check_installer(p, &o, &a, "1.0.2") == SD_UPD_VERSION, "a rules pack offered as an installer: version");

    return FINISH("update_test");
}
