/* Registering on a page, in the setup window (src/enroll.c start_*): the secret and what is shown of it, the
 * address of the page, and what the server's answers mean. No network: the asking is replaced. */
#include "../../src/sheepdog.h"
static int  g_rc, g_posts;
static long g_status;
static char g_answer[256], g_url[1300], g_body[2000];
static int test_post(const char* url, const char* bearer, const char* body, long* status, char* resp, int sz) {
    (void)bearer; g_posts++;
    sd_copy(g_url, sizeof g_url, url); sd_copy(g_body, sizeof g_body, body);
    *status = g_status; sd_copy(resp, sz, g_answer);
    return g_rc;
}
/* the registration is kept in here, not on this PC */
static char g_kept_server[512], g_kept_key[256];
static int  g_save_rc;
static int test_save(const char* server, const char* key) {
    if (g_save_rc) return g_save_rc;
    sd_copy(g_kept_server, sizeof g_kept_server, server); sd_copy(g_kept_key, sizeof g_kept_key, key);
    return 0;
}
static int test_load(char* server, int slen, char* key, int klen) {
    sd_copy(server, slen, g_kept_server); sd_copy(key, klen, g_kept_key);
    return g_kept_key[0] ? 0 : -1;
}
#define state_save test_save
#define state_load test_load
#define http_post_json test_post
#include "../../src/enroll.c"
#include "t.h"

static int ask(int rc, long status, const char* answer) {
    static const char ID[] = "ab";
    g_rc = rc; g_status = status; sd_copy(g_answer, sizeof g_answer, answer);
    return start_ready("https://c.example", ID);
}
static int hex(const char* s, int n) { return (int)strlen(s) == n && (int)strspn(s, "0123456789abcdef") == n; }

int main(void) {
    char s1[SD_START_SECRET + 1], s2[SD_START_SECRET + 1], id1[SD_START_ID + 1], id2[SD_START_ID + 1], n1[5], n2[5], h[SD_START_ID + 1], url[700];
    int i;
    printf("start_test\n");
    CHECK(text_sha256("abc", h) == 0 && strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0, "the hash is SHA-256, as the server makes it");
    CHECK(start_new(s1, id1, n1) == 0 && start_new(s2, id2, n2) == 0 && hex(s1, 32) && hex(id1, 64) && strcmp(s1, s2) != 0 && strcmp(id1, id2) != 0,
          "a secret of 128 bits, another one each time");
    CHECK(text_sha256(s1, h) == 0 && strcmp(h, id1) == 0 && strspn(n1, "0123456789") == 4 && strlen(n1) == 4, "what is shown of it is its hash, and a number of four digits (%s)", n1);

    memset(h, 'a', 64); h[64] = 0;
    CHECK(start_url(url, sizeof url, "https://console.example", h, 0) == 0 && strncmp(url, "https://console.example/start/aaaa", 34) == 0 && strlen(url) == 23 + 7 + 64, "the page's address");
    CHECK(start_url(url, sizeof url, "https://console.example", h, 1) == 0 && strcmp(url + 23 + 7 + 64, "/org") == 0, "...and the one that registers an organization");
    CHECK(start_url(url, sizeof url, "https://console.example/", h, 0) == 0 && strncmp(url, "https://console.example/start/aaaa", 34) == 0, "...also of a server written with a slash");
    CHECK(start_url(url, sizeof url, "http://127.0.0.1:8099", h, 0) == 0, "...and of this very PC (development)");
    {
        static const char* const BAD[] = { "http://console.example", "", "https://a.example\" /x \"", "https://a.example/a b", "https://a.example/%PATH%", "https://a.example/?a=1&b", "file:///c:/x", "https://a.example/\n" };
        for (i = 0; i < (int)(sizeof BAD / sizeof BAD[0]); i++)
            CHECK(start_url(url, sizeof url, BAD[i], h, 0) != 0 && !url[0], "an address that is not safe, or could be more than an address, opens nothing (#%d)", i);
    }
    CHECK(start_url(url, sizeof url, "https://console.example", "abc", 0) != 0, "nor does a hash that is none");
    CHECK(start_url(url, 40, "https://console.example", h, 0) != 0 && !url[0], "nor one that does not fit: it is not cut");

    CHECK(ask(0, 200, "{\"ready\":\"1\"}") == 1 && strcmp(g_url, "https://c.example/api/v1/start") == 0 && strcmp(g_body, "{\"id\":\"ab\"}") == 0,
          "registered on the page: go on (and only the hash is sent)");
    CHECK(ask(0, 200, "{\"ready\":\"0\"}") == 0, "not registered yet: wait");
    CHECK(ask(-1, 0, "") == 0 && ask(0, 502, "bad gateway") == 0 && ask(0, 429, "{}") == 0 && ask(0, 200, "") == 0 && ask(0, 200, "<html>\"ready\":\"1\"") == 0,
          "no answer, or not that answer: wait, it is asked again");
    CHECK(ask(0, 404, "{\"detail\":\"Not Found\"}") == -1, "a server that has no such page: said, not waited for");

    consent_json(h, sizeof h);
    CHECK(!h[0], "no window, nothing agreed to: nothing is said about it");
    enroll_consent("2026-12-30", -1); consent_json(h, sizeof h);
    CHECK(strcmp(h, ",\"terms\":\"2026-12-30\"") == 0, "an organization's PC: the licence, and no word about helping");
    enroll_consent("2026-12-30", 0); consent_json(h, sizeof h);
    CHECK(strcmp(h, ",\"terms\":\"2026-12-30\",\"share\":\"0\"") == 0, "the tick was left out: said as no");
    enroll_consent("2026-12-30", 1); consent_json(h, sizeof h);
    CHECK(strcmp(h, ",\"terms\":\"2026-12-30\",\"share\":\"1\"") == 0, "ticked: said as yes");
    g_rc = 0; g_status = 500; g_answer[0] = 0;      /* refused: nothing is saved on this PC */
    CHECK(agent_enroll("https://c.example", "code") == SD_ENROLL_OTHER && strstr(g_body, "\"user\":\"\"") && strstr(g_body, "\"share\":\"1\"}"),
          "one's own PC: the Windows user name is not sent");
    /* used without registering: a number of its own, and not a word to the server */
    g_posts = 0; g_kept_key[0] = 0;
    CHECK(agent_enroll("https://c.example", SD_LOCAL_TOKEN) == 0 && g_posts == 0 && strcmp(g_kept_server, "https://c.example") == 0
          && sd_key_is_local(g_kept_key) && hex(g_kept_key + 6, 64), "a number is made here; nothing is asked of the server (%s)", g_kept_key);
    { char was[256]; sd_copy(was, sizeof was, g_kept_key);
      CHECK(agent_enroll("https://c.example", SD_LOCAL_TOKEN) == 0 && strcmp(was, g_kept_key) == 0, "set up again: the same number"); }
    sd_copy(g_kept_key, sizeof g_kept_key, "KEY-of-a-registration");
    CHECK(agent_enroll("https://c.example", SD_LOCAL_TOKEN) == 0 && sd_key_is_local(g_kept_key), "a registration there was is given up for it");
    g_save_rc = -1;
    CHECK(agent_enroll("https://c.example", SD_LOCAL_TOKEN) == SD_ENROLL_SAVE, "not an administrator: said");
    g_save_rc = 0;
    return FINISH("start_test");
}
