/* The local alert file (src/sink.c) must not grow without limit: with a tiny
 * limit, two threads write 800 alerts. */
#define SD_ALERTS_MAX_BYTES 3000L
#define status_note_alert test_note_alert      /* what turns the icon red: counted here */
#include "../../src/sink.c"
#include "t.h"
static int g_noted;
void test_note_alert(const char* level) { if (_stricmp(level, "high") == 0) g_noted++; }

static SdSink g_s; static SdRule g_r; static SdEvent g_e;
static DWORD WINAPI writer(LPVOID a) { int i; (void)a; for (i = 0; i < 400; i++) sink_emit(&g_s, &g_r, &g_e); return 0; }
static long fsize(const char* p) { FILE* f = fopen(p, "rb"); long n; if (!f) return -1; fseek(f, 0, SEEK_END); n = ftell(f); fclose(f); return n; }
static int whole_lines(const char* p, int* count) {
    FILE* f = fopen(p, "rb"); char line[8192]; int ok = 1;
    *count = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        size_t n = strlen(line);
        (*count)++;
        if (n < 3 || line[0] != '{' || line[n - 2] != '}' || line[n - 1] != '\n') ok = 0;
    }
    fclose(f);
    return ok;
}

int main(int argc, char** argv) {
    char path[MAX_PATH], old[MAX_PATH];
    HANDLE t[2];
    int c1 = 0, c2 = 0, ok1, ok2;
    long n1, n2;
    if (argc < 2) { printf("usage: sink_test <scratch dir>\n"); return 2; }
    printf("sink_test\n");
    snprintf(path, sizeof path, "%s\\sink-alerts.jsonl", argv[1]);
    snprintf(old, sizeof old, "%s.old", path);
    DeleteFileA(path); DeleteFileA(old);
    memset(&g_r, 0, sizeof g_r); memset(&g_e, 0, sizeof g_e);
    sd_copy(g_r.id, sizeof g_r.id, "t_rule"); sd_copy(g_r.title, sizeof g_r.title, "rotation test");
    sd_copy(g_r.level, sizeof g_r.level, "low");
    sd_copy(g_e.host, sizeof g_e.host, "PC"); sd_copy(g_e.time, sizeof g_e.time, "2026-12-25T00:00:00Z");

    CHECK(sink_open(&g_s, path, 0) == 0, "the alert file opens");
    t[0] = CreateThread(NULL, 0, writer, NULL, 0, NULL);
    t[1] = CreateThread(NULL, 0, writer, NULL, 0, NULL);
    WaitForMultipleObjects(2, t, TRUE, INFINITE);
    sink_close(&g_s);

    n1 = fsize(path); n2 = fsize(old);
    ok1 = whole_lines(path, &c1); ok2 = whole_lines(old, &c2);
    CHECK(n1 >= 0 && n1 <= 3000 + 400, "the current file stays near the limit (%ld bytes, limit 3000)", n1);
    CHECK(n2 > 0 && n2 <= 3000 + 400, "one older generation is kept (%ld bytes)", n2);
    CHECK(ok1 && ok2, "every line in both files is a whole alert (%d + %d lines)", c1, c2);
    sink_open(&g_s, path, 0);
    CHECK(g_s.bytes == n1, "reopening continues the size count (%ld of %ld)", g_s.bytes, n1);
    sink_close(&g_s);
    DeleteFileA(path); DeleteFileA(old);

    /* a private rule is written down like any other, and the icon hears nothing of it */
    sd_copy(g_r.level, sizeof g_r.level, "high");
    sink_open(&g_s, path, 0);
    sink_emit(&g_s, &g_r, &g_e);
    CHECK(g_noted == 1, "an important detection turns the icon red");
    g_r.priv = 1;
    sink_emit(&g_s, &g_r, &g_e);
    sink_close(&g_s);
    whole_lines(path, &c1);
    CHECK(g_noted == 1 && c1 == 2, "a private one does not, and is in the administrators' file all the same (%d lines)", c1);
    g_r.priv = 0;
    sd_copy(g_r.level, sizeof g_r.level, "low");
    DeleteFileA(path);

    /* what goes to the server is always whole JSON in valid UTF-8 */
    {
        static char js[SD_ALERT_JSON_MAX];
        static SdEvent big;
        int n, i, q = 0, bad = 0;
        g_r.priv = 1;
        sd_format_alert_json(js, sizeof js, &g_r, &g_e);
        CHECK(strstr(js, ",\"private\":true,\"fields\":{") != NULL, "what a private rule found says so to the server");
        g_r.priv = 0;
        sd_format_alert_json(js, sizeof js, &g_r, &g_e);
        CHECK(!strstr(js, "\"private\""), "...and nothing else does");
        memset(&big, 0, sizeof big);
        sd_copy(big.host, sizeof big.host, "PC"); sd_copy(big.time, sizeof big.time, "2026-12-25T00:00:00Z");
        big.field_count = 2;
        sd_copy(big.fields[0].name, sizeof big.fields[0].name, "CommandLine");
        /* "\xE6\x97\xA5" (one character) cut after its second byte, and a lone Shift-JIS byte */
        sd_copy(big.fields[0].value, sizeof big.fields[0].value, "ok \x93 \xE6\x97\xA5 \xE6\x97");
        sd_copy(big.fields[1].name, sizeof big.fields[1].name, "Image");
        sd_copy(big.fields[1].value, sizeof big.fields[1].value, "C:\\x.exe");
        n = sd_format_alert_json(js, sizeof js, &g_r, &big);
        for (i = 0; i < n; ) {
            int l = utf8_len((const unsigned char*)js + i);
            if (l == 0) { bad++; i++; } else i += l;
        }
        CHECK(bad == 0 && strstr(js, "\\ufffd") && strstr(js, "\xE6\x97\xA5") && n > 2 && strcmp(js + n - 3, "\"}}") == 0,
              "a value cut in the middle of a character goes out as valid UTF-8");
        /* a rule made from someone else's: every match names its author (its licence asks for that) */
        CHECK(!strstr(js, "rule_author"), "a rule of our own names no author");
        sd_copy(g_r.author, sizeof g_r.author, "A. Person (\"Some\" Lab)");
        n = sd_format_alert_json(js, sizeof js, &g_r, &big);
        CHECK(strstr(js, "\"rule_author\":\"A. Person (\\\"Some\\\" Lab)\"") && strcmp(js + n - 3, "\"}}") == 0,
              "a rule that names its author: the author goes out with the alert");
        g_r.author[0] = 0;

        big.field_count = SD_MAX_FIELDS;
        for (i = 0; i < SD_MAX_FIELDS; i++) {
            snprintf(big.fields[i].name, sizeof big.fields[i].name, "F%d", i);
            memset(big.fields[i].value, '"', sizeof big.fields[i].value - 1);    /* every byte doubles when escaped */
            big.fields[i].value[sizeof big.fields[i].value - 1] = 0;
        }
        n = sd_format_alert_json(js, sizeof js, &g_r, &big);
        for (i = 0, q = 0; i < n; i++) { if (js[i] == '\\') { i++; continue; } if (js[i] == '"') q++; }
        CHECK(n < (int)sizeof js - 1 && n > 20000 && strcmp(js + n - 3, "\"}}") == 0 && q % 2 == 0,
              "an event too large for one alert is cut at a field, not in the middle of the JSON (%d bytes)", n);
    }
    return FINISH("sink_test");
}
