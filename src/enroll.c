/* `sheepdog enroll --server <url> --token <code>` and the setup window:
 * register with the console, receive a per-agent API key, persist it. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <wtsapi32.h>
#include <bcrypt.h>
#include <string.h>

#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "bcrypt.lib")

/* The person logged on at the screen. Setup runs elevated, possibly with a
 * different administrator's credentials, so the process owner is the wrong
 * answer; the session's user is the one who uses this PC. */
static void session_user_utf8(char* out, int outsz) {
    LPWSTR w = NULL;
    DWORD bytes = 0;
    out[0] = 0;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
                                    WTSUserName, &w, &bytes) && w) {
        WideCharToMultiByte(CP_UTF8, 0, w, -1, out, outsz, NULL, NULL);
        out[outsz - 1] = 0;
        WTSFreeMemory(w);
    }
}

static char g_terms[20];
static int  g_share = -1;
void enroll_consent(const char* terms, int share) {
    sd_copy(g_terms, sizeof g_terms, terms ? terms : "");
    g_share = share;
}

/* ,"terms":"...","share":"1": what was agreed to, or nothing (scripted roll-out). An older server ignores it. */
static void consent_json(char* out, int outsz) {
    out[0] = 0;
    if (g_terms[0]) snprintf(out, outsz, ",\"terms\":\"%s\"%s", g_terms, g_share < 0 ? "" : g_share ? ",\"share\":\"1\"" : ",\"share\":\"0\"");
}

static void to_hex(const unsigned char* b, int n, char* out) {
    int i;
    for (i = 0; i < n; i++) snprintf(out + i * 2, 3, "%02x", b[i]);
}

/* Used without registering: nothing is asked of the server and nothing is told to it here. The
 * PC gives itself a number, by which it asks for updates (upload.c). One it has already is kept. */
static int agent_local(const char* server) {
    unsigned char r[32];
    char was[512], key[256];
    int rc;
    if (state_load(was, sizeof was, key, sizeof key) != 0 || !sd_key_is_local(key)) {
        if (BCryptGenRandom(NULL, r, sizeof r, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
            sd_log("setup: no random number to be had");
            return SD_ENROLL_OTHER;
        }
        strcpy(key, SD_LOCAL_KEY);
        to_hex(r, sizeof r, key + sizeof SD_LOCAL_KEY - 1);
    }
    rc = state_save(server, key) == 0 ? 0 : SD_ENROLL_SAVE;
    SecureZeroMemory(key, sizeof key);
    if (rc == 0) sd_log("used without registering: what is found stays on this PC; updates come from %s", server);
    return rc;
}

int agent_enroll(const char* server, const char* token) {
    char host[128], user[256];
    char etok[300], ehost[280], euser[520];
    char hw[SD_DEVICE_ID_LEN + 1], os_id[SD_DEVICE_ID_LEN + 1];
    char url[1200], body[1700], agreed[64], resp[2048], key[256];
    long status = 0;

    if (!server || !*server || !token || !*token) {
        sd_log("enroll: --server <url> and --token <code> are required");
        return SD_ENROLL_ARGS;
    }
    if (strcmp(token, SD_LOCAL_TOKEN) == 0) return agent_local(server);
    sd_computer_name(host, sizeof host);
    /* whose PC it is, for an organization's list. One's own PC has nobody to tell it to: not sent */
    user[0] = 0;
    if (g_share < 0) session_user_utf8(user, sizeof user);

    /* the code is typed by a person: never trust it to be JSON-safe */
    sd_json_escape(etok, sizeof etok, token);
    sd_json_escape(ehost, sizeof ehost, host);
    sd_json_escape(euser, sizeof euser, user);
    /* which machine this is: registering again then keeps this PC's line on the server's list */
    sd_device_ids(hw, os_id);
    consent_json(agreed, sizeof agreed);
    snprintf(body, sizeof body,
             "{\"token\":\"%s\",\"hostname\":\"%s\",\"os\":\"Windows\",\"version\":\"%s\",\"user\":\"%s\","
             "\"hw\":\"%s\",\"os_id\":\"%s\"%s}",
             etok, ehost, SD_VERSION, euser, hw, os_id, agreed);
    sd_join_url(url, sizeof url, server, "/api/v1/enroll");

    if (http_post_json(url, NULL, body, &status, resp, sizeof resp) != 0) {
        sd_log("enroll: network error contacting %s", server);
        return SD_ENROLL_NET;
    }
    if (status != 200) {
        /* 401/422: the answer may repeat what was sent (the code) - it is not written down */
        if (status == 401 || status == 422) sd_log("enroll: server returned %ld (the code was not accepted)", status);
        else sd_log("enroll: server returned %ld: %.200s", status, resp);
        /* 401 = wrong/expired code, 422 = not shaped like a code at all */
        return (status == 401 || status == 422) ? SD_ENROLL_REJECTED : SD_ENROLL_OTHER;
    }
    if (!sd_json_str(resp, "agent_key", key, sizeof key)) {
        /* not the body: an answer we could not read may still carry the key */
        sd_log("enroll: the server answered %ld without an agent_key (%d bytes)", status, (int)strlen(resp));
        return SD_ENROLL_OTHER;
    }
    if (state_save(server, key) != 0) return SD_ENROLL_SAVE;

    sd_log("enrolled OK. host=%s server=%s. run 'sheepdog console' or install the service.", host, server);
    return 0;
}

/* ---- one's own PC: registered on a page instead of with a code ---- */

/* SHA-256 of a text, as hex. 0 = done */
static int text_sha256(const char* text, char out[SD_START_ID + 1]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    unsigned char d[32];
    int ok = 0;
    out[0] = 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) return -1;
    if (BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) >= 0
        && BCryptHashData(h, (PUCHAR)text, (ULONG)strlen(text), 0) >= 0
        && BCryptFinishHash(h, d, sizeof d, 0) >= 0) ok = 1;
    if (h) BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (ok) to_hex(d, sizeof d, out);
    return ok ? 0 : -1;
}

int start_new(char secret[SD_START_SECRET + 1], char id[SD_START_ID + 1], char number[5]) {
    unsigned char r[SD_START_SECRET / 2];
    unsigned first = 0;
    secret[0] = id[0] = number[0] = 0;
    if (BCryptGenRandom(NULL, r, sizeof r, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        sd_log("setup: no random number to be had");
        return -1;
    }
    to_hex(r, sizeof r, secret);
    if (text_sha256(secret, id) != 0 || sscanf(id, "%8x", &first) != 1) { secret[0] = id[0] = 0; return -1; }
    snprintf(number, 5, "%04u", first % 10000);     /* the page makes the same one (start.py number()) */
    return 0;
}

/* The address goes onto a command line, inside quotes: only what an address is made of. */
int start_url(char* out, int outsz, const char* server, const char* id, int org) {
    char path[SD_START_ID + 16];
    const char* p;
    out[0] = 0;
    if (!sd_server_is_safe(server) || strlen(id) != SD_START_ID) return -1;
    for (p = server; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || strchr("-._:/[]", *p))) return -1;
    snprintf(path, sizeof path, "/start/%s%s", id, org ? "/org" : "");
    if (strlen(server) + strlen(path) + 1 > (size_t)outsz) return -1;
    sd_join_url(out, outsz, server, path);
    return 0;
}

int start_ready(const char* server, const char* id) {
    char url[1200], body[SD_START_ID + 16], resp[256], yes[8];
    long status = 0;
    sd_join_url(url, sizeof url, server, "/api/v1/start");
    snprintf(body, sizeof body, "{\"id\":\"%s\"}", id);
    if (http_post_json(url, NULL, body, &status, resp, sizeof resp) != 0) return 0;     /* asked again in a moment */
    if (status == 404 || status == 405) return -1;
    return status == 200 && sd_json_str(resp, "ready", yes, sizeof yes) && strcmp(yes, "1") == 0;
}
