/* Native HTTPS client over WinHTTP (no third-party deps). TLS verified by
 * default for https URLs. Used for enrollment and alert upload. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <winhttp.h>
#include <string.h>

#pragma comment(lib, "winhttp.lib")

void sd_join_url(char* out, int sz, const char* server, const char* path) {
    size_t n = strlen(server);
    int trailing = (n > 0 && server[n - 1] == '/');
    if (trailing && path[0] == '/') path++;          /* avoid double slash */
    else if (!trailing && path[0] != '/') { snprintf(out, sz, "%s/%s", server, path); return; }
    snprintf(out, sz, "%s%s", server, path);
}

int http_post_json(const char* url, const char* bearer, const char* body,
                   long* out_status, char* resp, int resp_sz) {
    return http_request_json("POST", url, bearer, body, out_status, resp, resp_sz);
}

static int http_do(const char* method, const char* url, const char* bearer,
                   const char* body, long* out_status, char* resp, int resp_sz,
                   HANDLE file, unsigned long max_bytes);

int http_request_json(const char* method, const char* url, const char* bearer,
                      const char* body, long* out_status, char* resp, int resp_sz) {
    return http_do(method, url, bearer, body, out_status, resp, resp_sz, INVALID_HANDLE_VALUE, 0);
}

/* GET url into a new file at `path` (replacing one that is there). 0 = the
 * server answered 200 and the whole body, at most max_bytes, is in the file.
 * Anything else leaves no file. */
int http_download(const char* url, const char* bearer, const char* path, unsigned long max_bytes, long* out_status) {
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    long status = 0;
    int rc;
    if (out_status) *out_status = 0;
    if (f == INVALID_HANDLE_VALUE) { sd_log("http: cannot write %s (err %lu)", path, GetLastError()); return -1; }
    rc = http_do("GET", url, bearer, NULL, &status, NULL, 0, f, max_bytes);
    CloseHandle(f);
    if (out_status) *out_status = status;
    if (rc != 0 || status != 200) { DeleteFileA(path); return -1; }
    return 0;
}

static int http_do(const char* method, const char* url, const char* bearer,
                   const char* body, long* out_status, char* resp, int resp_sz,
                   HANDLE file, unsigned long max_bytes) {
    wchar_t wurl[2048], whost[256], wpath[1600], wmeth[16];
    URL_COMPONENTS uc;
    HINTERNET hS = NULL, hC = NULL, hR = NULL;
    DWORD flags = 0, code = 0, sz = sizeof(DWORD);
    int rc = -1;
    if (!method) method = "POST";
    if (!MultiByteToWideChar(CP_UTF8, 0, method, -1, wmeth, 16)) return -1;

    if (out_status) *out_status = 0;
    if (resp && resp_sz > 0) resp[0] = 0;

    if (!MultiByteToWideChar(CP_UTF8, 0, url, -1, wurl, 2048)) return -1;

    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = whost; uc.dwHostNameLength = 256;
    uc.lpszUrlPath = wpath; uc.dwUrlPathLength = 1600;
    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) { sd_log("http: bad url %s", url); return -1; }

    hS = WinHttpOpen(L"sheepdog/" SD_WIDE(SD_VERSION), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hS) { sd_log("WinHttpOpen failed %lu", GetLastError()); goto done; }
    WinHttpSetTimeouts(hS, 10000, 10000, 15000, 30000);

    hC = WinHttpConnect(hS, whost, uc.nPort, 0);
    if (!hC) { sd_log("WinHttpConnect failed %lu", GetLastError()); goto done; }

    if (uc.nScheme == INTERNET_SCHEME_HTTPS) flags = WINHTTP_FLAG_SECURE;
    hR = WinHttpOpenRequest(hC, wmeth, wpath, NULL, WINHTTP_NO_REFERER,
                            WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hR) { sd_log("WinHttpOpenRequest failed %lu", GetLastError()); goto done; }
    {
        /* our API never redirects. Following one would hand this PC's key (the
         * Authorization header) to wherever the answer points. */
        DWORD never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(hR, WINHTTP_OPTION_REDIRECT_POLICY, &never, sizeof never);
    }

    WinHttpAddRequestHeaders(hR, L"Content-Type: application/json\r\n",
                             (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
    if (bearer && *bearer) {
        char h8[900];
        wchar_t hw[1024];
        snprintf(h8, sizeof h8, "Authorization: Bearer %s\r\n", bearer);
        if (MultiByteToWideChar(CP_UTF8, 0, h8, -1, hw, 1024))
            WinHttpAddRequestHeaders(hR, hw, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
    }

    {
        DWORD blen = body ? (DWORD)strlen(body) : 0;
        LPVOID bp = blen ? (LPVOID)body : WINHTTP_NO_REQUEST_DATA;
        if (!WinHttpSendRequest(hR, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                bp, blen, blen, 0)) {
            sd_log("http: send failed %lu", GetLastError()); goto done;
        }
    }
    if (!WinHttpReceiveResponse(hR, NULL)) { sd_log("http: recv failed %lu", GetLastError()); goto done; }

    WinHttpQueryHeaders(hR, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX);
    if (out_status) *out_status = (long)code;

    if (resp && resp_sz > 1) {
        DWORD avail = 0, got = 0;
        int off = 0;
        while (off < resp_sz - 1 && WinHttpQueryDataAvailable(hR, &avail) && avail > 0) {
            int chunk = (int)avail;
            if (chunk > resp_sz - 1 - off) chunk = resp_sz - 1 - off;
            if (!WinHttpReadData(hR, resp + off, chunk, &got) || got == 0) break;
            off += got;
        }
        resp[off] = 0;
    }
    if (file != INVALID_HANDLE_VALUE && code == 200) {
        static char buf[16384];     /* one download at a time (update.c) */
        unsigned long total = 0;
        DWORD avail = 0, got = 0, wrote = 0;
        for (;;) {
            if (!WinHttpQueryDataAvailable(hR, &avail)) { sd_log("http: download broke off (err %lu)", GetLastError()); goto done; }
            if (avail == 0) break;
            if (avail > sizeof buf) avail = sizeof buf;
            if (!WinHttpReadData(hR, buf, avail, &got)) { sd_log("http: download broke off (err %lu)", GetLastError()); goto done; }
            if (got == 0) break;
            total += got;
            if (total > max_bytes) { sd_log("http: the download is larger than the %lu bytes allowed", max_bytes); goto done; }
            if (!WriteFile(file, buf, got, &wrote, NULL) || wrote != got) { sd_log("http: write failed (err %lu)", GetLastError()); goto done; }
        }
    }
    rc = 0;
done:
    if (hR) WinHttpCloseHandle(hR);
    if (hC) WinHttpCloseHandle(hC);
    if (hS) WinHttpCloseHandle(hS);
    return rc;
}
