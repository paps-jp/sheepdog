#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdarg.h>

void sd_copy(char* dst, int dstsz, const char* src) {
    int i = 0;
    if (dstsz <= 0) return;
    if (src) {
        for (; src[i] && i < dstsz - 1; i++) dst[i] = src[i];
    }
    dst[i] = 0;
}

/* This PC's name as UTF-8 ("unknown" when Windows does not say). The ...A call gives the name
 * in the PC's own code page: a Japanese name would then be bytes no JSON reader takes. */
void sd_computer_name(char* out, int outsz) {
    wchar_t w[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
    if (outsz <= 0) return;
    if (!GetComputerNameW(w, &n) || !WideCharToMultiByte(CP_UTF8, 0, w, -1, out, outsz, NULL, NULL) || !out[0])
        sd_copy(out, outsz, "unknown");
}

int sd_striequals(const char* a, const char* b) {
    return _stricmp(a, b) == 0;
}

/* case-insensitive substring test (ASCII fold) */
int sd_stristr(const char* hay, const char* needle) {
    size_t nl;
    const char* p;
    if (!hay || !needle) return 0;
    if (!*needle) return 1;
    nl = strlen(needle);
    for (p = hay; *p; ++p) {
        if (_strnicmp(p, needle, nl) == 0) return 1;
    }
    return 0;
}

int sd_stristarts(const char* hay, const char* pre) {
    size_t pl = strlen(pre);
    if (strlen(hay) < pl) return 0;
    return _strnicmp(hay, pre, pl) == 0;
}

int sd_striends(const char* hay, const char* suf) {
    size_t hl = strlen(hay), sl = strlen(suf);
    if (sl > hl) return 0;
    return _strnicmp(hay + hl - sl, suf, sl) == 0;
}

void sd_now_iso8601(char* out, int out_sz) {
    SYSTEMTIME st;
    GetSystemTime(&st);
    snprintf(out, out_sz, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}

/* The string value of a key of the top-level object: 1 = found (out may be ""), 0 = not there,
 * or its value is not a string.
 *
 * The text is walked as JSON - strings are skipped whole, and only a string followed by a colon
 * at the first level is a key - so a *value* that happens to read like a key ("upd_version" as
 * somebody's name) is never taken for one, and neither is a key inside a nested object. Escapes
 * are undone (\uXXXX becomes UTF-8); a control character in the value becomes a space, so what
 * is read can go into a log line or a file of one line per entry as it is. */
static int json_hex4(const char* p) {
    int i, v = 0;
    for (i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= c - '0';
        else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
        else return -1;
    }
    return v;
}
static const char* json_ws(const char* p) { while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++; return p; }
/* p is on the opening quote: the closing one, or NULL when the string does not end */
static const char* json_string_end(const char* p) {
    for (p++; *p && *p != '"'; p++) if (*p == '\\' && p[1]) p++;
    return *p == '"' ? p : NULL;
}
int sd_json_str(const char* json, const char* key, char* out, int outsz) {
    const char* p = json;
    size_t kl;
    int depth = 0;
    if (outsz > 0) out[0] = 0;
    if (!json || !key || outsz <= 0) return 0;
    kl = strlen(key);
    while (*p) {
        if (*p == '"') {
            const char* e = json_string_end(p);
            const char* q;
            if (!e) return 0;
            q = json_ws(e + 1);
            if (*q != ':') { p = e + 1; continue; }             /* a value: skipped whole */
            if (depth == 1 && (size_t)(e - (p + 1)) == kl && memcmp(p + 1, key, kl) == 0) {
                int o = 0;
                q = json_ws(q + 1);
                if (*q != '"') return 0;
                for (q++; *q && *q != '"'; q++) {
                    unsigned cp = (unsigned char)*q;
                    if (*q == '\\' && q[1]) {
                        q++;
                        switch (*q) {
                            case 'n': case 'r': case 't': case 'b': case 'f': cp = ' '; break;
                            case 'u': {
                                int hi = json_hex4(q + 1);
                                if (hi < 0) { cp = '?'; break; }
                                q += 4;
                                cp = (unsigned)hi;
                                if (hi >= 0xD800 && hi <= 0xDBFF && q[1] == '\\' && q[2] == 'u') {
                                    int lo = json_hex4(q + 3);
                                    if (lo >= 0xDC00 && lo <= 0xDFFF) { cp = 0x10000 + (((unsigned)hi - 0xD800) << 10) + ((unsigned)lo - 0xDC00); q += 6; }
                                }
                                if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD;      /* half a pair */
                                break;
                            }
                            default: cp = (unsigned char)*q;                        /* \" \\ \/ */
                        }
                        if (cp < 0x20 || cp == 0x7f) cp = ' ';
                        if (cp >= 0x80) {                       /* came from \uXXXX: write it as UTF-8, whole or not at all */
                            int need = cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
                            if (o + need > outsz - 1) break;
                            if (need == 2) { out[o++] = (char)(0xC0 | (cp >> 6)); }
                            else if (need == 3) { out[o++] = (char)(0xE0 | (cp >> 12)); out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F)); }
                            else { out[o++] = (char)(0xF0 | (cp >> 18)); out[o++] = (char)(0x80 | ((cp >> 12) & 0x3F)); out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F)); }
                            out[o++] = (char)(0x80 | (cp & 0x3F));
                            continue;
                        }
                    } else if (cp < 0x20 || cp == 0x7f) cp = ' ';
                    if (o >= outsz - 1) break;
                    out[o++] = (char)cp;
                }
                out[o] = 0;
                return 1;
            }
            p = q + 1;                                          /* another key: on to its value */
            continue;
        }
        if (*p == '{' || *p == '[') depth++;
        else if (*p == '}' || *p == ']') depth--;
        p++;
    }
    return 0;
}

void sd_json_escape(char* out, int outsz, const char* in) {
    int o = 0;
    if (outsz <= 0) return;
    for (; in && *in && o < outsz - 3; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = (char)c; }
        else if (c < 0x20)         out[o++] = ' ';     /* no control characters */
        else                       out[o++] = (char)c;
    }
    out[o] = 0;
}

/* Text that comes from somewhere else, made fit to show: whole UTF-8 characters only (a stray or
 * cut byte is left out), control characters become spaces, no spaces at either end, cut to fit. */
void sd_clean_utf8(const char* in, char* out, int outsz) {
    const unsigned char* p = (const unsigned char*)(in ? in : "");
    int o = 0;
    if (outsz <= 0) return;
    while (*p) {
        unsigned c = *p;
        int n = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0, k;
        if (n == 0) { p++; continue; }
        for (k = 1; k < n; k++) if ((p[k] & 0xC0) != 0x80) break;
        if (k < n) { p++; continue; }
        if (o + n > outsz - 1) break;
        if (c < 0x20 || c == 0x7f) { if (o) out[o++] = ' '; }
        else if (c == ' ' && !o) { /* nothing in front yet */ }
        else for (k = 0; k < n; k++) out[o++] = (char)p[k];
        p += n;
    }
    while (o > 0 && out[o - 1] == ' ') o--;
    out[o] = 0;
}

static char g_log_path[MAX_PATH];
static CRITICAL_SECTION g_log_cs;
static int g_log_cs_ready;

/* Also append every log line to this file (a service has no stderr to read).
 * Kept small: at 1 MB the file becomes <path>.old and a new one starts. */
const char* sd_log_path(void) { return g_log_path; }

void sd_log_to(const char* path) {
    if (!g_log_cs_ready) { InitializeCriticalSection(&g_log_cs); g_log_cs_ready = 1; }
    sd_copy(g_log_path, sizeof g_log_path, path);
}

void sd_log(const char* fmt, ...) {
    char ts[32];
    char line[2048];
    va_list ap;
    sd_now_iso8601(ts, sizeof ts);
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    line[sizeof line - 1] = 0;
    /* One entry is one line, whatever it quotes (an answer of the server, a name): a line break
     * in it would let it write entries of its own, and the end of this file is what
     * "send diagnostic information" shows the administrators. */
    { char* c; for (c = line; *c; c++) if ((unsigned char)*c < 0x20 || *c == 0x7f) *c = ' '; }
    fprintf(stderr, "[%s] %s\n", ts, line);
    if (g_log_path[0]) {
        FILE* f;
        WIN32_FILE_ATTRIBUTE_DATA fa;
        EnterCriticalSection(&g_log_cs);
        if (GetFileAttributesExA(g_log_path, GetFileExInfoStandard, &fa) && fa.nFileSizeLow > 1024 * 1024) {
            char old[MAX_PATH + 8];
            snprintf(old, sizeof old, "%s.old", g_log_path);
            MoveFileExA(g_log_path, old, MOVEFILE_REPLACE_EXISTING);
        }
        f = fopen(g_log_path, "ab");
        if (f) { fprintf(f, "[%s] %s\r\n", ts, line); fclose(f); }
        LeaveCriticalSection(&g_log_cs);
    }
}
