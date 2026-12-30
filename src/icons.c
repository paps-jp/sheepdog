/* icons.c - the pictures of the programs, for the organisation's contact.
 *
 * The contact's page at the management console lists the programs of this PC (the "apps"
 * command, upload.c). With a picture each they are recognised the way they are in the Start
 * menu. A picture leaves the PC only when that page asks for it by name ("apps icons <keys>"),
 * which it does while it is open and for pictures the console does not have yet.
 *
 * The monitoring process (SYSTEM) does not take pictures out of files itself: that is Windows
 * reading a file somebody else made, and it is done where it is done for the PC's own page -
 * in the tray, as the person who is signed in (fileicon.c). So:
 *
 *   the monitoring process   notes which files a picture is wanted of, and sets an event
 *   a tray                   wakes, asks which ("want", over ask.c's pipe), takes each picture
 *                            and hands it over ("icon <the .ico as base64> <place>")
 *   the monitoring process   keeps it for some minutes and sends it with the next "apps icons"
 *
 * With nobody signed in there is no tray and no picture; the console shows the program without
 * one. Whoever hands a picture over is somebody on this PC, not necessarily the tray: a picture
 * is taken only for a file that is wanted right now, only in the size and alphabet of what the
 * tray makes, and the console reads it as a picture of exactly that form or not at all
 * (server/app/icons.py). A picture says nothing about who made a program - the console shows
 * that beside it, from the signature. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <sddl.h>
#include "sheepdog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SD_ICON_EVENT           /* a test uses a name of its own */
#define SD_ICON_EVENT "Global\\sheepdog-icons"
#endif
#ifndef SD_ICON_OF
#define SD_ICON_OF sd_file_icon
#endif
/* SYSTEM and administrators everything; the people signed in may wait for it (SYNCHRONIZE) */
#define SD_ICON_SDDL   "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;IU)"
#define SD_ICON_WANTS  64
#define SD_ICON_KEEPS  96
#define SD_ICON_WANT_SECS 120       /* a picture nobody handed over in this long is not waited for */
#define SD_ICON_KEEP_SECS 900

typedef struct { char path[SD_APP_PATHSZ]; long long at; } IconWant;
typedef struct { char path[SD_APP_PATHSZ]; long long at; char* b64; } IconKeep;     /* b64 "" = there is none */

static IconWant g_want[SD_ICON_WANTS];
static int g_nwant;
static IconKeep g_keep[SD_ICON_KEEPS];
static int g_nkeep;
static HANDLE g_icon_evt;
static volatile LONG g_icon_state;      /* 0 = no lock yet, 1 = being made, 2 = ready */
static CRITICAL_SECTION g_icon_cs;

static void icons_lock(void) {
    if (InterlockedCompareExchange(&g_icon_state, 1, 0) == 0) {
        InitializeCriticalSection(&g_icon_cs);
        InterlockedExchange(&g_icon_state, 2);
    }
    while (g_icon_state != 2) Sleep(1);
    EnterCriticalSection(&g_icon_cs);
}

/* ---- pure part (tested) ---- */

/* What the console calls a program's picture: made from the program's place exactly as the list
 * names it (FNV-1a, 64 bits; server/app/icons.py makes the same from the same bytes). */
unsigned long long sd_icon_key(const char* path) {
    unsigned long long h = 14695981039346656037ULL;
    const unsigned char* p = (const unsigned char*)path;
    while (*p) { h ^= *p++; h *= 1099511628211ULL; }
    return h;
}

/* bytes as base64, with its end; returns the length (0 = no room) */
int sd_base64(const unsigned char* in, int len, char* out, int cap) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i, o = 0;
    if (len < 0 || cap < ((len + 2) / 3) * 4 + 1) { if (cap > 0) out[0] = 0; return 0; }
    for (i = 0; i + 2 < len; i += 3) {
        out[o++] = T[in[i] >> 2];
        out[o++] = T[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
        out[o++] = T[((in[i + 1] & 15) << 2) | (in[i + 2] >> 6)];
        out[o++] = T[in[i + 2] & 63];
    }
    if (i < len) {
        out[o++] = T[in[i] >> 2];
        if (i + 1 < len) {
            out[o++] = T[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
            out[o++] = T[(in[i + 1] & 15) << 2];
        } else {
            out[o++] = T[(in[i] & 3) << 4];
            out[o++] = '=';
        }
        out[o++] = '=';
    }
    out[o] = 0;
    return o;
}

/* 1 = text that can be a picture of the tray's making, as base64: its alphabet, whole groups of
 * four, and no longer than a picture of 64 dots a side */
int sd_icon_b64_ok(const char* s) {
    int n = 0;
    for (; s[n]; n++) {
        char c = s[n];
        if (n >= SD_ICON_B64_MAX) return 0;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=')) return 0;
    }
    return n >= 64 && n % 4 == 0;
}

static int want_find(const char* path) {
    int i;
    for (i = 0; i < g_nwant; i++) if (strcmp(g_want[i].path, path) == 0) return i;
    return -1;
}

static int keep_find(const char* path) {
    int i;
    for (i = 0; i < g_nkeep; i++) if (strcmp(g_keep[i].path, path) == 0) return i;
    return -1;
}

static void want_drop(int i) {
    g_want[i] = g_want[--g_nwant];
}

static void keep_drop(int i) {
    free(g_keep[i].b64);
    g_keep[i] = g_keep[--g_nkeep];
}

/* what is too old goes; with nothing wanted the trays are let sleep */
static void icons_tidy(long long now) {
    int i;
    for (i = g_nwant - 1; i >= 0; i--) if (now - g_want[i].at >= SD_ICON_WANT_SECS) want_drop(i);
    for (i = g_nkeep - 1; i >= 0; i--) if (now - g_keep[i].at >= SD_ICON_KEEP_SECS) keep_drop(i);
    if (!g_nwant && g_icon_evt) ResetEvent(g_icon_evt);
}

/* ---- the monitoring process ---- */

void icons_start(void) {
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    icons_lock();
    if (!g_icon_evt && ConvertStringSecurityDescriptorToSecurityDescriptorA(SD_ICON_SDDL, SDDL_REVISION_1, &sd, NULL)) {
        sa.nLength = sizeof sa; sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
        /* One that is there already is taken as it is: across an update a tray still holds the one
         * the service before this made. It only wakes the trays - what is wanted and what is taken
         * goes over the pipe (ask.c), which asks Windows who is at the other end. */
        g_icon_evt = CreateEventA(&sa, TRUE, FALSE, SD_ICON_EVENT);
        if (g_icon_evt) ResetEvent(g_icon_evt);
        LocalFree(sd);
    }
    LeaveCriticalSection(&g_icon_cs);
}

/* The picture of the program at `path`, as the tray handed it over: its base64 is put into `out`.
 * Returns 1 = there (out "" = this file has none), 0 = not there yet; it is wanted from now on. */
int icons_take(const char* path, char* out, int cap) {
    long long now = sd_unix_now();
    int i, got = 0;
    out[0] = 0;
    if (!path || !path[0] || (int)strlen(path) >= SD_APP_PATHSZ || strchr(path, '|') || strchr(path, '\n')) return 0;
    icons_lock();
    icons_tidy(now);
    i = keep_find(path);
    if (i >= 0) {
        if ((int)strlen(g_keep[i].b64) < cap) { strcpy(out, g_keep[i].b64); got = 1; }
    } else if (want_find(path) < 0 && g_nwant < SD_ICON_WANTS) {
        sd_copy(g_want[g_nwant].path, SD_APP_PATHSZ, path);
        g_want[g_nwant++].at = now;
    }
    if (g_nwant && g_icon_evt) SetEvent(g_icon_evt);
    LeaveCriticalSection(&g_icon_cs);
    return got;
}

/* For a tray that asks which pictures are wanted: the places, with '|' between them ("" = none).
 * Returns the length. */
int icons_wanted(char* out, int cap) {
    int i, len = 0;
    out[0] = 0;
    icons_lock();
    icons_tidy(sd_unix_now());
    for (i = 0; i < g_nwant; i++) {
        int n = (int)strlen(g_want[i].path);
        if (len + n + 2 >= cap) break;
        if (len) out[len++] = '|';
        memcpy(out + len, g_want[i].path, (size_t)n);
        len += n;
    }
    out[len] = 0;
    LeaveCriticalSection(&g_icon_cs);
    return len;
}

/* A picture handed over for the file at `path` ("-" = it has none). 0 = kept; -1 = not wanted,
 * or not a picture of the tray's making. */
int icons_put(const char* path, const char* b64) {
    int i, rc = -1, none = b64 && strcmp(b64, "-") == 0;
    if (!path || !b64 || (!none && !sd_icon_b64_ok(b64))) return -1;
    icons_lock();
    i = want_find(path);
    if (i >= 0) {
        IconKeep* k;
        int j = keep_find(path);
        want_drop(i);
        if (j < 0 && g_nkeep >= SD_ICON_KEEPS) {
            int old = 0;
            for (j = 1; j < g_nkeep; j++) if (g_keep[j].at < g_keep[old].at) old = j;
            keep_drop(old);
            j = -1;
        }
        if (j < 0) { j = g_nkeep++; memset(&g_keep[j], 0, sizeof g_keep[j]); sd_copy(g_keep[j].path, SD_APP_PATHSZ, path); }
        k = &g_keep[j];
        free(k->b64);
        k->b64 = _strdup(none ? "" : b64);
        k->at = sd_unix_now();
        if (k->b64) rc = 0; else keep_drop(j);
    }
    if (!g_nwant && g_icon_evt) ResetEvent(g_icon_evt);
    LeaveCriticalSection(&g_icon_cs);
    return rc;
}

/* tests: forget everything */
void icons_reset(void) {
    icons_lock();
    while (g_nkeep) keep_drop(0);
    g_nwant = 0;
    if (g_icon_evt) ResetEvent(g_icon_evt);
    LeaveCriticalSection(&g_icon_cs);
}

/* ---- the tray ---- */

/* One round: ask the monitoring process which pictures it wants, take them, hand them over.
 * Returns how many were handed over, -1 = nobody answered (no monitoring process, or an older one). */
int icons_feed_once(void) {
    char* list = (char*)malloc(SD_ICON_WANTS * (SD_APP_PATHSZ + 1) + 8);
    char* req = (char*)malloc(SD_ICON_B64_MAX + SD_APP_PATHSZ + 16);
    char ans[64];
    char *p, *next;
    int n = -1;
    if (list && req && sd_ask("want", list, SD_ICON_WANTS * (SD_APP_PATHSZ + 1) + 8) >= 1 && list[0] == '+') {
        n = 0;
        for (p = list + 1; p && *p; p = next) {
            unsigned char* ico;
            int len = 0, at;
            next = strchr(p, '|');
            if (next) *next++ = 0;
            ico = SD_ICON_OF(p, &len);
            at = snprintf(req, 8, "icon ");
            if (ico && len > 0 && sd_base64(ico, len, req + at, SD_ICON_B64_MAX + 1) > 0) at += (int)strlen(req + at);
            else req[at++] = '-';
            free(ico);
            snprintf(req + at, (size_t)SD_APP_PATHSZ + 8, " %s", p);
            if (sd_ask(req, ans, sizeof ans) >= 1 && ans[0] == '+') n++;
        }
    }
    free(list); free(req);
    return n;
}

static DWORD WINAPI icons_feed_thread(LPVOID arg) {
    HANDLE ev = NULL;
    (void)arg;
    for (;;) {
        if (!ev) ev = OpenEventA(SYNCHRONIZE, FALSE, SD_ICON_EVENT);
        if (!ev) { Sleep(30000); continue; }                /* no monitoring process yet, or an older one */
        if (WaitForSingleObject(ev, INFINITE) != WAIT_OBJECT_0) { CloseHandle(ev); ev = NULL; Sleep(30000); continue; }
        if (icons_feed_once() < 0) { CloseHandle(ev); ev = NULL; Sleep(30000); continue; }   /* the service went (an update): find the new one's */
        Sleep(1500);                                        /* another tray may have been quicker; not a loop that spins */
    }
}

void icons_feed_start(void) {
    static volatile LONG started;
    HANDLE t;
    if (InterlockedCompareExchange(&started, 1, 0) != 0) return;
    t = CreateThread(NULL, 0, icons_feed_thread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

/* ---- as a part (modules.c): what a tray asks over the pipe of ask.c ---- */
/* "want": a tray, woken by the event above, asks which programs' pictures are waited for */
static int icons_ask_want(const SdAsk* a, char* out, int cap) {
    int len;
    (void)a;
    out[0] = '+';
    len = icons_wanted(out + 1, cap - 4);
    strcpy(out + 1 + len, "\n");
    return len + 2;
}
/* "icon <b64> <place>": a picture of one of them, taken by the tray as the person signed in */
static int icons_ask_icon(const SdAsk* a, char* out, int cap) {
    const char* sp = strchr(a->what, ' ');
    char* b64 = sp ? (char*)malloc((size_t)(sp - a->what) + 1) : NULL;
    int rc = -1;
    if (b64) {
        memcpy(b64, a->what, (size_t)(sp - a->what));
        b64[sp - a->what] = 0;
        rc = icons_put(sp + 1, b64);
        free(b64);
    }
    return snprintf(out, (size_t)cap, "%c\n", rc == 0 ? '+' : '-');
}
static const SdAskVerb ICONS_ASKS[] = {
    { "want", SD_ASK_SAY, icons_ask_want },
    { "icon", SD_ASK_TAKE, icons_ask_icon },
    { NULL, 0, NULL }
};
const SdModule sd_mod_icons = { "icons", icons_start, NULL, NULL, NULL, NULL, ICONS_ASKS };
