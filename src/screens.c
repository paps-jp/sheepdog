/* screens.c - which programs capture the screen, as Windows notes it while they do.
 *
 * Windows writes a line into a trace of its own when a program begins to capture the screen. This
 * part reads which program it was, and hands that to capuse.c beside the camera and the microphone.
 * It never sees what was captured: the lines hold no picture, and nothing here looks at the screen.
 * To capture the screen is ordinary (meetings, support, making a manual), so nothing is told for
 * that alone: progseen.c asks for it, for a program without a signature that starts by itself.
 *
 *   Windows.Graphics.Capture   the service of Windows that hands out the pictures says for which
 *                              program it begins (also the Snipping Tool, most recorders)
 *   the copy of an output      the graphics kernel notes that one was made (DXGI desktop duplication;
 *                              remote control, other recorders)
 *   BitBlt from the screen     the oldest way. The window manager notes it, but it notes the same for
 *                              ordinary programs now and then: see sn_gdi
 *
 * Only these lines are asked for; Windows leaves the others out before they reach the trace.
 * That nothing was seen says nothing.
 *
 * Not on a PC that is used without registering (capuse_on). The session ends with the service. */
#define _CRT_SECURE_NO_WARNINGS
#define INITGUID
#include "sheepdog.h"
#include <evntrace.h>
#include <evntcons.h>
#include <stdlib.h>
#include <string.h>

#ifndef SN_SESSION                  /* a test has its own */
#define SN_SESSION L"sheepdog-screens"
#endif
#ifndef SN_SAW
#define SN_SAW sn_saw
#endif

static const GUID SN_SERVER = { 0x7d0cbd25, 0x390e, 0x524d, { 0x8c, 0x1e, 0x2a, 0x8e, 0x84, 0x60, 0x55, 0xc0 } };   /* Microsoft-Windows-Graphics-Capture-Server */
static const GUID SN_KERNEL = { 0x802ec45a, 0x1e99, 0x4b83, { 0x99, 0x20, 0x87, 0xc9, 0x82, 0x77, 0xba, 0x9d } };   /* Microsoft-Windows-DxgKrnl */
static const GUID SN_WINDOW = { 0x8c416c79, 0xd49b, 0x4f01, { 0xa4, 0x67, 0xe5, 0x6d, 0x3a, 0xa8, 0x23, 0x4c } };   /* Microsoft-Windows-Win32k */
#define SN_SERVER_BEGAN 1           /* { the program } */
#define SN_KERNEL_MADE  1073        /* (written by the program itself) */
#define SN_WINDOW_DREW  1           /* { the window, what } */

#define SN_AGAIN_MS   (10 * 60 * 1000ULL)   /* a program that goes on is handed over this often */
#define SN_PROGRAMS   64
#define SN_GDI_TIMES  5             /* so many moments... */
#define SN_GDI_APART  2000          /* ...each so long after the one before (ms) */
#define SN_GDI_WITHIN (2 * 3600 * 1000ULL)  /* ...within this time */

typedef struct { unsigned long pid; ULONGLONG told, first, last; int moments; } SnProgram;
static SnProgram g_sn[SN_PROGRAMS];         /* the reading thread alone */
static volatile LONG g_sn_stop;
static HANDLE g_sn_thread;
static TRACEHANDLE g_sn_reader = INVALID_PROCESSTRACE_HANDLE;

/* --------------------------- the pure part (tested) --------------------------- */

static SnProgram* sn_program(unsigned long pid, ULONGLONG now) {
    int i, old = 0;
    for (i = 0; i < SN_PROGRAMS; i++) {
        if (g_sn[i].pid == pid) return &g_sn[i];
        if (g_sn[i].last < g_sn[old].last) old = i;
    }
    memset(&g_sn[old], 0, sizeof g_sn[old]);
    g_sn[old].pid = pid;
    g_sn[old].last = now;
    return &g_sn[old];
}

/* This program captures the screen now: is it to be handed over? */
static int sn_due(unsigned long pid, ULONGLONG now) {
    SnProgram* p = sn_program(pid, now);
    p->last = now;
    if (p->told && now - p->told < SN_AGAIN_MS) return 0;
    p->told = now ? now : 1;
    return 1;
}

/* One line of the old way. Is it a capture? An ordinary program causes one now and then; one that
 * records the screen or looks at it all day causes one after the other. So: several moments in two hours.
 * (Seen in a test machine: one line in three minutes from seven programs that were used all the time.) */
static int sn_gdi(unsigned long pid, ULONGLONG now) {
    SnProgram* p = sn_program(pid, now);
    if (p->moments && now - p->first > SN_GDI_WITHIN) p->moments = 0;
    if (p->moments && now - p->last < SN_GDI_APART) return 0;
    if (!p->moments) p->first = now;
    p->last = now;
    if (++p->moments < SN_GDI_TIMES) return 0;
    p->moments = 0;
    return 1;
}

/* Which program a line is about. 0 = it is not about a capture. *old: it is the old way */
static unsigned long sn_read(const GUID* who, int id, unsigned long by, const unsigned char* d, int n, int* old) {
    unsigned long v = 0;
    *old = 0;
    if (IsEqualGUID(who, &SN_SERVER) && id == SN_SERVER_BEGAN && n >= 4) { memcpy(&v, d, 4); return v; }
    if (IsEqualGUID(who, &SN_KERNEL) && id == SN_KERNEL_MADE) return by;
    if (IsEqualGUID(who, &SN_WINDOW) && id == SN_WINDOW_DREW && (n == 12 || n == 8)) {
        unsigned long long window = 0;
        memcpy(&window, d, (size_t)n - 4);
        memcpy(&v, d + n - 4, 4);
        if (window || (v != 0x80000006u && v != 0x80000007u)) return 0;
        *old = 1;
        return by;
    }
    return 0;
}

/* --------------------------- the trace --------------------------- */

static void sn_saw(unsigned long pid) {
    char path[SD_APP_PATHSZ];
    wchar_t w[SD_APP_PATHSZ];
    DWORD len = SD_APP_PATHSZ;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return;                                 /* it has ended already */
    if (QueryFullProcessImageNameW(h, 0, w, &len) && WideCharToMultiByte(CP_UTF8, 0, w, -1, path, sizeof path, NULL, NULL) > 0)
        capuse_saw(path, SD_USED_SCREEN, sd_unix_now());
    CloseHandle(h);
}

static void WINAPI sn_event(EVENT_RECORD* r) {
    int old;
    const ULONGLONG now = GetTickCount64();
    const unsigned long pid = sn_read(&r->EventHeader.ProviderId, r->EventHeader.EventDescriptor.Id, r->EventHeader.ProcessId,
                                      (const unsigned char*)r->UserData, r->UserDataLength, &old);
    if (pid <= 4 || (old && !sn_gdi(pid, now)) || !sn_due(pid, now)) return;
    SN_SAW(pid);
}

typedef struct { EVENT_TRACE_PROPERTIES p; wchar_t name[64]; } SnProps;

static void sn_props(SnProps* s) {
    memset(s, 0, sizeof *s);
    s->p.Wnode.BufferSize = sizeof *s;
    s->p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    s->p.Wnode.ClientContext = 1;
    s->p.BufferSize = 16;
    s->p.MinimumBuffers = 4;
    s->p.MaximumBuffers = 32;
    s->p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    s->p.FlushTimer = 1;
    s->p.LoggerNameOffset = offsetof(SnProps, name);
}

/* the lines with this number of that source, and no others */
static ULONG sn_want(TRACEHANDLE h, const GUID* g, ULONGLONG kind, USHORT id) {
    EVENT_FILTER_EVENT_ID f;
    EVENT_FILTER_DESCRIPTOR d;
    ENABLE_TRACE_PARAMETERS par;
    memset(&f, 0, sizeof f); memset(&d, 0, sizeof d); memset(&par, 0, sizeof par);
    f.FilterIn = TRUE; f.Count = 1; f.Events[0] = id;
    d.Ptr = (ULONGLONG)(ULONG_PTR)&f; d.Size = sizeof f; d.Type = EVENT_FILTER_TYPE_EVENT_ID;
    par.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    par.EnableFilterDesc = &d; par.FilterDescCount = 1;
    return EnableTraceEx2(h, g, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, kind, 0, 0, &par);
}

static void sn_stop_session(void) {
    SnProps s;
    sn_props(&s);
    ControlTraceW(0, SN_SESSION, &s.p, EVENT_TRACE_CONTROL_STOP);
}

/* A new session (one that a killed service left is ended first). How many of the three sources it has. */
static int sn_open(void) {
    SnProps s;
    TRACEHANDLE h = 0;
    int n = 0;
    sn_stop_session();
    sn_props(&s);
    if (StartTraceW(&h, SN_SESSION, &s.p) != ERROR_SUCCESS) return 0;
    n += sn_want(h, &SN_SERVER, 1, SN_SERVER_BEGAN) == ERROR_SUCCESS;
    n += sn_want(h, &SN_KERNEL, 1, SN_KERNEL_MADE) == ERROR_SUCCESS;
    n += sn_want(h, &SN_WINDOW, 0x1000, SN_WINDOW_DREW) == ERROR_SUCCESS;
    if (!n) sn_stop_session();
    return n;
}

static DWORD WINAPI sn_thread(LPVOID arg) {
    DWORD wait = 1000;
    int said = 0;
    (void)arg;
    while (!g_sn_stop) {
        EVENT_TRACE_LOGFILEW lf;
        TRACEHANDLE rd;
        ULONGLONG t = GetTickCount64();
        const int n = sn_open();
        if (n && !g_sn_stop) {
            if (!said) { said = 1; sd_log("screens: %d of 3 sources", n); }
            memset(&lf, 0, sizeof lf);
            lf.LoggerName = (LPWSTR)SN_SESSION;
            lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            lf.EventRecordCallback = sn_event;
            rd = OpenTraceW(&lf);
            if (rd != INVALID_PROCESSTRACE_HANDLE) {
                g_sn_reader = rd;
                ProcessTrace(&rd, 1, NULL, NULL);               /* until the session ends */
                g_sn_reader = INVALID_PROCESSTRACE_HANDLE;
                CloseTrace(rd);
            }
        } else if (!n && !said) { said = 1; sd_log("screens: Windows gives no session; tried again now and then"); }
        /* one that goes down again and again is not fought with */
        wait = GetTickCount64() - t > 60000 ? 1000 : wait < 600000 ? wait * 2 : 600000;
        for (t = GetTickCount64() + wait; !g_sn_stop && GetTickCount64() < t; ) Sleep(200);
    }
    return 0;
}

static void screens_start(void) {
    static volatile LONG once;
    if (!g_uploader_quick_stop || !capuse_on()) return;         /* the service only, and only where there is a console to tell */
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;
    g_sn_thread = CreateThread(NULL, 0, sn_thread, NULL, 0, NULL);
}

static void screens_stop(void) {
    if (InterlockedExchange(&g_sn_stop, 1) || !g_sn_thread) return;
    sn_stop_session();                                          /* the reading ends with it */
    WaitForSingleObject(g_sn_thread, 2000);
    sn_stop_session();                                          /* (one that was just being begun) */
}

/* The removal: nothing of it stays in Windows, also when the service was killed. */
void sd_screens_end(void) { sn_stop_session(); }

const SdModule sd_mod_screens = { .name = "screens", .start = screens_start, .stop = screens_stop };
