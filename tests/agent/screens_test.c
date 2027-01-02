/* Which programs capture the screen (src/screens.c): which lines of Windows' trace count, how the old way
 * is told from ordinary drawing, how often a program is handed over, and the session itself.
 * Usage: screens_test
 *        screens_test live <seconds>    says which programs it finds, as the service would
 * It captures the screen of the test VM once and throws the picture away. Run it in
 * the test VM (the session wants an administrator; without one that part is left out). */
#include <windows.h>
#include "../../src/sheepdog.h"
static void saw(unsigned long pid);
#define SN_SAW saw
#define SN_SESSION L"sheepdog-screens-test"
#include "../../src/screens.c"
#include "t.h"

static unsigned long g_saw[32];
static volatile LONG g_saw_n;
static int g_live;
static void live(unsigned long pid) {
    wchar_t w[MAX_PATH] = L"(ended already)";
    DWORD n = MAX_PATH;
    SYSTEMTIME t;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h) { QueryFullProcessImageNameW(h, 0, w, &n); CloseHandle(h); }
    GetLocalTime(&t);
    printf("%02d:%02d:%02d %lu %ls\n", t.wHour, t.wMinute, t.wSecond, pid, wcsrchr(w, L'\\') ? wcsrchr(w, L'\\') + 1 : w);
    fflush(stdout);
}
static void saw(unsigned long pid) { LONG i = InterlockedIncrement(&g_saw_n) - 1; if (i < 32) g_saw[i] = pid; if (g_live) live(pid); }

static unsigned long line(const GUID* who, int id, unsigned long by, const void* d, int n, int* old) {
    return sn_read(who, id, by, (const unsigned char*)d, n, old);
}

int main(int argc, char** argv) {
    unsigned char w[12];
    unsigned long v = 4321;
    int old = 0, i, n;
    const ULONGLONG T = 1000000;

    if (argc == 3 && strcmp(argv[1], "live") == 0) {
        g_live = 1;
        g_sn_thread = CreateThread(NULL, 0, sn_thread, NULL, 0, NULL);
        Sleep(1000 * atoi(argv[2]));
        screens_stop();
        printf("%ld in all\n", (long)g_saw_n);
        return 0;
    }

    /* --- which lines are about a capture --- */
    CHECK(line(&SN_SERVER, 1, 10, &v, 4, &old) == 4321 && !old, "the service that hands out the pictures says for whom: that program, not the service");
    CHECK(!line(&SN_SERVER, 2, 10, &v, 4, &old) && !line(&SN_SERVER, 1, 10, &v, 2, &old), "...its end, or half a line: nothing");
    CHECK(line(&SN_KERNEL, 1073, 77, "", 0, &old) == 77 && !old && !line(&SN_KERNEL, 1078, 77, "", 0, &old), "a copy of an output was made: by the program that wrote the line");
    memset(w, 0, sizeof w); v = 0x80000007u; memcpy(w + 8, &v, 4);
    CHECK(line(&SN_WINDOW, 1, 55, w, 12, &old) == 55 && old, "the old way: no window, and the kind that reads the screen");
    CHECK(line(&SN_WINDOW, 1, 55, w + 4, 8, &old) == 55 && old, "...with a short number of a window");
    w[0] = 1;
    CHECK(!line(&SN_WINDOW, 1, 55, w, 12, &old) && !old, "drawn into a window: ordinary");
    w[0] = 0; v = 0x40000002u; memcpy(w + 8, &v, 4);
    CHECK(!line(&SN_WINDOW, 1, 55, w, 12, &old) && !line(&SN_WINDOW, 1, 55, w, 3, &old) && !line(&SN_WINDOW, 33, 55, w, 12, &old), "another kind, a short line, another number: nothing");
    CHECK(!line(&EventTraceGuid, 1, 55, w, 12, &old), "another source: nothing");

    /* --- the old way: one line says little --- */
    for (i = n = 0; i < 50; i++) n += sn_gdi(100, T + i);
    CHECK(n == 0, "many lines at one moment are one capture");
    for (i = 1, n = 0; i < SN_GDI_TIMES - 1; i++) n += sn_gdi(100, T + i * 60000ULL);
    CHECK(n == 0 && sn_gdi(100, T + i * 60000ULL) == 1, "a picture every minute: known at the fifth");
    for (i = 0, n = 0; i < 40; i++) n += sn_gdi(101, T + i * 40 * 60000ULL);
    CHECK(n == 0, "one in forty minutes: an ordinary program may do that too");
    for (i = 0, n = 0; i < 5; i++) n += sn_gdi(103, T + i * 20 * 60000ULL);
    CHECK(n == 1, "a picture every twenty minutes: known after an hour and a half");
    for (i = 0, n = 0; i < 100; i++) n += sn_gdi(102, T + i * 500ULL);
    CHECK(n >= 1, "two pictures a second: known within the minute (%d)", n);

    /* --- how often it is handed over --- */
    CHECK(sn_due(200, T) && !sn_due(200, T + 1000) && !sn_due(200, T + SN_AGAIN_MS - 1) && sn_due(200, T + SN_AGAIN_MS), "a program that goes on: once in ten minutes");
    CHECK(sn_due(201, 0) && !sn_due(201, 1), "...at the very start of the PC too");
    for (i = 0; i < SN_PROGRAMS + 20; i++) sn_due(1000 + i, T * 10 + i);
    CHECK(sn_due(1000, T * 10 + 500) && !sn_due(1000 + SN_PROGRAMS + 19, T * 10 + 500), "more programs than there is room for: the one heard of longest ago goes");

    /* --- the session --- */
    memset(g_sn, 0, sizeof g_sn);
    n = sn_open();
    if (!n) printf("  skip  no trace session here (not an administrator)\n");
    else {
        SnProps s;
        HDC d, m;
        HBITMAP b;
        CHECK(n == 3, "all three sources (%d)", n);
        sn_stop_session();
        g_sn_thread = CreateThread(NULL, 0, sn_thread, NULL, 0, NULL);
        for (i = 0; i < 50 && g_sn_reader == INVALID_PROCESSTRACE_HANDLE; i++) Sleep(100);
        CHECK(g_sn_reader != INVALID_PROCESSTRACE_HANDLE, "it is read");
        d = GetDC(NULL); m = CreateCompatibleDC(d); b = CreateCompatibleBitmap(d, 64, 64);
        SelectObject(m, b);
        for (i = 0; i < 3; i++) { BitBlt(m, 0, 0, 64, 64, d, 0, 0, SRCCOPY); Sleep(50); }
        DeleteDC(m); DeleteObject(b); ReleaseDC(NULL, d);
        Sleep(1500);
        CHECK(g_saw_n == 0, "a picture or two the old way: nothing is said");
        screens_stop();
        CHECK(WaitForSingleObject(g_sn_thread, 0) == WAIT_OBJECT_0, "the service stops: the reading ends");
        sn_props(&s);
        CHECK(ControlTraceW(0, SN_SESSION, &s.p, EVENT_TRACE_CONTROL_QUERY) == ERROR_WMI_INSTANCE_NOT_FOUND, "...and no session stays in Windows");
    }
    return FINISH("screens_test");
}
