/* pagewin.c - the window the page is shown in: find it, bring it forward, give it its size.
 *
 * The tray opens the page in Microsoft Edge's "app" window and asks for a size on the command
 * line. Edge takes that size only when the command starts Edge itself. Most of the time Edge is
 * already running (somebody's browser, or its start-up helper): the request is handed to the
 * running one, the size is dropped, and the window comes up as large as Edge likes, or as it was
 * left the last time (maximized, if it was closed maximized). So the size is given here, to the
 * window, once it is there.
 *
 * Which window: a top-level window of Edge's own class, of the very msedge.exe the tray started,
 * whose title is exactly the page's (an app window shows the title alone; a tab in an ordinary
 * browser window has the browser's name after it and is left alone).
 *
 * When: before the window is shown. Edge makes the window at a size of its own (about half a
 * large screen), names it after the address ("127.0.0.1_/"), shows it some 30 ms later, and only
 * once the page has loaded gives it the page's title. Waiting for that title meant a large
 * window on the screen for a quarter of a second, and then a jump to the right size (measured:
 * made at 159 ms, shown at 188 ms, titled at 327 ms). So the making of windows is
 * watched for as long as the page's window is on its way (sd_pagewin_watch), and the size is
 * given the moment the window is there: a size given to the hidden window is the size it is
 * shown at. Finding it by its title on a timer stays as the net under this.
 *
 * Nothing here touches the driver, the network or the service. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>

#pragma comment(lib, "user32.lib")

#define SD_PAGE_TITLE  L"sheepdog"
#define SD_PAGE_EARLY  L"127.0.0.1_/"  /* what Edge calls an app window of our address until the page has loaded (no port in it) */
#define SD_PAGE_CLASS  L"Chrome_WidgetWin_1"
#define SD_PAGE_MARGIN 24      /* kept free around the window when the screen is small */

typedef struct { const wchar_t* exe; HWND found; } PageFind;

/* coming = 1: also a window that is not shown yet (it is being made) */
static int is_page_window(HWND w, const wchar_t* exe, int coming) {
    wchar_t cls[64], title[64], img[MAX_PATH];
    DWORD pid = 0, cb = MAX_PATH;
    HANDLE p;
    int same;
    if ((!coming && !IsWindowVisible(w)) || GetWindow(w, GW_OWNER)) return 0;
    if (!GetClassNameW(w, cls, 64) || wcscmp(cls, SD_PAGE_CLASS) != 0) return 0;
    if (GetWindowTextW(w, title, 64) <= 0 || (wcscmp(title, SD_PAGE_TITLE) != 0 && wcscmp(title, SD_PAGE_EARLY) != 0)) return 0;
    if (!GetWindowThreadProcessId(w, &pid) || !pid) return 0;
    p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!p) return 0;
    same = QueryFullProcessImageNameW(p, 0, img, &cb) && _wcsicmp(img, exe) == 0;
    CloseHandle(p);
    return same;
}

static BOOL CALLBACK page_enum(HWND w, LPARAM lp) {
    PageFind* f = (PageFind*)lp;
    if (!is_page_window(w, f->exe, 0)) return TRUE;
    f->found = w;
    return FALSE;
}

/* The page's window, or NULL. edge = the full path of the msedge.exe the page is opened with. */
HWND sd_pagewin_find(const wchar_t* edge) {
    PageFind f;
    if (!edge || !edge[0]) return NULL;
    f.exe = edge;
    f.found = NULL;
    EnumWindows(page_enum, (LPARAM)&f);
    return f.found;
}

/* A second click on the icon: the window that is already open, in front (not a second window). */
void sd_pagewin_front(HWND w) {
    if (!w) return;
    if (IsIconic(w)) ShowWindow(w, SW_RESTORE);
    SetForegroundWindow(w);
}

/* Where a window of w x h goes on a screen whose free part is `work`: in the middle, and no
 * larger than the free part less a margin. Apart from the window calls, so it can be checked. */
void sd_pagewin_rect(const RECT* work, int w, int h, RECT* out) {
    int ww = work->right - work->left, wh = work->bottom - work->top;
    if (w > ww - 2 * SD_PAGE_MARGIN) w = ww - 2 * SD_PAGE_MARGIN;
    if (h > wh - 2 * SD_PAGE_MARGIN) h = wh - 2 * SD_PAGE_MARGIN;
    if (w < 320) w = ww < 320 ? ww : 320;
    if (h < 240) h = wh < 240 ? wh : 240;
    out->left = work->left + (ww - w) / 2;
    out->top = work->top + (wh - h) / 2;
    out->right = out->left + w;
    out->bottom = out->top + h;
}

/* The page opens at one of three sizes: the usual one, a little wider on a large screen (where
 * the usual one looks lost, and the lists have room for their longer lines), and wider and higher
 * on a very large one. Which screen is which is told by its free part, in the units this
 * process sees: a 2560 screen scaled to 150% counts as 1706 wide ("large"), the same screen
 * not scaled as 2560 ("very large"). */
void sd_pagewin_size(const RECT* work, int* w, int* h) {
    int ww = work ? work->right - work->left : 0, wh = work ? work->bottom - work->top : 0;
    if (ww >= SD_PAGE_LARGE_FROM && wh >= SD_PAGE_LARGE_FROM_H) { *w = SD_PAGE_W_LARGE; *h = SD_PAGE_H_LARGE; return; }
    *w = ww >= SD_PAGE_WIDE_FROM ? SD_PAGE_W_WIDE : SD_PAGE_W;
    *h = SD_PAGE_H;
}

void sd_pagewin_size_at(POINT at, int* w, int* h) {
    MONITORINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    sd_pagewin_size(GetMonitorInfoW(MonitorFromPoint(at, MONITOR_DEFAULTTOPRIMARY), &mi) ? &mi.rcWork : NULL, w, h);
}

/* The page's size, in the middle of the screen `at` is on (where the icon was clicked). A
 * maximized window is put back to an ordinary one first. Sizes are in the units this process
 * sees (it is not DPI aware, so Windows scales them to the screen, as Edge does with its own). */
void sd_pagewin_place(HWND w, POINT at) {
    MONITORINFO mi;
    RECT r;
    int pw, ph;
    if (!w) return;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    if (!GetMonitorInfoW(MonitorFromPoint(at, MONITOR_DEFAULTTOPRIMARY), &mi)) return;
    sd_pagewin_size(&mi.rcWork, &pw, &ph);
    sd_pagewin_rect(&mi.rcWork, pw, ph, &r);
    if (IsZoomed(w) || IsIconic(w)) ShowWindow(w, SW_RESTORE);
    SetWindowPos(w, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
}

/* ---- the size before the window is shown ---------------------------------------------------- */

static HWINEVENTHOOK g_watch_made, g_watch_named;
static wchar_t       g_watch_edge[MAX_PATH];
static POINT         g_watch_at;
static HWND          g_watch_placed;     /* the window that has its size from here */
static RECT          g_watch_rect;       /* ...and where that put it */

static void CALLBACK page_event(HWINEVENTHOOK hook, DWORD ev, HWND w, LONG obj, LONG child, DWORD thread, DWORD at) {
    (void)hook; (void)thread; (void)at;
    if (obj != OBJID_WINDOW || child != CHILDID_SELF || !w) return;
    if (w == g_watch_placed) {
        /* It has its size. Shown now: this is all that was waited for. (Should Edge have put
         * its own size back in between, sd_pagewin_placed() says no and the timer's look by
         * the title sets it right.) */
        if (ev == EVENT_OBJECT_SHOW) sd_pagewin_unwatch();
        return;
    }
    if (g_watch_placed || !is_page_window(w, g_watch_edge, 1)) return;
    sd_pagewin_place(w, g_watch_at);
    g_watch_placed = w;
    if (!GetWindowRect(w, &g_watch_rect)) SetRectEmpty(&g_watch_rect);
    if (IsWindowVisible(w)) sd_pagewin_unwatch();     /* seen late: it was on the screen already */
}

/* The page's window is on its way: give it its size as soon as it is made. Called before Edge
 * is started, from the thread that owns the tray's window (the events come to its message loop).
 * Two narrow watches rather than one wide: between "made/shown" and "named" lie the events of
 * every move of the pointer. */
void sd_pagewin_watch(const wchar_t* edge, POINT at) {
    sd_pagewin_unwatch();
    if (!edge || !edge[0]) return;
    wcsncpy(g_watch_edge, edge, MAX_PATH - 1); g_watch_edge[MAX_PATH - 1] = 0;
    g_watch_at = at;
    g_watch_placed = NULL;
    g_watch_made = SetWinEventHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_SHOW, NULL, page_event, 0, 0,
                                   WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
    g_watch_named = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE, NULL, page_event, 0, 0,
                                    WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
}

/* Stop watching (the window is there, or it never came). What was placed is remembered. */
void sd_pagewin_unwatch(void) {
    if (g_watch_made) UnhookWinEvent(g_watch_made);
    if (g_watch_named) UnhookWinEvent(g_watch_named);
    g_watch_made = g_watch_named = NULL;
}

/* 1: this window was given its size while it was being made, and still has it (nothing to do
 * a second time). 0 also when Edge put a size of its own back after that. */
int sd_pagewin_placed(HWND w) {
    RECT r;
    return w != NULL && w == g_watch_placed && GetWindowRect(w, &r) && EqualRect(&r, &g_watch_rect);
}
