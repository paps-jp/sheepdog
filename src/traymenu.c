/* traymenu.c - the menu of the icon by the clock (a right click), and "notifications off for
 * a while".
 *
 * Three lines, on purpose:
 *     (shield) This PC is protected      the state, in the words of the page's headline
 *     Open sheepdog                      what a click on the icon does
 *     Turn off notifications for 4 hours ...or, while they are off: Resume notifications (off until 18:30)
 *
 * There is no "exit" and no "pause the protection": the icon only shows what the monitoring
 * process does, and a line that looked like stopping it would say something untrue (and would
 * be one click for whoever sits at the PC, or runs in the person's name).
 *
 * "Off" is kept for the person (HKCU\Software\sheepdog, "QuietUntil": a time, nothing else) and
 * ends by itself. A value further ahead than the four hours (a clock that was set back, or a
 * value written by something else) counts as four hours from now at the most.
 *
 * The menu is drawn sharp on a scaled screen although the tray is not DPI aware: for as long as
 * it is up, this thread is (the menu is a window of its own, made while it is).
 *
 * Nothing here touches the driver, the network or the service. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <time.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")

#define QUIET_KEY   L"Software\\sheepdog"
#define QUIET_VALUE L"QuietUntil"

long long sd_quiet_left(long long until, long long now) {
    long long left;
    if (until <= 0 || now <= 0) return 0;
    left = until - now;
    if (left <= 0) return 0;
    return left > SD_QUIET_S ? SD_QUIET_S : left;
}

long long sd_quiet_read(void) {
    long long until = 0, now = sd_unix_now();
    DWORD cb = sizeof until;
    if (RegGetValueW(HKEY_CURRENT_USER, QUIET_KEY, QUIET_VALUE, RRF_RT_REG_QWORD, NULL, &until, &cb) != ERROR_SUCCESS) return 0;
    if (sd_quiet_left(until, now) <= 0) return 0;
    return until - now > SD_QUIET_S ? now + SD_QUIET_S : until;
}

void sd_quiet_write(long long until) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, QUIET_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL) != ERROR_SUCCESS) return;
    if (until > 0) RegSetValueExW(k, QUIET_VALUE, 0, REG_QWORD, (const BYTE*)&until, sizeof until);
    else           RegDeleteValueW(k, QUIET_VALUE);
    RegCloseKey(k);
}

void sd_traymenu_hhmm(long long unix_t, wchar_t* out, int n) {
    time_t t = (time_t)unix_t;
    struct tm lt;
    if (n <= 0) return;
    out[0] = 0;
    if (unix_t <= 0 || localtime_s(&lt, &t) != 0) return;
    _snwprintf(out, n, L"%d:%02d", lt.tm_hour, lt.tm_min);
    out[n - 1] = 0;
}

/* The words are the headline of the page for the same state (ui/view.js, checked by
 * ui/test/files.test.js): the menu and the page never say two things. */
void sd_traymenu_status(int kind, int auth_rejected, wchar_t* out, int n) {
    const wchar_t* s;
    if (n <= 0) return;
    switch (kind) {
        case SD_ST_OK:           s = sd_tw(L"This PC is protected"); break;
        case SD_ST_ATTENTION:    s = sd_tw(L"Suspicious activity was found"); break;
        case SD_ST_ISOLATED:     s = sd_tw(L"This PC is disconnected from the network"); break;
        case SD_ST_NOT_ENROLLED: s = auth_rejected ? sd_tw(L"The registration is no longer valid") : sd_tw(L"Not registered yet"); break;
        case SD_ST_STOPPED:      s = sd_tw(L"Monitoring has stopped"); break;
        default:                 s = L"sheepdog"; break;
    }
    wcsncpy(out, s, n - 1);
    out[n - 1] = 0;
}

void sd_traymenu_quiet(long long quiet_until, wchar_t* out, int n) {
    wchar_t until[16];
    if (n <= 0) return;
    if (quiet_until > 0) {
        sd_traymenu_hhmm(quiet_until, until, 16);
        _snwprintf(out, n, sd_tw(L"Resume notifications (off until %ls)"), until);
    } else {
        _snwprintf(out, n, sd_tw(L"Turn off notifications for %d hours"), SD_QUIET_S / 3600);
    }
    out[n - 1] = 0;
}

/* Shows the menu at the pointer and waits for the choice. quiet_until = 0: notifications are on. */
int sd_traymenu_show(HWND owner, int kind, int auth_rejected, long long quiet_until) {
    typedef DPI_AWARENESS_CONTEXT (WINAPI *SetCtx)(DPI_AWARENESS_CONTEXT);
    SetCtx set_ctx = (SetCtx)(void*)GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetThreadDpiAwarenessContext");
    DPI_AWARENESS_CONTEXT was = NULL;
    wchar_t text[96];
    MENUITEMINFOW mi;
    MENUINFO info;
    HBITMAP pic;
    HMENU m;
    POINT pt;
    int cmd, px;

    if (set_ctx) was = set_ctx(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);     /* Windows 10 1703 and later; else as before */
    m = CreatePopupMenu();
    if (!m) { if (was) set_ctx(was); return 0; }

    memset(&info, 0, sizeof info);
    info.cbSize = sizeof info;
    info.fMask = MIM_STYLE;
    info.dwStyle = MNS_CHECKORBMP;      /* one column for the picture, not two */
    SetMenuInfo(m, &info);

    sd_traymenu_status(kind, auth_rejected, text, 96);
    AppendMenuW(m, MF_STRING, SD_MENU_OPEN + 100, text);        /* the state: choosing it opens the page too */
    px = GetSystemMetrics(SM_CXSMICON);
    pic = sd_trayicon_bitmap(px < 16 ? 16 : px, kind != SD_ST_OK);
    if (pic) {
        memset(&mi, 0, sizeof mi);
        mi.cbSize = sizeof mi;
        mi.fMask = MIIM_BITMAP;
        mi.hbmpItem = pic;
        SetMenuItemInfoW(m, 0, TRUE, &mi);
    }
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, SD_MENU_OPEN, sd_tw(L"Open sheepdog"));
    SetMenuDefaultItem(m, SD_MENU_OPEN, FALSE);
    sd_traymenu_quiet(quiet_until, text, 96);
    AppendMenuW(m, MF_STRING, SD_MENU_QUIET, text);

    if (!GetCursorPos(&pt)) pt.x = pt.y = 0;
    SetForegroundWindow(owner);         /* or the menu stays when the person clicks elsewhere */
    cmd = (int)TrackPopupMenu(m, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, owner, NULL);
    PostMessageW(owner, WM_NULL, 0, 0);
    DestroyMenu(m);
    if (pic) DeleteObject(pic);
    if (was) set_ctx(was);
    return cmd == SD_MENU_OPEN + 100 ? SD_MENU_OPEN : cmd;
}
