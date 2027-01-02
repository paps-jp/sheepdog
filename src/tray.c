/* System tray helper. Runs in the interactive user session (started at login
 * via the HKLM Run entry that `sheepdog install` creates) — services in
 * session 0 cannot show tray UI.
 *
 * Deliberately minimal for staff who are not IT people:
 *   - one icon with two looks: protected (teal, check) / needs a look (red, !)
 *   - a click opens the one local status page, in a window of its own
 *   - a right click shows a short menu (traymenu.c): the state, "open", and notifications off
 *     for four hours. There is no "exit": the icon only shows; the monitoring is elsewhere
 *   - few notifications: something suspicious was found (once for the same thing, recent.c),
 *     the PC was isolated, a program was not let start, a device is new on the network */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <shellapi.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

#define WM_TRAY    (WM_APP + 1)
#define TRAY_TIMER 1
#define PAGE_TIMER 2       /* while the page's window is on its way: find it, give it its size */
#define PAGE_TIMER_MS  120
#define PAGE_TIMER_MAX 100   /* 12 s: Edge starting cold on a slow disk */

static long long        g_last_notice = -1; /* the message from the contact already notified (when it was put up) */
static int              g_stop_seen;        /* "stopped" must hold for two ticks before the icon turns */
static NOTIFYICONDATAW  g_nid;
static UINT             g_wm_taskbar;  /* "TaskbarCreated" broadcast (Explorer restart) */
static HICON            g_icon_ok, g_icon_warn;
static int              g_prev_kind = -1;
static ULONGLONG        g_last_open;
static wchar_t          g_page_edge[MAX_PATH];   /* the msedge.exe the page was opened with */
static POINT            g_page_at;               /* where the icon was clicked: the window goes on that screen */
static int              g_page_tries;
static long long        g_quiet_until;      /* notifications are off until then (unix seconds); 0 = they are on */
static HWND             g_tray_hwnd;        /* the hidden tray window; open_page needs an owner when a block opens the page */

/* Notifications off for a while (the person asked for it on the icon's menu): kept for the
 * person in HKCU (traymenu.c), so that an update that restarts the tray does not turn them
 * back on. What comes meanwhile is not lost: it is said when the time is over. */
static int quiet_now(void) {
    return sd_quiet_left(g_quiet_until, sd_unix_now()) > 0;
}

/* ------------------------------ behaviour ------------------------------ */

static void isolated_text(const SdClientState* st, wchar_t* text, int n);

/* The page in a window of its own (no address bar, its own button on the
 * taskbar) when Microsoft Edge is there, which it is on Windows 10 and 11;
 * otherwise in whatever browser the person uses. Edge is started from where
 * Windows has it registered, by full path: never a "msedge.exe" found by name.
 *
 * A window that is already open is brought forward rather than opened twice. A new one is given
 * its size by the tray: Edge drops the size asked for here whenever it is already running, which
 * is most of the time (pagewin.c). The size is given while the window is being made, before it
 * is shown (sd_pagewin_watch), so that no large window is seen first; PAGE_TIMER looks for the
 * window by its title as well, in case the making of it was missed. */
static void open_page(HWND owner, const wchar_t* route) {
    wchar_t edge[MAX_PATH], url[64], arg[128];
    DWORD cb = sizeof edge;
    HWND page;
    int pw, ph;
    int port = localui_port();
    if (!port) port = localui_start();      /* whatever held the ports at sign-in may be gone by now */
    if (port <= 0) {
        /* Something else answers on the page's addresses (another program, or somebody else's).
         * A page this tray does not serve could say anything: do not show it as ours. */
        static int showing;
        if (showing) return;
        showing = 1;
        MessageBoxW(owner, sd_tw(L"The status page cannot be opened.\n\nOther apps are using the addresses the page needs (ten ports from 27604 on 127.0.0.1). Restarting the PC may fix this.\n\nMonitoring itself runs separately from this page. The shield icon next to the clock shows its state."),
                    L"sheepdog", MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
        showing = 0;
        return;
    }
    _snwprintf(url, 64, L"http://127.0.0.1:%d/%ls", port, route ? route : L""); url[63] = 0;
    if (!GetCursorPos(&g_page_at)) g_page_at.x = g_page_at.y = 0;
    sd_pagewin_size_at(g_page_at, &pw, &ph);        /* the size for the screen the icon is on */
    _snwprintf(arg, 128, L"--app=%ls --window-size=%d,%d", url, pw, ph); arg[127] = 0;
    edge[0] = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe",
                     NULL, RRF_RT_REG_SZ, NULL, edge, &cb) == ERROR_SUCCESS
        && edge[0] && GetFileAttributesW(edge) != INVALID_FILE_ATTRIBUTES) {
        if ((page = sd_pagewin_find(edge)) != NULL) {
            KillTimer(owner, PAGE_TIMER);       /* it is there and has its size: leave it as the person has it */
            sd_pagewin_unwatch();
            sd_pagewin_front(page);
            return;
        }
        sd_pagewin_watch(edge, g_page_at);      /* before Edge is asked: the window may be there within 0.2 s */
        if ((INT_PTR)ShellExecuteW(NULL, L"open", edge, arg, NULL, SW_SHOWNORMAL) > 32) {
            wcsncpy(g_page_edge, edge, MAX_PATH - 1); g_page_edge[MAX_PATH - 1] = 0;
            g_page_tries = 0;
            SetTimer(owner, PAGE_TIMER, PAGE_TIMER_MS, NULL);
            return;
        }
        sd_pagewin_unwatch();
    }
    ShellExecuteW(NULL, L"open", url, NULL, NULL, SW_SHOWNORMAL);
}

static void open_local(HWND owner) {
    ULONGLONG now = GetTickCount64();
    SdClientState st;
    if (now - g_last_open < 800) return;   /* a double click is still one request */
    g_last_open = now;
    status_client_state(&st);
    if (st.kind == SD_ST_ISOLATED) {
        /* while isolated the browser cannot reach even this PC's own page:
         * say it in a plain window instead */
        static int showing;
        wchar_t text[400];
        if (showing) return;
        showing = 1;
        isolated_text(&st, text, 400);
        MessageBoxW(owner, text, sd_tw(L"sheepdog: disconnected from the network"),
                    MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
        showing = 0;
        return;
    }
    open_page(owner, NULL);
}

/* utf-8 -> utf-16; an over-long value becomes empty rather than garbage */
static void widen(const char* s, wchar_t* out, int n) {
    if (!MultiByteToWideChar(CP_UTF8, 0, s, -1, out, n)) out[0] = 0;
    out[n - 1] = 0;
}

static void balloon_as(const wchar_t* title, const wchar_t* text, DWORD look) {
    g_nid.uFlags = NIF_INFO;
    wcsncpy(g_nid.szInfoTitle, title, 63);
    g_nid.szInfoTitle[63] = 0;
    wcsncpy(g_nid.szInfo, text, 255);
    g_nid.szInfo[255] = 0;
    g_nid.dwInfoFlags = look;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;  /* restore */
}
static void balloon(const wchar_t* title, const wchar_t* text) { balloon_as(title, text, NIIF_WARNING); }

/* ---- something suspicious was found: said by the icon, once for the same thing ----
 * Which detections are said, and which were said already, is decided in recent.c
 * (sd_popup_pick). What was said is kept for the person across sign-ins and updates, as
 * numbers only (HKCU\Software\sheepdog, "Shown": no names, no places): without it every
 * sign-in would say the same things again. */
#define POPUP_KEY   "Software\\sheepdog"
#define POPUP_VALUE "Shown"
static SdPopup  g_popup;
static int      g_popup_ready;
static int      g_popup_again;      /* something is waiting for its turn: look again at the next tick */
static FILETIME g_popup_stamp;      /* recent.jsonl as it was when it was last read */
static DWORD    g_popup_size;

/* The tray's own log (run_tray: tray.log in the person's own folder). What the notifications
 * did is written there - a notification leaves no other trace, and "why was this said again"
 * (or not said) could not be answered afterwards. A rule is named by its id; no
 * program, no folder. */
static int popup_kinds(void) {
    int i, n = 0;
    for (i = 0; i < SD_POPUP_SEEN; i++) if (g_popup.seen[i].key) n++;
    return n;
}

static void popup_load(void) {
    unsigned char* buf = (unsigned char*)malloc(SD_POPUP_SEEN * 16);
    DWORD cb = SD_POPUP_SEEN * 16;
    LSTATUS rc = ERROR_OUTOFMEMORY;
    sd_popup_init(&g_popup);
    if (buf && (rc = RegGetValueA(HKEY_CURRENT_USER, POPUP_KEY, POPUP_VALUE, RRF_RT_REG_BINARY, NULL, buf, &cb)) == ERROR_SUCCESS)
        sd_popup_unpack(&g_popup, buf, (int)cb, sd_unix_now());
    free(buf);
    g_popup_ready = 1;
    if (rc == ERROR_SUCCESS) sd_log("tray: notifications: %d kinds said before are remembered (%lu bytes kept)", popup_kinds(), (unsigned long)cb);
    else if (rc == ERROR_FILE_NOT_FOUND) sd_log("tray: notifications: nothing was said before");
    else sd_log("tray: notifications: what was said before could not be read (%ld); everything counts as new", (long)rc);
}

static void popup_keep(void) {
    unsigned char* buf = (unsigned char*)malloc(SD_POPUP_SEEN * 16);
    HKEY k;
    int len;
    if (!buf) return;
    LSTATUS rc;
    static LSTATUS said_rc;
    len = sd_popup_pack(&g_popup, sd_unix_now(), buf, SD_POPUP_SEEN * 16);
    if ((rc = RegCreateKeyExA(HKEY_CURRENT_USER, POPUP_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL)) == ERROR_SUCCESS) {
        if ((rc = RegSetValueExA(k, POPUP_VALUE, 0, REG_BINARY, buf, (DWORD)len)) == ERROR_SUCCESS) g_popup.dirty = 0;
        RegCloseKey(k);
    }
    if (rc != said_rc) {        /* once when it stops working, once when it works again */
        if (rc != ERROR_SUCCESS) sd_log("tray: notifications: what was said could not be kept (%ld); after a restart it is said again", (long)rc);
        else sd_log("tray: notifications: what was said is kept again");
        said_rc = rc;
    }
    free(buf);
}

/* 1 = the file of detections is not as it was when it was last read (or cannot be told) */
static int popup_file_changed(void) {
    char path[MAX_PATH];
    WIN32_FILE_ATTRIBUTE_DATA fa;
    recent_path(path, sizeof path);
    if (!path[0] || !GetFileAttributesExA(path, GetFileExInfoStandard, &fa)) {
        int had = g_popup_size != 0;
        g_popup_size = 0; memset(&g_popup_stamp, 0, sizeof g_popup_stamp);
        return had;
    }
    if (fa.nFileSizeLow == g_popup_size && CompareFileTime(&fa.ftLastWriteTime, &g_popup_stamp) == 0) return 0;
    g_popup_size = fa.nFileSizeLow;
    g_popup_stamp = fa.ftLastWriteTime;
    return 1;
}

/* A block (the rule asked for a program to be ended, and it was; or a script was kept from running) is a bigger event than a plain
 * detection: bring the "Detection history" page (#hist) to the front so the person sees it, even
 * when the balloon for the same thing was held back (a balloon is not said again for the same kind
 * for 24 h / 30 days). Only a non-private rule can ask for a kill (rule_close in rules.c refuses
 * private + respond), so this never reveals what covert monitoring means to keep hidden. A burst of
 * kills brings the page forward once, not once per kill. */
#define SD_BLOCK_FRONT_GAP_MS 8000
static long long  g_block_shown_t = -1;   /* time of the newest block already brought to the front */
static ULONGLONG  g_block_front_tick;     /* GetTickCount64 of the last front, to coalesce a burst */
static int        g_block_seeded;         /* the first look took note of the blocks already there */

static void notify_block(const SdRecent* rc, int n, int speak) {
    int i;
    long long newest = -1;
    for (i = 0; i < n; i++) if (SD_ACT_STOPPED(rc[i].act)) { newest = rc[i].t; break; }  /* rc is newest first */
    if (!g_block_seeded) { g_block_seeded = 1; g_block_shown_t = newest; return; }  /* first look: snapshot, say nothing */
    if (newest < 0 || newest <= g_block_shown_t) return;   /* nothing new was blocked */
    if (!speak) return;                                    /* notifications off, or not a speaking tick: it waits */
    g_block_shown_t = newest;
    if (g_block_front_tick && GetTickCount64() - g_block_front_tick < SD_BLOCK_FRONT_GAP_MS) return;  /* a burst: one is enough */
    g_block_front_tick = GetTickCount64();
    if (g_tray_hwnd) { sd_log("tray: a block was recorded; bringing the detection history to the front"); open_page(g_tray_hwnd, L"#hist"); }
}

/* Every tick. `speak` = 0: only take note of what is there (at start, and while another
 * notification is being shown). */
static void notify_detections(const SdClientState* st, int speak) {
    SdRecent* rc;
    SdPopupSay* say;
    int n, got;
    if (!g_popup_ready) popup_load();
    if (!popup_file_changed() && !g_popup_again && g_popup.last_t >= 0) return;
    if (!speak && g_popup.last_t >= 0) { g_popup_again = 1; return; }     /* not now: it stays for a later tick (nothing to read yet) */
    rc = (SdRecent*)malloc(sizeof(SdRecent) * SD_RECENT_MAX);
    say = (SdPopupSay*)malloc(sizeof(SdPopupSay));
    if (!rc || !say) { free(rc); free(say); return; }
    n = recent_load(rc, SD_RECENT_MAX);
    notify_block(rc, n, speak);
    if (!speak) {
        /* not now: what is there stays for the next tick */
        if (g_popup.last_t < 0) {
            sd_popup_pick(&g_popup, rc, n, sd_unix_now(), say);    /* the first look says nothing */
            sd_log("tray: notifications: %d detections were there at the start; nothing is said about them", n);
        } else g_popup_again = 1;
        free(rc); free(say);
        return;
    }
    g_popup.use = st->purpose;
    got = sd_popup_pick(&g_popup, rc, n, sd_unix_now(), say);
    g_popup_again = got < 0;
    if (say->first) sd_log("tray: notifications: the list was taken as it stands (%d detections); nothing is said about them", n);
    if (got > 0) sd_log("tray: notifications: said '%s' (%s), and %d more with it; of %d new ones, %d were said before",
                        say->r.id, say->r.level, say->more, say->fresh, say->before);
    else if (got == 0 && say->before) sd_log("tray: notifications: not said again: '%s'%s (%d new, all said before)",
                                             say->before_id, say->before > 1 ? " and others" : "", say->fresh);
    if (got > 0) {
        char title8[200], text8[1100];
        wchar_t title[64], text[1100];
        size_t len;
        sd_popup_text(say, st->local ? SD_CONTACT_LOCAL : st->solo ? SD_CONTACT_SOLO : st->contact_name, status_delivering(st), title8, sizeof title8, text8, sizeof text8);
        widen(title8, title, 64);
        widen(text8, text, 1100);
        len = wcslen(text);
        if (len > 255) {                    /* Windows shows 255: the end is left out, at a whole character */
            len = (text[254] >= 0xD800 && text[254] <= 0xDBFF) ? 254 : 255;
            text[len] = 0;
        }
        if (text[0]) balloon_as(title, text, say->important ? NIIF_WARNING : NIIF_INFO);
    }
    if (g_popup.dirty) popup_keep();
    free(rc); free(say);
}

/* carries the phone number itself: the status page is unreachable while isolated */
static void isolated_text(const SdClientState* st, wchar_t* text, int n) {
    wchar_t name[100], phone[64];
    widen(st->contact_name, name, 100);
    widen(st->contact_phone, phone, 64);
    if (st->solo)       /* one person's own PC: it was that person, at the console */
        _snwprintf(text, n, sd_tw(L"This PC was disconnected from the admin page. Do not turn it off. To reconnect it, open the admin page on another device."));
    else if (name[0] && phone[0])
        _snwprintf(text, n, sd_tw(L"Call %s (%s). Do not turn off the PC."), name, phone);
    else if (name[0])
        _snwprintf(text, n, sd_tw(L"Contact %s. Do not turn off the PC."), name);
    else if (phone[0])
        _snwprintf(text, n, sd_tw(L"Call your administrator (%s). Do not turn off the PC."), phone);
    else
        _snwprintf(text, n, sd_tw(L"Contact your administrator. Do not turn off the PC."));
    text[n - 1] = 0;
}

/* a new message from the contact: say so once; the text itself stays on the page */
static void notify_notice(const SdClientState* st) {
    wchar_t name[100], title[64], text[256];
    widen(st->contact_name, name, 100);
    if (name[0]) _snwprintf(title, 64, sd_tw(L"Message from %s, your administrator"), name);
    else         _snwprintf(title, 64, sd_tw(L"Message from your administrator"));
    title[63] = 0;
    widen(st->notice, text, 256);
    g_nid.uFlags = NIF_INFO;
    wcsncpy(g_nid.szInfoTitle, title, 63);
    g_nid.szInfoTitle[63] = 0;
    wcsncpy(g_nid.szInfo, text, 255);
    g_nid.szInfo[255] = 0;
    g_nid.dwInfoFlags = NIIF_INFO;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;  /* restore */
}

/* A device seen on the network for the first time (netdev.c): said once, by the icon. The
 * detection itself is on the page and at the console; this is for the person who may know
 * what was just plugged in. Not the ones told of before this tray started. */
static long long g_last_netnew = -1;

static void notify_netdev(void) {
    SdNetDevs* nd = (SdNetDevs*)malloc(sizeof(SdNetDevs));
    wchar_t text[256];
    if (!nd) return;
    if (g_quiet_until) { free(nd); return; }    /* notifications are off: looked at again afterwards, and said then */
    if (netdev_read(nd)) {
        if (g_last_netnew >= 0 && nd->new_at > g_last_netnew && nd->new_text[0]) {
            widen(nd->new_text, text, 256);
            balloon(nd->new_blocked ? sd_tw(L"A device seen for the first time was blocked") : sd_tw(L"A device seen for the first time connected to the network"), text);
        }
        g_last_netnew = nd->new_at;
    }
    free(nd);
}

/* A program this person does not want to start was started, and stopped (stops.c): said by the
 * icon, or the person would only see that nothing opens. Not the ones from before this tray started. */
static long long g_last_stopped = -1;
static int g_solo;      /* one person's own PC (refresh): there is no contact to name */

static void notify_stopped(void) {
    char ans[SD_APP_NAMESZ + 40];
    char* end = NULL;
    wchar_t name[SD_APP_NAMESZ], text[256];
    long long t;
    if (sd_ask("last", ans, sizeof ans) < 2 || (ans[0] != '+' && ans[0] != '*')) return;
    t = _strtoi64(ans + 1, &end, 10);
    /* while notifications are off this one is let go, not kept for later: hours afterwards it
     * would only puzzle (what is not let start is on the page, "実行中のアプリ") */
    if (!g_quiet_until && g_last_stopped >= 0 && t > g_last_stopped && end && *end == ' ' && end[1]) {
        widen(end + 1, name, SD_APP_NAMESZ);
        if (ans[0] == '*' && g_solo)
            _snwprintf(text, 256, sd_tw(L"%ls is set to \"Prevent from starting\" on the admin page, so it was stopped when it started. To use it, release it on the admin page."), name);
        else if (ans[0] == '*')      /* on the contact's list: nobody at the PC can take it off */
            _snwprintf(text, 256, sd_tw(L"Your administrator has set %ls to \"Prevent from starting\", so it was stopped when it started. If you need to use it, ask your administrator."), name);
        else
        _snwprintf(text, 256, sd_tw(L"%ls is set to \"Prevent from starting\", so it was stopped when it started. To release it, go to \"Running apps\" in sheepdog."), name);
        text[255] = 0;
        balloon(sd_tw(L"An app was stopped from starting"), text);
    }
    g_last_stopped = t;
}

static void notify_isolated(const SdClientState* st) {
    wchar_t text[256];
    isolated_text(st, text, 256);
    balloon(sd_tw(L"This PC was disconnected from the network"), text);
}

/* what the icon says when the pointer rests on it: the state, and that notifications are off */
static int g_tip_lang = -1;          /* the language it was said in (the page can pick another: lang.c) */
static void set_tip(int warn) {
    wchar_t until[16];
    g_tip_lang = sd_lang();
    if (quiet_now()) {
        sd_traymenu_hhmm(g_quiet_until, until, 16);
        _snwprintf(g_nid.szTip, 127, sd_tw(L"sheepdog: %ls (notifications off until %ls)"), warn ? sd_tw(L"needs attention") : sd_tw(L"protected"), until);
        g_nid.szTip[127] = 0;
    } else {
        wcsncpy(g_nid.szTip, warn ? sd_tw(L"sheepdog: needs attention") : sd_tw(L"sheepdog: protected"), 63);
        g_nid.szTip[63] = 0;
    }
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

/* recompute the state; repaint the icon when it changes; notify on new events */
static void refresh(int may_notify) {
    SdClientState st;
    int isolated_now, quiet;

    if (g_quiet_until && !quiet_now()) {        /* the four hours are over: what waited is said below */
        g_quiet_until = 0;
        sd_quiet_write(0);
        if (g_prev_kind >= 0) set_tip(g_prev_kind != SD_ST_OK);
    }
    quiet = g_quiet_until != 0;
    if (g_prev_kind >= 0 && g_tip_lang != sd_lang()) set_tip(g_prev_kind != SD_ST_OK);   /* another language was picked on the page */

    status_client_state(&st);
    g_solo = st.solo;
    /* right after the PC wakes, the agent's alive stamp is briefly old: do not
     * flash red for that. A real stop is still shown within ~10 seconds. */
    if (st.kind == SD_ST_STOPPED && g_prev_kind != SD_ST_STOPPED && g_prev_kind != -1 && !g_stop_seen) {
        g_stop_seen = 1;
        return;
    }
    g_stop_seen = 0;

    if ((int)st.kind != g_prev_kind) {
        int warn = st.kind != SD_ST_OK;
        g_nid.hIcon = warn ? g_icon_warn : g_icon_ok;
        set_tip(warn);
    }
    isolated_now = (st.kind == SD_ST_ISOLATED && g_prev_kind != SD_ST_ISOLATED);
    g_prev_kind = (int)st.kind;

    /* said also while notifications are off: the network is gone, and the person has to know why */
    if (isolated_now && may_notify) notify_isolated(&st);
    /* what was found since the last tick (not while the notification above is up, and not while
     * notifications are off: it waits) */
    notify_detections(&st, may_notify && !isolated_now && !quiet);
    /* after the warnings: a message put up while this was running (not the one already there at start) */
    if (may_notify && !isolated_now && !quiet && g_last_notice >= 0 && st.notice_at > g_last_notice && st.notice[0])
        notify_notice(&st);
    /* while notifications are off the message is not taken as said: it is said afterwards */
    if (!(quiet && may_notify && g_last_notice >= 0)) g_last_notice = st.notice_at;
}

/* Right after the installation (setup.c says so): the page opens by itself, once, if there is
 * something to ask the person on it - whether support may look at what is found (share.c), what
 * the PC is mainly used for (purpose.c). Whose
 * PC it is, is known with the first answer of the server, a few seconds later. An organization's
 * PC has nothing to ask, and nothing opens there. */
int g_tray_welcome;
#define WELCOME_TICKS 120            /* of 5 s: after ten minutes the person has moved on */
static void welcome(HWND hwnd) {
    static int ticks;
    SdClientState st;
    if (!g_tray_welcome) return;
    if (++ticks > WELCOME_TICKS) { g_tray_welcome = 0; return; }
    status_client_state(&st);
    if (!share_to_ask(&st) && !purpose_to_ask(&st)) return;
    g_tray_welcome = 0;
    sd_log("tray: just installed, and there is something to ask: opening the page");
    open_page(hwnd, NULL);
}

static char g_self_path[MAX_PATH];   /* where this tray was started from */
static int  g_gone_ticks;
static int  g_ticks, g_replaced_seen;
static int  g_relaunch;              /* leave, and start the exe that is at g_self_path now */

static SdFileId g_self_id;           /* the file this process was started from */
static int  g_self_id_ok;

int sd_file_id(const char* path, SdFileId* out) {
    BY_HANDLE_FILE_INFORMATION bi;
    HANDLE h = CreateFileA(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, 0, NULL);
    int ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = GetFileInformationByHandle(h, &bi) != 0;
    CloseHandle(h);
    if (!ok) return 0;
    out->volume = bi.dwVolumeSerialNumber;
    out->index_high = bi.nFileIndexHigh;
    out->index_low = bi.nFileIndexLow;
    return 1;
}

/* 1 = the file at the path this process was started from is no longer the file
 * it was started from: an update ran in another session (the service's own, or
 * a management tool's). Such an installer cannot reach this window to close
 * it; it moves the running exe aside and puts the new one in its place.
 * Told by which file it is, not by the version written in it: asking Windows
 * for the version of the path a process runs from answers with the running
 * (old) image, whatever is on the disk now. */
int tray_exe_replaced(const char* path, const SdFileId* started_as) {
    SdFileId now;
    if (!path || !path[0] || !started_as) return 0;
    if (!sd_file_id(path, &now)) return 0;                        /* being swapped right now, or gone */
    return now.volume != started_as->volume || now.index_high != started_as->index_high
        || now.index_low != started_as->index_low;
}

/* 1 = no file at the path this process was started from (an exe that is moved
 * aside while it runs keeps reporting the path it was loaded from). */
int tray_exe_gone(const char* path) {
    DWORD a;
    if (!path || !path[0]) return 0;
    a = GetFileAttributesA(path);
    if (a != INVALID_FILE_ATTRIBUTES) return 0;
    a = GetLastError();
    return a == ERROR_FILE_NOT_FOUND || a == ERROR_PATH_NOT_FOUND;
}

/* The icon's menu (a right click). The state it names is the one the icon shows. */
static void tray_menu(HWND hwnd) {
    static int showing;
    SdClientState st;
    int kind, cmd;
    if (showing) return;        /* a second right click while it is up */
    showing = 1;
    status_client_state(&st);
    kind = g_prev_kind >= 0 ? g_prev_kind : (int)st.kind;
    cmd = sd_traymenu_show(hwnd, kind, st.auth_rejected, sd_quiet_left(g_quiet_until, sd_unix_now()) > 0 ? g_quiet_until : 0);
    showing = 0;
    if (cmd == SD_MENU_OPEN) open_local(hwnd);
    else if (cmd == SD_MENU_QUIET) {
        g_quiet_until = quiet_now() ? 0 : sd_unix_now() + SD_QUIET_S;
        sd_quiet_write(g_quiet_until);
        sd_log("tray: notifications %s", g_quiet_until ? "off for a while (asked on the menu)" : "on again (asked on the menu)");
        if (g_prev_kind >= 0) set_tip(g_prev_kind != SD_ST_OK);
    }
}

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == g_wm_taskbar && g_wm_taskbar) {   /* Explorer restarted -> re-add icon */
        Shell_NotifyIconW(NIM_ADD, &g_nid);
        return 0;
    }
    switch (msg) {
        case WM_TRAY:
            switch (LOWORD(lp)) {
                case WM_LBUTTONUP:
                case NIN_BALLOONUSERCLICK:
                    open_local(hwnd);
                    break;
                case WM_RBUTTONUP:
                case WM_CONTEXTMENU:        /* the keyboard's way to the same menu */
                    tray_menu(hwnd);
                    break;
            }
            return 0;
        case WM_TIMER:
            if (wp == PAGE_TIMER) {
                HWND page = sd_pagewin_find(g_page_edge);
                if (page && !sd_pagewin_placed(page)) sd_pagewin_place(page, g_page_at);
                if (page || ++g_page_tries >= PAGE_TIMER_MAX) {
                    KillTimer(hwnd, PAGE_TIMER);
                    sd_pagewin_unwatch();
                }
                return 0;
            }
            if (wp == TRAY_TIMER) {
                /* Removed from another session (a management tool, an administrator's
                 * remote shell): that uninstall cannot reach this window, it can only
                 * move our exe aside. Without this the icon and the local page stayed
                 * until the user signed out. Two ticks in a
                 * row, so a reinstall that swaps the file does not end the tray. */
                if (tray_exe_gone(g_self_path)) {
                    if (++g_gone_ticks >= 2) {
                        sd_log("tray: %s is gone (removed from another session); leaving", g_self_path);
                        DestroyWindow(hwnd);
                        return 0;
                    }
                } else {
                    g_gone_ticks = 0;
                }
                /* every 30 s: has the program been updated under us? Seen twice, so
                 * a file that is only half in place is never started. */
                if (++g_ticks % 6 == 0) {
                    if (!g_self_id_ok || !tray_exe_replaced(g_self_path, &g_self_id)) g_replaced_seen = 0;
                    else if (++g_replaced_seen >= 2) {
                        sd_log("tray: %s has been replaced since this tray (%s) started; starting the new one", g_self_path, SD_VERSION);
                        g_relaunch = 1;
                        DestroyWindow(hwnd);
                        return 0;
                    }
                }
                refresh(1);
                welcome(hwnd);
                if (g_ticks % 6 == 3) notify_netdev();     /* every 30 s */
                notify_stopped();                           /* every 5 s: the person is waiting for a window that will not come */
            }
            return 0;
        case WM_DESTROY:
            localui_stop();
            Shell_NotifyIconW(NIM_DELETE, &g_nid);
            KillTimer(hwnd, TRAY_TIMER);
            KillTimer(hwnd, PAGE_TIMER);
            sd_pagewin_unwatch();
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int run_tray(void) {
    WNDCLASSW wc;
    HWND hwnd;
    MSG m;
    int isz;
    HANDLE mtx = CreateMutexW(NULL, FALSE, L"Local\\sheepdog-tray");
    if (mtx && GetLastError() == ERROR_ALREADY_EXISTS) return 0;  /* single instance */
    {   /* this process runs as the person, who cannot write where the service keeps its log: its
         * own, in the person's own folder (%LOCALAPPDATA%\sheepdog\tray.log; 1 MB, then .old) */
        char dir[MAX_PATH], path[MAX_PATH + 16];
        DWORD len = GetEnvironmentVariableA("LOCALAPPDATA", dir, sizeof dir);
        if (len && len < sizeof dir - 16) {
            strcat(dir, "\\sheepdog");
            CreateDirectoryA(dir, NULL);
            snprintf(path, sizeof path, "%s\\tray.log", dir);
            sd_log_to(path);
            sd_log("tray: starting (version %s)", SD_VERSION);
        }
    }
    SetProcessDPIAware();   /* so SM_CXSMICON is the real size and the icon is drawn sharp */

    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"sheepdogTrayWnd";
    RegisterClassW(&wc);
    /* hidden top-level window (never shown): receives tray callbacks and the
     * TaskbarCreated broadcast so the icon can be re-added if Explorer restarts */
    hwnd = CreateWindowExW(0, L"sheepdogTrayWnd", L"sheepdog", WS_OVERLAPPED,
                           0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) return 1;
    g_tray_hwnd = hwnd;
    g_wm_taskbar = RegisterWindowMessageW(L"TaskbarCreated");

    isz = GetSystemMetrics(SM_CXSMICON);
    if (isz < 16) isz = 16;
    g_icon_ok = sd_trayicon_make(isz, 0);
    g_icon_warn = sd_trayicon_make(isz, 1);

    memset(&g_nid, 0, sizeof g_nid);
    g_nid.cbSize = sizeof g_nid;
    g_nid.hWnd = hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAY;
    g_nid.hIcon = g_icon_ok;
    wcsncpy(g_nid.szTip, L"sheepdog", 63);
    {
        BOOL added = Shell_NotifyIconW(NIM_ADD, &g_nid);
        sd_log("tray: window=%p icon_added=%d icon_px=%d", (void*)hwnd, (int)added, isz);
    }

    if (!GetModuleFileNameA(NULL, g_self_path, MAX_PATH)) g_self_path[0] = 0;
    g_self_id_ok = g_self_path[0] && sd_file_id(g_self_path, &g_self_id);
    localui_start();   /* login-free local status page on 127.0.0.1 */
    icons_feed_start();   /* the programs' pictures, when the monitoring process asks for them (icons.c) */
    capuse_feed_start();  /* which programs use the camera or the microphone (capuse.c) */

    g_quiet_until = sd_quiet_read();
    refresh(0);        /* paint the real state; stay quiet about what is already there */
    sd_log("tray: state=%d", g_prev_kind);
    SetTimer(hwnd, TRAY_TIMER, 5000, NULL);

    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    if (g_relaunch) {
        /* the icon and the local page are gone (WM_DESTROY); the name that makes
         * the tray a single instance goes now, so the new one may take it */
        char cmd[MAX_PATH + 16];
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        if (mtx) CloseHandle(mtx);
        snprintf(cmd, sizeof cmd, "\"%s\" tray", g_self_path);
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        if (CreateProcessA(g_self_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            sd_log("tray: the new version did not start (err %lu); it starts at the next sign-in", GetLastError());
        }
    }
    return 0;
}
