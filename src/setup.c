/* `sheepdogw setup [--server <url>]`: the window that puts the agent on a PC. It asks how the PC
 * is used, shows the licence, has each thing agreed to by itself, registers the PC, installs
 * everything (install.c) and starts the tray. A PC of an organization registers with a code from
 * its administrators; who uses it alone has nobody to get one from, and registers on a page of
 * the console that this window opens (enroll.c start_*), or does not register at all: then what is
 * found stays on the PC, and only updates are asked for (upload.c). Plain Win32, no dialog resources.
 * Needs Administrator: relaunches itself elevated when it is not.
 *
 * `sheepdog setup --quiet --server <url> [--token <code>]` does the same with
 * no window, for scripted roll-out. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <shellapi.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
/* themed (v6) controls; comctl32 is loaded on demand in run_setup only */
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

/* Hosted builds bake the console address in so staff never type a URL:
 *   cl ... /DSD_DEFAULT_SERVER=\"https://console.example.org\"            */
#ifndef SD_DEFAULT_SERVER
#define SD_DEFAULT_SERVER ""
#endif

#define IDC_CODE     101
#define IDC_SERVER   102
#define IDC_OTHER    103   /* "use another code": a registered PC is not asked for one unless this is ticked */
#define IDC_SOLO     104
#define IDC_ORG      105
#define IDC_NEW      106   /* (the three ways to use it, one after the other) */
#define IDC_USE_TXT  111   /* and the next two: what is said about each */
#define IDC_AGREE    108
#define IDC_OPEN     109
#define IDC_BACK     110
#define IDC_CONSENT  120   /* and the next two */
#define IDC_ACCT     130   /* alone: without registering, and the next one: registered */
#define IDC_ACCT_TXT 132   /* and the next one: what is said about each */
#define BRAND      RGB(0x00, 0x9B, 0x9A)
#define WM_SD_PROGRESS (WM_APP + 1)   /* lParam = const wchar_t* (static text) */
#define WM_SD_DONE     (WM_APP + 2)   /* wParam = result code, lParam = SD_INST_* flags */
#define WM_SD_START    (WM_APP + 3)   /* wParam = 1 registered on the page, 0 the time ran out, -1 no such page; lParam = which wait */
#define START_WAIT_MS  (30 * 60 * 1000)
#define START_ASK_MS   3000

static int   g_dpi = 96;
static int   g_done;            /* installed: the button closes */
static int   g_ask_server;      /* show the server field (no built-in address) */
static int   g_from_launcher;   /* a non-elevated first instance waits for us and starts the tray */
static char  g_server_url[512];
static char  g_job_server[512], g_job_code[128];
static int   g_registered;      /* this PC already has a registration: the code is optional */
static int   g_want_code;       /* ... and is to get another one all the same */
static int   g_void;            /* it has one that the server refuses (taken off the list): it registers anew */
static int   g_enrolled;        /* the code was accepted in this window: a retry must not send it again */
static int   g_used_code;       /* this run registers (or did) with a code */
static char  g_pkg_code[130];   /* the code that came inside the package (a personal setup link) */
static int   g_invited;         /* register with g_pkg_code, without asking for one */
static int   g_alone;           /* one person's own PC */
static int   g_local;           /* ...used without registering */
static int   g_new_org;         /* the first PC of an organization that is not registered yet */

static char  g_start_secret[SD_START_SECRET + 1], g_start_id[SD_START_ID + 1], g_start_no[5];
static volatile LONG g_wait;    /* odd = the page is being waited for; another number = not that wait any more */

/* Start a program as the person at the keyboard, from this elevated process:
 * borrow the token of the desktop shell (works both when the same user
 * approved the prompt and when an administrator typed their own password).
 * 1 = started. */
static int run_as_shell_user(const char* exe, const char* dir, const char* args) {
    HWND shell = GetShellWindow();
    DWORD pid = 0;
    HANDLE proc = NULL, tok = NULL, dup = NULL;
    wchar_t wcmd[1200], wdir[MAX_PATH];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    int ok = 0;

    if (!shell || !GetWindowThreadProcessId(shell, &pid) || !pid) return 0;
    proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) goto done;
    if (!OpenProcessToken(proc, TOKEN_DUPLICATE, &tok)) goto done;
    if (!DuplicateTokenEx(tok, TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE |
                               TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                          NULL, SecurityImpersonation, TokenPrimary, &dup)) goto done;
    _snwprintf(wcmd, 1200, L"\"%hs\"%hs%hs", exe, args ? " " : "", args ? args : "");
    wcmd[1199] = 0;
    MultiByteToWideChar(CP_ACP, 0, dir, -1, wdir, MAX_PATH);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (CreateProcessWithTokenW(dup, 0, NULL, wcmd, 0, NULL, wdir, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        ok = 1;
    }
done:
    if (!ok) sd_log("setup: could not start %s as the signed-in user (err %lu)", exe, GetLastError());
    if (dup) CloseHandle(dup);
    if (tok) CloseHandle(tok);
    if (proc) CloseHandle(proc);
    return ok;
}

/* Open the installed tray as the person at the keyboard, never elevated: its
 * icon opens a browser, and that must not run as an administrator.
 * sheepdogw.exe with no arguments is the tray. welcome = 1: this PC has just been registered,
 * and the tray opens its page once if there is something to ask there (tray.c). 1 = started. */
static int start_tray(int welcome) {
    char dir[MAX_PATH], exe[MAX_PATH];
    if (!sd_install_dir(dir, sizeof dir)) return 0;
    snprintf(exe, sizeof exe, "%s\\sheepdogw.exe", dir);
    if (GetFileAttributesA(exe) == INVALID_FILE_ATTRIBUTES) return 0;
    if (sd_is_elevated()) return run_as_shell_user(exe, dir, welcome ? "tray --welcome" : NULL);
    return (INT_PTR)ShellExecuteA(NULL, "open", exe, welcome ? "tray --welcome" : NULL, dir, SW_HIDE) > 32;
}
int start_tray_installed(void) { return start_tray(0); }

/* Not elevated: start the elevated window, wait for it, and (still as the
 * person at the keyboard, not as the administrator) start the tray. */
static int relaunch_elevated(const char* server) {
    wchar_t exe[MAX_PATH], args[700], wserver[600];
    SHELLEXECUTEINFOW sei;
    DWORD code = 1;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    /* The address goes onto the command line of the elevated copy inside quotes. One with a
     * quote in it could end them and add options of its own (another server, a code, no
     * window) to what the administrator is asked to approve: no address has a quote. */
    if (server && strchr(server, '"')) return 1;
    if (server && *server) {
        MultiByteToWideChar(CP_UTF8, 0, server, -1, wserver, 600);
        wserver[599] = 0;
        _snwprintf(args, 700, L"setup --launched%s --server \"%s\"", g_allow_http ? L" --allow-http" : L"", wserver);
        args[699] = 0;
    } else {
        wcscpy(args, g_allow_http ? L"setup --launched --allow-http" : L"setup --launched");
    }
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = exe;
    sei.lpParameters = args;
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) return 1;   /* declined UAC -> nothing happens */
    WaitForSingleObject(sei.hProcess, INFINITE);
    GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);
    if (code == 0) start_tray_installed();   /* a second copy exits at once */
    return (int)code;
}

/* The console's page, in the browser of the person at the keyboard - never an elevated browser.
 * 1 = asked for (what comes of it is not said). */
static int open_start_page(void) {
    char win[MAX_PATH], exe[MAX_PATH + 16], url[700], arg[710];
    if (start_url(url, sizeof url, g_server_url, g_start_id, g_new_org) != 0) return 0;
    if (!GetWindowsDirectoryA(win, sizeof win)) return 0;
    snprintf(exe, sizeof exe, "%s\\explorer.exe", win);
    snprintf(arg, sizeof arg, "\"%s\"", url);
    return run_as_shell_user(exe, win, arg);
}

/* ======================================================================
 * The window: a panel on the left that says where one is, one page at a time on the right, and
 * the buttons below. Straight corners, thin lines, the colours of the PC's own page (ui/app.css).
 *
 *   how it is used (alone: registered or not) -> licence -> what is agreed to one by one -> registering -> installing -> done
 *
 * A package that brought its code skips the first and the fourth; a PC that is registered
 * already starts with P_AGAIN and is asked for no code. tests\ui\setup_preview.c shows every
 * page without installing anything.
 * ====================================================================== */
enum { P_USE, P_ACCT, P_AGAIN, P_TERMS, P_CONSENT, P_REG, P_WORK, P_DONE };
#define ON(p) (1u << (p))

#define PANEL_W   176
#define VIEW_W    680
#define VIEW_H    470
#define FOOT_Y    412
#define LEFT_X    208       /* where the page begins, and how wide it is */
#define PAGE_W    440
#define CARD_Y(i) (112 + (i) * 98)
#define CARD_H    90
#define BAR_Y     372       /* the moving line while something is waited for */
#define TICK_BAR  1
#define TICK_HOT  2

#define C_INK   RGB(0x00, 0x71, 0x70)
#define C_FG    RGB(0x14, 0x20, 0x1f)
#define C_MUT   RGB(0x5a, 0x6b, 0x6a)
#define C_LINE  RGB(0xdb, 0xe4, 0xe3)
#define C_FOOT  RGB(0xf3, 0xf6, 0xf6)
#define C_TINT  RGB(0xe9, 0xf5, 0xf5)
#define C_RED   RGB(0xc2, 0x2f, 0x3d)
#define C_WHITE RGB(0xff, 0xff, 0xff)

static HWND  g_wnd;
static struct { HWND h; unsigned pages; } g_ctl[40];   /* every control, and the pages it is on */
static int   g_nctl;
static int   g_page;
static int   g_busy;            /* installing: nothing can be pressed */
static int   g_stage;           /* 0 registering, 1 installing the app, 2 starting the monitoring */
static int   g_failed;          /* the installation stopped at g_stage */
static int   g_running;         /* done, and the monitoring works */
static int   g_moved;           /* where the moving line is */
static int   g_msg_bad;         /* the message is about something that went wrong */
static HWND  g_hot;             /* the button under the mouse */
static HWND  g_use[3], g_use_txt[3];    /* by myself, with a code, a new organization */
static HWND  g_acct[2], g_acct_txt[2], g_acct_note;     /* without registering, registered */
static HWND  g_other, g_terms, g_agree;
static HWND  g_c[3], g_ctxt[3], g_cnote;
static HWND  g_lbl_server, g_server, g_lbl_code, g_code, g_open, g_steps;
static HWND  g_title, g_sub, g_msg, g_btn, g_back, g_cancel;
static HFONT g_font, g_font_bold, g_font_big, g_font_code, g_font_no, g_font_icon;
static HBRUSH g_tint;

static int S(int v) { return MulDiv(v, g_dpi, 96); }
static int ticked(HWND h) { return SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED; }
static int waiting(void) { return g_wait & 1; }
/* registered on a page of the console instead of with a code: there is no administrator to turn to
 * but the person at this PC */
static int by_page(void) { return g_alone || g_new_org; }
/* a code is to be typed (or, for one's own PC, the page to be opened) */
static int asks_code(void) { return !g_local && !g_invited && (!g_registered || g_want_code); }

static RECT box(int x, int y, int w, int h) {
    RECT r;
    r.left = S(x); r.top = S(y); r.right = S(x + w); r.bottom = S(y + h);
    return r;
}

static void get_utf8(HWND edit, char* out, int outsz) {
    wchar_t w[600];
    char* p;
    char* e;
    GetWindowTextW(edit, w, 600);
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out, outsz, NULL, NULL);
    out[outsz - 1] = 0;
    for (p = out; *p == ' ' || *p == '\t'; p++) {}
    if (p != out) memmove(out, p, strlen(p) + 1);
    for (e = out + strlen(out); e > out && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'); ) *--e = 0;
}

/* Paint the message now: the caller may block on the network right after. */
static void say(const wchar_t* text, int bad) {
    g_msg_bad = bad;
    SetWindowTextW(g_msg, text);
    RedrawWindow(g_msg, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
}

static const wchar_t* failure_text(int rc) {
    switch (rc) {
        case SD_ENROLL_NET:
            return sd_tw(L"The server cannot be reached. Check that this PC is connected to the internet and try again.");
        case SD_ENROLL_REJECTED:
            return sd_tw(L"This code cannot be used. Ask your administrator for a new code.");
        case SD_ENROLL_SAVE:
        case SD_INSTALL_NOTADMIN:
            return sd_tw(L"The settings could not be saved. Run this as an administrator.");
        case SD_INSTALL_INSECURE:
            return by_page() ? sd_tw(L"The server address is not in a safe form (https://). Please contact sheepdog support.")
                 : sd_tw(L"The server address is not in a safe form (https://). Please tell your administrator.");
        case SD_INSTALL_PACKAGE:
            return sd_tw(L"Some files are missing from this folder. Extract the whole folder you received and try again.");
        case SD_INSTALL_COPY:
            return by_page() ? sd_tw(L"The app could not be installed. Try again, and if it still fails, contact sheepdog support.")
                 : sd_tw(L"The app could not be installed. Try again, and if it still fails, tell your administrator.");
        case SD_INSTALL_SERVICE:
            return by_page() ? sd_tw(L"Monitoring could not be started. Try again, and if it still fails, contact sheepdog support.")
                 : sd_tw(L"Monitoring could not be started. Try again, and if it still fails, tell your administrator.");
        case SD_INSTALL_REBOOT:
            return sd_tw(L"The last removal has not finished yet. Restart the PC and try again.");
        default:
            return by_page() ? sd_tw(L"Registration failed. Please contact sheepdog support.")
                 : sd_tw(L"Registration failed. Please tell your administrator.");
    }
}

/* ---- the licence ---- */

/* the text in the person's language, out of the exe; to free(). NULL = it is not there */
static wchar_t* terms_text(void) {
    HRSRC r = FindResourceW(NULL, MAKEINTRESOURCEW(SD_TERMS_RES + sd_lang()), MAKEINTRESOURCEW(10) /* RT_RCDATA */);
    HGLOBAL g = r ? LoadResource(NULL, r) : NULL;
    const char* p = g ? (const char*)LockResource(g) : NULL;
    int n = p ? (int)SizeofResource(NULL, r) : 0, wn, i, k = 0;
    wchar_t *w, *out;
    if (n <= 0) return NULL;
    wn = MultiByteToWideChar(CP_UTF8, 0, p, n, NULL, 0);
    w = (wchar_t*)malloc((size_t)wn * sizeof *w);
    out = (wchar_t*)malloc(((size_t)wn * 2 + 1) * sizeof *out);
    if (!w || !out) { free(w); free(out); return NULL; }
    MultiByteToWideChar(CP_UTF8, 0, p, n, w, wn);
    for (i = 0; i < wn; i++) {              /* an edit field wants CR LF */
        if (w[i] == L'\r') continue;
        if (w[i] == L'\n') out[k++] = L'\r';
        out[k++] = w[i];
    }
    out[k] = 0;
    free(w);
    return out;
}

/* ---- which page, and what is on it ---- */

static int page_first(void) { return g_registered ? P_AGAIN : g_invited || g_ask_server ? P_TERMS : P_USE; }

/* the page before this one; -1 = there is none to go back to */
static int page_before(void) {
    switch (g_page) {
        case P_ACCT:    return P_USE;
        case P_TERMS:   return page_first() == P_TERMS ? -1 : page_first() == P_USE && g_alone ? P_ACCT : page_first();
        case P_CONSENT: return P_TERMS;
        case P_REG:     return P_CONSENT;
        case P_WORK:    return g_failed && !g_enrolled ? (asks_code() ? P_REG : P_TERMS) : -1;
        default:        return -1;
    }
}

/* everything this page asks for is there */
static int page_ready(void) {
    if (g_page == P_ACCT) return ticked(g_acct[0]) || ticked(g_acct[1]);       /* neither is chosen for them */
    if (g_page == P_TERMS) return ticked(g_agree);
    if (g_page == P_CONSENT) return ticked(g_c[0]) && ticked(g_c[1]) && (g_alone || ticked(g_c[2]));
    if (g_page == P_REG) return !waiting();
    if (g_page == P_WORK) return g_failed;
    return 1;
}

static void buttons(void) {
    const wchar_t* t = sd_tw(L"Next");
    if (g_page == P_REG) t = by_page() ? sd_tw(L"Open the page") : sd_tw(L"Install");
    else if (g_page == P_CONSENT && !asks_code()) t = sd_tw(L"Install");
    else if (g_page == P_TERMS && g_registered && !g_want_code) t = sd_tw(L"Reinstall");
    else if (g_page == P_WORK) t = sd_tw(L"Retry");
    else if (g_page == P_DONE) t = sd_tw(L"Close");
    SetWindowTextW(g_btn, t);
    EnableWindow(g_btn, !g_busy && page_ready());
    ShowWindow(g_btn, (g_page == P_WORK && !g_failed) || waiting() ? SW_HIDE : SW_SHOW);
    ShowWindow(g_back, !g_busy && page_before() >= 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_cancel, g_page == P_DONE ? SW_HIDE : SW_SHOW);
    EnableWindow(g_cancel, !g_busy);
}

static void timer(void) {
    if ((g_page == P_WORK && !g_failed) || (g_page == P_REG && waiting())) SetTimer(g_wnd, TICK_BAR, 30, NULL);
    else KillTimer(g_wnd, TICK_BAR);
}

static void consent_words(void) {
    if (g_alone) {
        SetWindowTextW(g_c[0], sd_tw(L"This PC is mine, or its owner has agreed"));
        SetWindowTextW(g_ctxt[0], sd_tw(L"Do not install it on somebody else's PC without telling them."));
    } else {
        SetWindowTextW(g_c[0], sd_tw(L"I may install this on this PC"));
        SetWindowTextW(g_ctxt[0], sd_tw(L"It is a PC of the organization, and I was told to by the organization or decide for it."));
    }
    SetWindowTextW(g_c[1], sd_tw(L"I agree to the sending of device information, to check suspicious activity"));
    SetWindowTextW(g_ctxt[1], g_alone ? sd_tw(L"What is sent: the device name, the monitoring state, and what was suspicious (app, command, script excerpt, address). Passwords and other typed text, document and mail contents, and the screen are not collected.")
                               : sd_tw(L"What is sent: the device name, its user's name, the monitoring state, and what was suspicious (app, command, script excerpt, address). Passwords and other typed text, document and mail contents, and the screen are not collected."));
    if (g_local) {
        SetWindowTextW(g_c[1], sd_tw(L"I agree to the sending of the version, to receive updates"));
        SetWindowTextW(g_ctxt[1], sd_tw(L"What is sent: a number given to this PC for updates, and the versions of the app and its detection definitions. The device name and what was found are not sent."));
        SetWindowTextW(g_cnote, L"");
    } else if (g_alone) {
        SetWindowTextW(g_c[2], sd_tw(L"Help improve detection (optional)"));
        SetWindowTextW(g_ctxt[2], sd_tw(L"Suspicious code and file names help to respond to new attacks. sheepdog support looks at them after names are made anonymous as far as possible. The same protection reaches you if you do not help, and you can stop at any time."));
        SetWindowTextW(g_cnote, L"");
    } else {
        SetWindowTextW(g_c[2], sd_tw(L"The people who use this PC know about it"));
        SetWindowTextW(g_ctxt[2], sd_tw(L"On the admin page, administrators can see what was suspicious, the running apps and the monitoring record, and can end apps or disconnect the PC."));
        SetWindowTextW(g_cnote, sd_tw(L"Whether to help improve detection is decided by the administrators on the admin page."));
    }
}

static void go(int page) {
    const wchar_t* title = L"";
    const wchar_t* sub = L"";
    HWND focus = g_btn;
    int i, shown = IsWindowVisible(g_wnd);
    if (shown) SendMessageW(g_wnd, WM_SETREDRAW, FALSE, 0);     /* the next page comes at once, not piece by piece */
    g_page = page;
    switch (page) {
        case P_USE:
            title = g_void ? sd_tw(L"The registration is no longer valid") : sd_tw(L"How do you use this PC?");
            sub = g_void ? sd_tw(L"The registration of this PC cannot be used right now. Register it again. Choose how it is used.")
                         : sd_tw(L"sheepdog watches this PC and tells you when it finds suspicious activity.");
            for (i = 0; i < 3; i++) if (ticked(g_use[i])) focus = g_use[i];
            break;
        case P_ACCT:
            title = sd_tw(L"Do you want to register?");
            sub = sd_tw(L"You can use sheepdog without registering. If you register, you can also see the latest information on the admin page.");
            focus = ticked(g_acct[0]) ? g_acct[0] : ticked(g_acct[1]) ? g_acct[1] : g_back;     /* (a round button that gets the keyboard chooses itself) */
            break;
        case P_AGAIN:
            title = sd_tw(L"Reinstalling sheepdog");
            sub = sd_tw(L"This PC is already registered. The registration is kept, so no registration code is needed.");
            break;
        case P_TERMS:
            title = sd_tw(L"License agreement");
            sub = g_invited ? sd_tw(L"You can install it with the invitation you received. There is no code to enter. Read the agreement, and go on if you agree.")
                            : sd_tw(L"Read the agreement, and go on if you agree.");
            focus = g_terms;
            break;
        case P_CONSENT:
            consent_words();
            title = sd_tw(L"Please confirm");
            sub = g_alone && !g_local ? sd_tw(L"Read each one and tick it. The last one is up to you.") : sd_tw(L"Read each one and tick it.");
            focus = g_c[0];
            break;
        case P_REG:
            if (by_page() && waiting()) {
                title = sd_tw(L"Register in the browser");
                sub = sd_tw(L"Register on the page that opened, and the installation goes on by itself.");
                focus = g_open;
            } else if (by_page()) {
                title = g_new_org ? sd_tw(L"Register your organization") : sd_tw(L"Register in the browser");
                sub = g_new_org ? sd_tw(L"You register the organization in the browser and become its administrator. This PC is the first one.")
                    : sd_tw(L"You make a login for the admin page, where you see what was found. No registration code is needed.");
            } else {
                title = sd_tw(L"Enter the registration code");
                sub = g_registered ? sd_tw(L"Enter a new registration code. If you leave it empty, the current registration is kept.")
                                   : sd_tw(L"This is the code you received from your administrator.");
                focus = g_ask_server && !g_server_url[0] ? g_server : g_code;
            }
            break;
        case P_WORK:
            title = g_failed ? sd_tw(L"Try again") : sd_tw(L"Installing sheepdog");
            sub = g_failed && g_local ? L""
                : g_failed && g_enrolled ? sd_tw(L"The registration is done. You do not need to enter the code again.")
                : g_failed ? L"" : sd_tw(L"This takes about a minute. Please wait.");
            break;
        case P_DONE:
            title = g_local ? sd_tw(L"Installed") : g_used_code ? sd_tw(L"Registered") : sd_tw(L"Reinstalled");
            break;
    }
    SetWindowTextW(g_title, title);
    SetWindowTextW(g_sub, sub);
    for (i = 0; i < g_nctl; i++) {
        int on = (g_ctl[i].pages & ON(page)) != 0;
        if (page == P_REG) {        /* one page, three looks: a code, before the page was opened, after */
            HWND h = g_ctl[i].h;
            if (h == g_lbl_code || h == g_code) on = !by_page();
            if (h == g_lbl_server || h == g_server) on = !by_page() && g_ask_server;
            if (h == g_steps) on = by_page() && !waiting();
            if (h == g_open) on = by_page() && waiting();
            if (h == g_msg) on = !waiting();        /* the line about waiting is drawn there */
        }
        if (g_local && (g_ctl[i].h == g_c[2] || g_ctl[i].h == g_ctxt[2])) on = 0;       /* nothing is sent that could help */
        ShowWindow(g_ctl[i].h, on ? SW_SHOW : SW_HIDE);
    }
    say(L"", 0);
    buttons();
    timer();
    if (shown) SendMessageW(g_wnd, WM_SETREDRAW, TRUE, 0);
    RedrawWindow(g_wnd, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN);
    if (IsWindowEnabled(focus)) SetFocus(focus);
    if (focus == g_terms) SendMessageW(g_terms, EM_SETSEL, 0, 0);
}

/* ---- installing ---- */

static void progress_cb(void* ctx, const wchar_t* msg) {
    PostMessageW((HWND)ctx, WM_SD_PROGRESS, 0, (LPARAM)msg);
}

/* the network and the installer can take a while: keep them off the UI thread */
static DWORD WINAPI install_thread(LPVOID arg) {
    HWND hwnd = (HWND)arg;
    int flags = 0;
    int rc = install_all(g_job_server, g_job_code, progress_cb, hwnd, &flags);
    PostMessageW(hwnd, WM_SD_DONE, (WPARAM)rc, (LPARAM)flags);
    return 0;
}

static void on_done(int rc, int flags);

static void install(void) {
    HANDLE th;
    if (g_local) sd_copy(g_job_code, sizeof g_job_code, SD_LOCAL_TOKEN);
    else if (g_invited) sd_copy(g_job_code, sizeof g_job_code, g_pkg_code);
    else if (by_page()) sd_copy(g_job_code, sizeof g_job_code, g_start_secret);
    else get_utf8(g_code, g_job_code, sizeof g_job_code);
    if (g_registered && !g_want_code) g_job_code[0] = 0;
    if (g_ask_server) get_utf8(g_server, g_job_server, sizeof g_job_server);
    else sd_copy(g_job_server, sizeof g_job_server, g_server_url);

    if (g_page == P_REG && g_ask_server && !g_job_server[0]) { say(sd_tw(L"Enter the server address."), 1); SetFocus(g_server); return; }
    if (g_enrolled) g_job_code[0] = 0;    /* already accepted: keep that registration */
    else if (!g_job_code[0] && !g_registered) { say(sd_tw(L"Enter the registration code."), 1); SetFocus(g_code); return; }
    g_used_code = g_enrolled || g_job_code[0];
    enroll_consent(SD_TERMS_VER, g_local ? 0 : g_alone ? ticked(g_c[2]) : -1);
    sd_log("setup: the person agreed to the licence (%s)", SD_TERMS_VER);

    g_busy = 1;
    g_failed = 0;
    g_stage = g_job_code[0] && !g_local ? 0 : 1;
    go(P_WORK);
    th = CreateThread(NULL, 0, install_thread, g_wnd, 0, NULL);
    if (th) CloseHandle(th);
    else on_done(SD_ENROLL_OTHER, 0);
}

static void on_progress(const wchar_t* msg) {
    if (wcscmp(msg, sd_tw(L"Installing the app…")) == 0) g_stage = 1;
    if (wcscmp(msg, sd_tw(L"Starting the monitoring…")) == 0) g_stage = 2;
    InvalidateRect(g_wnd, NULL, FALSE);
}

static void on_done(int rc, int flags) {
    g_busy = 0;
    if (rc != 0) {
        /* did it get as far as registering? (an older registration that was
         * already on this PC does not count: the code typed here is still unused) */
        if (flags & SD_INST_ENROLLED) g_enrolled = 1;
        /* an older copy's icon was closed to replace its file: bring it back
         * (does nothing when no copy is installed; a second one exits at once) */
        start_tray_installed();
        if (rc == SD_ENROLL_REJECTED && !g_enrolled) {
            /* back to where a code comes from */
            const wchar_t* why = by_page()
                ? sd_tw(L"The registration on the page can no longer be used. Open the page again.")
                : g_invited
                ? sd_tw(L"The invitation you received has already been used or has expired. Ask your administrator for a registration code or a new invitation.")
                : failure_text(rc);
            g_invited = 0;
            go(P_REG);
            say(why, 1);
            return;
        }
        g_failed = 1;
        go(P_WORK);
        say(failure_text(rc), 1);
        return;
    }
    {
        /* started directly as Administrator: nobody is waiting to start the tray. The launcher
         * (when there is one) starts it again after this window closes; either way the icon
         * should be there by now */
        int tray = start_tray(g_used_code);
        g_running = (flags & SD_INST_RUNNING) != 0;
        g_done = 1;
        go(P_DONE);
        SetWindowTextW(g_sub, !g_running && g_local
            ? sd_tw(L"The app is installed, but monitoring has not started yet. Restart the PC, and if it still has not started, contact sheepdog support.")
            : !g_running && by_page()
            ? sd_tw(L"The PC is registered, but monitoring has not started yet. Restart the PC, and if it still has not started, contact sheepdog support.")
            : !g_running
            ? sd_tw(L"The PC is registered, but monitoring has not started yet. Please tell your administrator.")
            : tray || g_from_launcher
            ? sd_tw(L"Monitoring of this PC has started. A shield icon appears next to the clock. Normally you do not need to do anything.")
            : sd_tw(L"Monitoring of this PC has started. From the next time you sign in, a shield icon appears next to the clock. Normally you do not need to do anything."));
    }
}

/* ---- one's own PC, or the first one of an organization: registered on a page of the console, with no code ---- */

/* the network can take a while: asked on a thread of its own, until it is another wait's turn */
static DWORD WINAPI start_thread(LPVOID arg) {
    LONG mine = (LONG)(INT_PTR)arg;
    ULONGLONG until = GetTickCount64() + START_WAIT_MS;
    char id[SD_START_ID + 1];
    int r = 0;
    sd_copy(id, sizeof id, g_start_id);
    while (g_wait == mine && r == 0 && GetTickCount64() < until) {
        Sleep(START_ASK_MS);
        if (g_wait == mine) r = start_ready(g_server_url, id);
    }
    PostMessageW(g_wnd, WM_SD_START, (WPARAM)r, (LPARAM)mine);
    return 0;
}

static void stop_waiting(void) { if (waiting()) InterlockedIncrement(&g_wait); }

static void begin_page(void) {
    HANDLE th;
    if (start_new(g_start_secret, g_start_id, g_start_no) != 0 || !open_start_page()) {
        say(sd_tw(L"The browser could not be opened. Register on the admin page, get a registration code there, and enter it under “I have a registration code”."), 1);
        return;
    }
    /* even -> odd: this wait's number */
    th = CreateThread(NULL, 0, start_thread, (LPVOID)(INT_PTR)InterlockedIncrement(&g_wait), 0, NULL);
    if (!th) { stop_waiting(); say(failure_text(SD_ENROLL_OTHER), 1); return; }
    CloseHandle(th);
    go(P_REG);
}

static void on_start(int r, LONG which) {
    if (which != g_wait || !waiting()) return;      /* an older wait */
    stop_waiting();
    if (r == 1) { SetForegroundWindow(g_wnd); install(); return; }
    go(P_REG);
    say(r < 0 ? sd_tw(L"This server cannot register a PC without a code yet. Get a registration code on the admin page, and enter it under “I have a registration code”.")
              : sd_tw(L"The time has run out. Open the page again."), 1);
}

/* ---- the buttons ---- */

static void next(void) {
    if (!IsWindowEnabled(g_btn) || !IsWindowVisible(g_btn)) return;
    switch (g_page) {
        case P_USE:     g_alone = ticked(g_use[0]); g_new_org = ticked(g_use[2]);
                        g_local = g_alone && ticked(g_acct[0]); go(g_alone ? P_ACCT : P_TERMS); return;
        case P_ACCT:    g_local = ticked(g_acct[0]); go(P_TERMS); return;
        case P_AGAIN:   g_want_code = ticked(g_other); go(P_TERMS); return;
        case P_TERMS:   if (g_registered && !g_want_code) install(); else go(P_CONSENT); return;
        case P_CONSENT: if (asks_code()) go(P_REG); else install(); return;
        case P_REG:     if (by_page()) begin_page(); else install(); return;
        case P_WORK:    install(); return;
        case P_DONE:    DestroyWindow(g_wnd); return;
    }
}

static void back(void) {
    int to = page_before();
    if (g_busy || to < 0) return;
    stop_waiting();
    g_failed = 0;
    go(to);
}

/* ---- drawing ---- */

static void fill(HDC dc, RECT r, COLORREF c) {
    HBRUSH b = CreateSolidBrush(c);
    FillRect(dc, &r, b);
    DeleteObject(b);
}

static void frame(HDC dc, RECT r, COLORREF c, int thick) {
    HBRUSH b = CreateSolidBrush(c);
    for (; thick > 0; thick--) { FrameRect(dc, &r, b); InflateRect(&r, -1, -1); }
    DeleteObject(b);
}

static void text(HDC dc, const wchar_t* s, RECT r, HFONT f, COLORREF c, UINT how) {
    HGDIOBJ old = SelectObject(dc, f);
    SetTextColor(dc, c);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, s, -1, &r, how | DT_NOPREFIX);
    SelectObject(dc, old);
}

static void shield(HDC dc, int x, int y, int size, int warn, int alpha) {
    HICON i = sd_trayicon_make(S(size), warn);
    if (!i) return;
    if (alpha >= 255) DrawIconEx(dc, S(x), S(y), i, S(size), S(size), 0, NULL, DI_NORMAL);
    else {
        /* faint: what is there, with the shield on it, laid over what is there */
        HDC m = CreateCompatibleDC(dc);
        HBITMAP b = CreateCompatibleBitmap(dc, S(size), S(size));
        HGDIOBJ old = SelectObject(m, b);
        BLENDFUNCTION f;
        f.BlendOp = AC_SRC_OVER; f.BlendFlags = 0; f.SourceConstantAlpha = (BYTE)alpha; f.AlphaFormat = 0;
        BitBlt(m, 0, 0, S(size), S(size), dc, S(x), S(y), SRCCOPY);
        DrawIconEx(m, 0, 0, i, S(size), S(size), 0, NULL, DI_NORMAL);
        GdiAlphaBlend(dc, S(x), S(y), S(size), S(size), m, 0, 0, S(size), S(size), f);
        SelectObject(m, old);
        DeleteObject(b);
        DeleteDC(m);
    }
    DestroyIcon(i);
}

/* the panel on the left: whose this is, and how far one has come */
static void draw_panel(HDC dc) {
    TRIVERTEX v[2];
    GRADIENT_RECT g = { 0, 1 };
    const wchar_t* name[6];
    int page[6], n = 0, i, now = 0, clip;
    char ver[40];
    wchar_t wver[40];
    v[0].x = 0; v[0].y = 0; v[0].Red = 0x0000; v[0].Green = 0x6900; v[0].Blue = 0x6a00; v[0].Alpha = 0;
    v[1].x = S(PANEL_W); v[1].y = S(VIEW_H); v[1].Red = 0x0000; v[1].Green = 0x8000; v[1].Blue = 0x7f00; v[1].Alpha = 0;
    GdiGradientFill(dc, v, 2, &g, 1, GRADIENT_FILL_RECT_V);
    clip = SaveDC(dc);
    IntersectClipRect(dc, 0, 0, S(PANEL_W), S(VIEW_H));
    shield(dc, 30, 268, 230, 0, 46);
    RestoreDC(dc, clip);
    shield(dc, 22, 26, 34, 0, 255);
    text(dc, L"sheepdog", box(64, 24, PANEL_W - 70, 24), g_font_big, C_WHITE, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
    text(dc, sd_tw(L"PC monitoring"), box(64, 48, PANEL_W - 68, 18), g_font, RGB(0xe8, 0xf7, 0xf6), DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

    if (g_registered) { name[n] = sd_tw(L"Reinstall"); page[n++] = P_AGAIN; }
    else if (page_first() == P_USE) { name[n] = sd_tw(L"How it is used"); page[n++] = P_USE; }
    name[n] = sd_tw(L"License"); page[n++] = P_TERMS;
    if (!g_registered || g_want_code) { name[n] = sd_tw(L"Confirmation"); page[n++] = P_CONSENT; }
    if (asks_code()) { name[n] = sd_tw(L"Registration"); page[n++] = P_REG; }
    name[n] = sd_tw(L"Installation"); page[n++] = P_WORK;
    name[n] = sd_tw(L"Finished"); page[n++] = P_DONE;
    for (i = 0; i < n; i++) if (page[i] == (g_page == P_ACCT ? P_USE : g_page)) now = i;
    for (i = 0; i < n; i++) {
        int y = 104 + i * 32, past = i < now || g_page == P_DONE;
        RECT dot = box(26, y + 7, 8, 8);
        if (i == now) fill(dc, box(0, y - 2, 3, 26), C_WHITE);
        if (past) text(dc, L"\xE73E", box(22, y, 18, 22), g_font_icon, C_WHITE, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        else if (i == now) fill(dc, dot, C_WHITE);
        else frame(dc, dot, RGB(0xb5, 0xdc, 0xda), 1);
        text(dc, name[i], box(48, y, PANEL_W - 52, 22), i == now ? g_font_bold : g_font,
             i == now ? C_WHITE : past ? C_WHITE : RGB(0xd6, 0xee, 0xed), DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    }
    snprintf(ver, sizeof ver, "%s", SD_VERSION);
    MultiByteToWideChar(CP_UTF8, 0, ver, -1, wver, 40);
    text(dc, wver, box(22, VIEW_H - 48, PANEL_W - 30, 18), g_font, C_WHITE, DT_LEFT | DT_SINGLELINE);
    text(dc, L"PAPS, N.P.O.", box(22, VIEW_H - 30, PANEL_W - 30, 18), g_font, C_WHITE, DT_LEFT | DT_SINGLELINE);
}

/* one of the ways to use it: the chosen one has a frame and a tint */
static void draw_card(HDC dc, int i, int on, const wchar_t* glyph) {
    RECT r = box(LEFT_X, CARD_Y(i), PAGE_W, CARD_H);
    fill(dc, r, on ? C_TINT : C_WHITE);
    frame(dc, r, on ? C_INK : C_LINE, on ? S(2) : 1);
    text(dc, glyph, box(LEFT_X + 14, CARD_Y(i), 44, CARD_H), g_font_no, on ? C_INK : C_MUT, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
}

static void draw_bar(HDC dc) {
    RECT r = box(LEFT_X, BAR_Y, PAGE_W, 3), m;
    int w = r.right - r.left, seg = w / 4;
    fill(dc, r, C_LINE);
    m = r;
    m.left = r.left + (g_moved % (w + seg)) - seg;
    m.right = m.left + seg;
    if (m.left < r.left) m.left = r.left;
    if (m.right > r.right) m.right = r.right;
    fill(dc, m, BRAND);
}

/* what is done, what is under way, what is still to come */
static void draw_work(HDC dc) {
    const wchar_t* name[3];
    int i, first = g_used_code && !g_local ? 0 : 1;
    name[0] = sd_tw(L"Register this PC");
    name[1] = sd_tw(L"Install the app");
    name[2] = sd_tw(L"Start the monitoring");
    if (g_failed && g_enrolled && g_stage < 1) g_stage = 1;
    for (i = first; i < 3; i++) {
        int y = 128 + (i - first) * 44, bad = g_failed && i == g_stage, past = i < g_stage;
        const wchar_t* m = past ? L"\xE73E" : bad ? L"\xE783" : i == g_stage ? L"\xE76C" : L"\xE739";
        text(dc, m, box(LEFT_X, y, 28, 28), g_font_icon, bad ? C_RED : past || i == g_stage ? C_INK : C_LINE, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        text(dc, name[i], box(LEFT_X + 34, y, PAGE_W - 34, 28), i == g_stage ? g_font_bold : g_font,
             i <= g_stage ? C_FG : C_MUT, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        if (i < 2) fill(dc, box(LEFT_X, y + 36, PAGE_W, 1), C_LINE);
    }
}

static void draw(HDC dc) {
    fill(dc, box(PANEL_W, 0, VIEW_W - PANEL_W + 4, VIEW_H + 4), C_WHITE);
    fill(dc, box(PANEL_W, FOOT_Y, VIEW_W - PANEL_W + 4, VIEW_H - FOOT_Y + 4), C_FOOT);
    fill(dc, box(PANEL_W, FOOT_Y, VIEW_W - PANEL_W + 4, 1), C_LINE);
    draw_panel(dc);
    if (g_page == P_USE) {
        static const wchar_t* const PIC[3] = { L"\xE77B", L"\xE8D7", L"\xE716" };    /* a person, a key, people */
        int i;
        for (i = 0; i < 3; i++) draw_card(dc, i, ticked(g_use[i]), PIC[i]);
    } else if (g_page == P_ACCT) {
        draw_card(dc, 0, ticked(g_acct[0]), L"\xE977");      /* a PC; a letter */
        draw_card(dc, 1, ticked(g_acct[1]), L"\xE715");
    } else if (g_page == P_TERMS) {
        frame(dc, box(LEFT_X, 112, PAGE_W, 248), C_LINE, 1);
    } else if (g_page == P_CONSENT) {
        fill(dc, box(LEFT_X, 192, PAGE_W, 1), C_LINE);
        if (!g_local) fill(dc, box(LEFT_X, 278, PAGE_W, 1), C_LINE);
    } else if (g_page == P_REG && waiting()) {
        wchar_t no[8];
        fill(dc, box(LEFT_X, 124, PAGE_W, 128), C_TINT);
        text(dc, sd_tw(L"Check that the page shows the same number."), box(LEFT_X + 16, 136, PAGE_W - 32, 22), g_font, C_FG, DT_CENTER | DT_SINGLELINE);
        _snwprintf(no, 8, L"%hs", g_start_no);
        no[7] = 0;
        text(dc, no, box(LEFT_X, 162, PAGE_W, 76), g_font_code, C_INK, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
        draw_bar(dc);
        text(dc, sd_tw(L"Waiting for the registration…"), box(LEFT_X, BAR_Y - 28, PAGE_W, 20), g_font, C_MUT, DT_LEFT | DT_SINGLELINE);
    } else if (g_page == P_WORK) {
        draw_work(dc);
        if (!g_failed) draw_bar(dc);
    } else if (g_page == P_DONE) {
        shield(dc, LEFT_X + PAGE_W / 2 - 56, 196, 112, !g_running, 255);
    }
}

/* flat, with straight corners: the one that goes on is filled */
static void draw_button(const DRAWITEMSTRUCT* d) {
    int off = (d->itemState & ODS_DISABLED) != 0, down = (d->itemState & ODS_SELECTED) != 0;
    int hot = d->hwndItem == g_hot && !off, main = d->hwndItem == g_btn;
    wchar_t t[80];
    RECT r = d->rcItem;
    GetWindowTextW(d->hwndItem, t, 80);
    if (main) fill(d->hDC, r, off ? RGB(0xc9, 0xd5, 0xd4) : down ? RGB(0x00, 0x52, 0x51) : hot ? RGB(0x00, 0x85, 0x84) : C_INK);
    else {
        fill(d->hDC, r, down ? C_LINE : hot ? C_TINT : C_WHITE);
        frame(d->hDC, r, hot ? C_INK : RGB(0xb9, 0xc8, 0xc7), 1);
    }
    text(d->hDC, t, r, main ? g_font_bold : g_font, main ? (off ? RGB(0x6d, 0x7f, 0x7e) : C_WHITE) : off ? RGB(0x9a, 0xaa, 0xa9) : C_FG,
         DT_CENTER | DT_SINGLELINE | DT_VCENTER);
    if ((d->itemState & ODS_FOCUS) && !(d->itemState & ODS_NOFOCUSRECT)) {
        InflateRect(&r, -S(3), -S(3));
        frame(d->hDC, r, main ? C_WHITE : C_INK, 1);
    }
}

/* ---- making it ---- */

static HWND mk(unsigned pages, const wchar_t* cls, const wchar_t* t, DWORD style,
               int x, int y, int w, int h, int id, HFONT font) {
    HWND c = CreateWindowExW(0, cls, t, WS_CHILD | style, S(x), S(y), S(w), S(h), g_wnd, (HMENU)(INT_PTR)id,
                             GetModuleHandleW(NULL), NULL);
    SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE);
    if (g_nctl < (int)(sizeof g_ctl / sizeof g_ctl[0])) { g_ctl[g_nctl].h = c; g_ctl[g_nctl++].pages = pages; }
    return c;
}

static void make_controls(void) {
    const DWORD tick = BS_AUTOCHECKBOX | WS_TABSTOP, own = BS_OWNERDRAW | WS_TABSTOP;
    const unsigned all = ~0u;
    const wchar_t *name[3], *what[3];
    wchar_t wsrv[512];
    wchar_t* t;
    int i, y;
    g_title = mk(all, L"STATIC", L"", SS_NOPREFIX, LEFT_X, 28, PAGE_W, 30, 0, g_font_big);
    g_sub = mk(all, L"STATIC", L"", SS_NOPREFIX, LEFT_X, 64, PAGE_W, 44, 0, g_font);

    name[0] = sd_tw(L"Personal use");
    name[1] = sd_tw(L"Organization or work account: I have a registration code");
    name[2] = sd_tw(L"Organization or work account: for the first time");
    what[0] = sd_tw(L"For your own PC. You see what was found yourself. No registration code is needed.");
    what[1] = sd_tw(L"Enter the registration code you received from your administrator.");
    what[2] = sd_tw(L"Register the organization in the browser. It is free to start. You become its administrator, and this PC is the first one.");
    for (i = 0; i < 3; i++)
        g_use[i] = mk(ON(P_USE), L"BUTTON", name[i], BS_AUTORADIOBUTTON | (i ? 0 : WS_TABSTOP | WS_GROUP), LEFT_X + 66, CARD_Y(i) + 12, 364, 24, IDC_SOLO + i, g_font_bold);
    for (i = 0; i < 3; i++)
        g_use_txt[i] = mk(ON(P_USE), L"STATIC", what[i], SS_NOPREFIX | SS_NOTIFY | (i ? 0 : WS_GROUP), LEFT_X + 84, CARD_Y(i) + 38, 346, 44, IDC_USE_TXT + i, g_font);
    SendMessageW(g_use[0], BM_SETCHECK, BST_CHECKED, 0);

    name[0] = sd_tw(L"Use it without registering");
    name[1] = sd_tw(L"Register and use it");
    what[0] = sd_tw(L"No email address is needed. What was found stays on this PC only.");
    what[1] = sd_tw(L"You register with an email address. You can also see what was found from a phone, and you are told by email.");
    for (i = 0; i < 2; i++)
        g_acct[i] = mk(ON(P_ACCT), L"BUTTON", name[i], BS_AUTORADIOBUTTON | (i ? 0 : WS_TABSTOP | WS_GROUP), LEFT_X + 66, CARD_Y(i) + 12, 364, 24, IDC_ACCT + i, g_font_bold);
    for (i = 0; i < 2; i++)
        g_acct_txt[i] = mk(ON(P_ACCT), L"STATIC", what[i], SS_NOPREFIX | SS_NOTIFY | (i ? 0 : WS_GROUP), LEFT_X + 84, CARD_Y(i) + 38, 346, 44, IDC_ACCT_TXT + i, g_font);
    g_acct_note = mk(ON(P_ACCT), L"STATIC", sd_tw(L"Some of what is found reaches only those who registered. You can also register later."), SS_NOPREFIX, LEFT_X, CARD_Y(2) + 4, PAGE_W, 44, 0, g_font);

    /* a registered PC keeps its registration: the field is not shown, so that nobody thinks a
     * code has to be fetched again (that made
     * a second row for the same PC in the console). Whoever does hold a new code ticks this. */
    g_other = mk(ON(P_AGAIN), L"BUTTON", sd_tw(L"Register again with another registration code"), tick, LEFT_X, 128, PAGE_W, 24, IDC_OTHER, g_font);

    g_terms = mk(ON(P_TERMS), L"EDIT", L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_TABSTOP, LEFT_X + 10, 113, PAGE_W - 11, 246, 0, g_font);
    t = terms_text();
    if (t) SetWindowTextW(g_terms, t);
    g_agree = mk(ON(P_TERMS), L"BUTTON", sd_tw(L"I agree to the license agreement"), tick, LEFT_X, 372, PAGE_W, 24, IDC_AGREE, g_font_bold);
    /* nobody agrees to what cannot be read */
    if (!t) { EnableWindow(g_agree, FALSE); sd_log("setup: the text of the licence is missing from this exe"); }
    free(t);

    for (i = 0; i < 3; i++) {
        y = 110 + i * 86;
        g_c[i] = mk(ON(P_CONSENT), L"BUTTON", L"", tick, LEFT_X, y, PAGE_W, 24, IDC_CONSENT + i, g_font_bold);
        g_ctxt[i] = mk(ON(P_CONSENT), L"STATIC", L"", SS_NOPREFIX, LEFT_X + 18, y + 25, PAGE_W - 18, 54, 0, g_font);
    }
    g_cnote = mk(ON(P_CONSENT), L"STATIC", L"", SS_NOPREFIX, LEFT_X, 372, PAGE_W, 36, 0, g_font);

    y = 124;
    MultiByteToWideChar(CP_UTF8, 0, g_server_url, -1, wsrv, 512);
    wsrv[511] = 0;
    g_lbl_server = mk(ON(P_REG), L"STATIC", sd_tw(L"Server address"), 0, LEFT_X, y, PAGE_W, 20, 0, g_font);
    g_server = mk(ON(P_REG), L"EDIT", wsrv, WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, LEFT_X, y + 22, PAGE_W, 28, IDC_SERVER, g_font);
    if (g_ask_server) y += 66;
    g_lbl_code = mk(ON(P_REG), L"STATIC", sd_tw(L"Registration code"), 0, LEFT_X, y, PAGE_W, 20, 0, g_font);
    g_code = mk(ON(P_REG), L"EDIT", L"", WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_UPPERCASE, LEFT_X, y + 24, PAGE_W, 32, IDC_CODE, g_font_big);
    SendMessageW(g_code, EM_SETLIMITTEXT, 100, 0);
    SendMessageW(g_code, 0x1501 /* EM_SETCUEBANNER */, TRUE, (LPARAM)L"XXXX-XXXX-XXXX");
    g_steps = mk(ON(P_REG), L"STATIC", sd_tw(L"1.  Press “Open the page”. The page opens in your browser.\n\n2.  Enter your name, email address and a password, and register. If you have registered before, log in.\n\n3.  This window then goes on by itself."),
                 SS_NOPREFIX, LEFT_X, 124, PAGE_W, 160, 0, g_font);
    g_open = mk(ON(P_REG), L"BUTTON", sd_tw(L"Open the page again"), own, LEFT_X, 268, 180, 32, IDC_OPEN, g_font);

    g_msg = mk(ON(P_REG) | ON(P_WORK), L"STATIC", L"", SS_NOPREFIX, LEFT_X, 306, PAGE_W, 60, 0, g_font);
    g_back = mk(all, L"BUTTON", sd_tw(L"Back"), own, 312, 425, 100, 32, IDC_BACK, g_font);
    g_btn = mk(all, L"BUTTON", L"", own, 420, 425, 124, 32, IDOK, g_font_bold);
    g_cancel = mk(all, L"BUTTON", sd_tw(L"Cancel"), own, 552, 425, 100, 32, IDCANCEL, g_font);
}

static int is_ours(HWND h) { return h == g_btn || h == g_back || h == g_cancel || h == g_open; }

static void hot(HWND h) {
    if (!is_ours(h)) h = NULL;
    if (h == g_hot) return;
    if (g_hot) InvalidateRect(g_hot, NULL, FALSE);
    g_hot = h;
    if (h) { InvalidateRect(h, NULL, FALSE); SetTimer(g_wnd, TICK_HOT, 100, NULL); }
    else KillTimer(g_wnd, TICK_HOT);
}

static void pick_of(HWND* h, int n, int which) {
    int i;
    for (i = 0; i < n; i++) SendMessageW(h[i], BM_SETCHECK, i == which ? BST_CHECKED : BST_UNCHECKED, 0);
    SetFocus(h[which]);
    buttons();
    RedrawWindow(g_wnd, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN);
}
static void pick(int which) { pick_of(g_use, 3, which); }
static void pick_acct(int which) { pick_of(g_acct, 2, which); }

static LRESULT CALLBACK setup_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            g_wnd = hwnd;
            make_controls();
            go(page_first());
            return 0;
        case WM_COMMAND:
            if (HIWORD(wp) != BN_CLICKED && lp) return 0;       /* (a text's STN_CLICKED is 0 as well) */
            switch (LOWORD(wp)) {
                case IDOK:         next(); break;
                case IDC_BACK:     back(); break;
                case IDCANCEL:     if (!g_busy) DestroyWindow(hwnd); break;     /* not in the middle of installing */
                case IDC_OPEN:     if (waiting()) open_start_page(); break;
                case IDC_SOLO:
                case IDC_ORG:
                case IDC_NEW:      RedrawWindow(hwnd, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN); break;
                case IDC_ACCT:
                case IDC_ACCT + 1: buttons(); RedrawWindow(hwnd, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN); break;
                case IDC_ACCT_TXT:
                case IDC_ACCT_TXT + 1: pick_acct(LOWORD(wp) - IDC_ACCT_TXT); break;
                case IDC_USE_TXT:
                case IDC_USE_TXT + 1:
                case IDC_USE_TXT + 2: pick(LOWORD(wp) - IDC_USE_TXT); break;
                default:           buttons(); break;            /* a tick box: may one go on now */
            }
            return 0;
        case WM_LBUTTONDOWN:
            if (g_page == P_USE || g_page == P_ACCT) {
                POINT p;
                int i, n = g_page == P_USE ? 3 : 2;
                p.x = (short)LOWORD(lp); p.y = (short)HIWORD(lp);
                for (i = 0; i < n; i++) {
                    RECT r = box(LEFT_X, CARD_Y(i), PAGE_W, CARD_H);
                    if (!PtInRect(&r, p)) continue;
                    if (n == 3) pick(i); else pick_acct(i);
                }
            }
            return 0;
        case WM_CLOSE:
            if (!g_busy) DestroyWindow(hwnd);
            return 0;
        case WM_SD_PROGRESS:
            on_progress((const wchar_t*)lp);
            return 0;
        case WM_SD_DONE:
            on_done((int)wp, (int)lp);
            return 0;
        case WM_SD_START:
            on_start((int)wp, (LONG)lp);
            return 0;
        case DM_GETDEFID: {         /* Enter: the button one is on, else the one that goes on */
            HWND f = GetFocus();
            return MAKELRESULT(is_ours(f) ? GetDlgCtrlID(f) : IDOK, DC_HASDEFID);
        }
        case WM_TIMER:
            if (wp == TICK_BAR) {
                RECT r = box(LEFT_X, BAR_Y, PAGE_W, 3);
                g_moved = (g_moved + S(6)) % 1000000;
                InvalidateRect(hwnd, &r, FALSE);
            } else if (wp == TICK_HOT) {
                POINT p;
                GetCursorPos(&p);
                hot(WindowFromPoint(p));
            }
            return 0;
        case WM_SETCURSOR:
            hot((HWND)wp);
            break;
        case WM_DRAWITEM:
            draw_button((const DRAWITEMSTRUCT*)lp);
            return TRUE;
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORSTATIC: {
            HWND c = (HWND)lp;
            int i, tint = 0, grey = c == g_sub || c == g_cnote || c == g_acct_note;
            for (i = 0; i < 3; i++) {
                if ((c == g_use[i] || c == g_use_txt[i]) && ticked(g_use[i])) tint = 1;
                if (c == g_use_txt[i] || c == g_ctxt[i]) grey = 1;
            }
            for (i = 0; i < 2; i++) {
                if ((c == g_acct[i] || c == g_acct_txt[i]) && ticked(g_acct[i])) tint = 1;
                if (c == g_acct_txt[i]) grey = 1;
            }
            SetBkMode((HDC)wp, TRANSPARENT);
            SetTextColor((HDC)wp, c == g_msg && g_msg_bad ? C_RED : grey ? C_MUT : C_FG);
            SetBkColor((HDC)wp, tint ? C_TINT : C_WHITE);
            return (LRESULT)(tint ? g_tint : (HBRUSH)GetStockObject(WHITE_BRUSH));
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(hwnd, &ps), m;
            int w = ps.rcPaint.right - ps.rcPaint.left, h = ps.rcPaint.bottom - ps.rcPaint.top;
            HBITMAP b;
            HGDIOBJ old;
            RECT bar = box(LEFT_X, BAR_Y, PAGE_W, 3);
            if (w > 0 && h > 0) {
                if (EqualRect(&ps.rcPaint, &bar)) draw_bar(dc);
                else {
                    RECT all;
                    GetClientRect(hwnd, &all);
                    m = CreateCompatibleDC(dc);
                    b = CreateCompatibleBitmap(dc, all.right, all.bottom);
                    old = SelectObject(m, b);
                    draw(m);
                    BitBlt(dc, ps.rcPaint.left, ps.rcPaint.top, w, h, m, ps.rcPaint.left, ps.rcPaint.top, SRCCOPY);
                    SelectObject(m, old);
                    DeleteObject(b);
                    DeleteDC(m);
                }
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_DESTROY:
            stop_waiting();
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static HFONT font_of(LOGFONTW lf, int num, int den, int weight, const wchar_t* face) {
    lf.lfHeight = MulDiv(lf.lfHeight, num, den);
    lf.lfWeight = weight;
    if (face) wcscpy(lf.lfFaceName, face);
    return CreateFontIndirectW(&lf);
}

/* the window, with what g_* say about this PC; NULL = it could not be made */
static HWND setup_make(void) {
    WNDCLASSW wc;
    NONCLIENTMETRICSW ncm;
    RECT rc;
    HDC dc;
    int w, h;
    /* WS_CLIPCHILDREN: the window's own painting never goes over a control */
    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;

    SetProcessDPIAware();
    LoadLibraryW(L"comctl32.dll");   /* v6 via the manifest: themed edit/button */
    dc = GetDC(NULL);
    g_dpi = GetDeviceCaps(dc, LOGPIXELSX);
    ReleaseDC(NULL, dc);

    memset(&ncm, 0, sizeof ncm);
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0);
    g_font = font_of(ncm.lfMessageFont, 1, 1, FW_NORMAL, NULL);
    g_font_bold = font_of(ncm.lfMessageFont, 1, 1, FW_BOLD, NULL);
    g_font_big = font_of(ncm.lfMessageFont, 3, 2, FW_BOLD, NULL);
    g_font_code = font_of(ncm.lfMessageFont, 4, 1, FW_BOLD, NULL);
    g_font_icon = font_of(ncm.lfMessageFont, 5, 4, FW_NORMAL, L"Segoe MDL2 Assets");
    g_font_no = font_of(ncm.lfMessageFont, 9, 4, FW_NORMAL, L"Segoe MDL2 Assets");
    g_tint = CreateSolidBrush(C_TINT);

    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = setup_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"sheepdogSetupWnd";
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));   /* IDC_ARROW */
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(1));   /* the shield (sheepdog.rc) */
    if (!wc.hIcon) wc.hIcon = LoadIconW(NULL, MAKEINTRESOURCEW(32518));       /* IDI_SHIELD */
    RegisterClassW(&wc);

    rc.left = 0; rc.top = 0; rc.right = S(VIEW_W); rc.bottom = S(VIEW_H);
    AdjustWindowRect(&rc, style, FALSE);
    w = rc.right - rc.left; h = rc.bottom - rc.top;
    return CreateWindowExW(0, L"sheepdogSetupWnd", sd_tw(L"sheepdog Setup"), style,
                           (GetSystemMetrics(SM_CXSCREEN) - w) / 2,
                           (GetSystemMetrics(SM_CYSCREEN) - h) / 2,
                           w, h, NULL, NULL, wc.hInstance, NULL);
}

static int setup_window(const char* server) {
    HWND hwnd;
    MSG m;

    /* address: command line > server.txt in the package > built-in > what this PC is already enrolled with */
    if (server && *server) sd_copy(g_server_url, sizeof g_server_url, server);
    else if (sd_package_server(g_server_url, sizeof g_server_url)) {}
    else if (SD_DEFAULT_SERVER[0]) sd_copy(g_server_url, sizeof g_server_url, SD_DEFAULT_SERVER);
    else { state_load_server(g_server_url, sizeof g_server_url); g_ask_server = 1; }
    {
        /* A registration that the server refuses is not one to keep: the PC was taken off the
         * list (this window used to say "registered, no code needed", and
         * "install again" left the PC as cut off as before). It registers like a PC that never
         * was, and a code that came with the package is used. */
        char have[512];
        int reg = state_load_server(have, sizeof have) == 0 && have[0];
        g_void = reg && sd_registration_refused();
        /* one that is used without registering is asked how it is to be used: that is how it registers later */
        g_registered = reg && !g_void && !state_is_local();
    }
    /* a package from a personal setup link brings its own code. Not for a PC that is
     * registered already (the code is good for one PC and may be spent), and not when
     * the address would have to be typed. */
    g_invited = !g_registered && !g_ask_server && sd_package_code(g_pkg_code, sizeof g_pkg_code);

    hwnd = setup_make();
    if (!hwnd) { sd_log("setup: cannot create window (err %lu)", GetLastError()); return 1; }
    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);

    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (IsDialogMessageW(hwnd, &m)) continue;   /* Tab / Enter / Esc */
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return g_done ? 0 : 1;
}

static void quiet_progress(void* ctx, const wchar_t* msg) {
    char u[256];
    (void)ctx;
    WideCharToMultiByte(CP_UTF8, 0, msg, -1, u, sizeof u, NULL, NULL);
    sd_log("setup: %s", u);
}

/* no window: for scripted roll-out. Must already be elevated. */
int run_setup_quiet(const char* server, const char* code) {
    char have[512], pkg[512], pkg_code[130];
    int flags = 0, rc, reg, refused;
    if (!sd_is_elevated()) { sd_log("setup: run as Administrator"); return SD_INSTALL_NOTADMIN; }
    if ((!server || !*server) && sd_package_server(pkg, sizeof pkg)) server = pkg;
    if ((!server || !*server) && SD_DEFAULT_SERVER[0]) server = SD_DEFAULT_SERVER;
    /* a registration the server refuses is not one to keep (see setup_window) */
    reg = state_load_server(have, sizeof have) == 0 && have[0];
    refused = reg && sd_registration_refused();
    if ((!code || !*code) && (!reg || refused)
        && sd_package_code(pkg_code, sizeof pkg_code)) code = pkg_code;   /* a personal setup link's package */
    if ((!code || !*code) && refused)
        sd_log("setup: the server refuses this PC's registration, and no new code was given (--token): it stays refused");
    if ((!server || !*server) && state_load_server(have, sizeof have) == 0) server = have;
    rc = install_all(server, code, quiet_progress, NULL, &flags);
    /* A running icon was closed to replace its file: bring it back, also after a
     * failure (an older copy may still be installed). Does nothing where there is
     * no desktop, e.g. a roll-out tool running as SYSTEM: the icon then comes
     * with the next sign-in. */
    start_tray_installed();
    if (rc != 0) { sd_log("setup: failed (code %d)", rc); return rc; }
    sd_log("setup: installed. kernel sensor=%s, service=%s",
           (flags & SD_INST_DRIVER) ? "loaded" : "not loaded",
           (flags & SD_INST_RUNNING) ? "running" : "NOT running");
    return (flags & SD_INST_RUNNING) ? 0 : SD_INSTALL_SERVICE;
}

int run_setup(const char* server, int launched) {
    if (!sd_is_elevated()) {
        if (launched) {     /* we ARE the elevated attempt and still are not: do not ask again forever */
            MessageBoxW(NULL, failure_text(SD_INSTALL_NOTADMIN), L"sheepdog", MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
            return SD_INSTALL_NOTADMIN;
        }
        return relaunch_elevated(server);
    }
    g_from_launcher = launched;
    return setup_window(server);
}
