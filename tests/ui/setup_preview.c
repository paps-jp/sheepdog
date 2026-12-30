/* Pictures of the setup window (src/setup.c), page by page, in the three languages: to look at
 * it without installing anything. scripts\setup-preview.ps1 builds and runs it.
 *
 * Everything that would do something is replaced below by a function that does nothing: this
 * program has no code of the installer, the service, the driver, the network or the registry
 * keys of the agent in it (it links src/lang.c and src/trayicon.c only). The window is shown
 * outside the screen, without taking the keyboard.
 *
 *   setup_preview.exe <folder for the .bmp files> */
#define _CRT_SECURE_NO_WARNINGS
#include "../../src/sheepdog.h"
#include <stdio.h>
#include <stdarg.h>

int  g_allow_http;
void sd_log(const char* fmt, ...) { va_list a; va_start(a, fmt); vprintf(fmt, a); va_end(a); printf("\n"); }
void sd_copy(char* d, int n, const char* s) { snprintf(d, (size_t)n, "%s", s); }
int  sd_is_elevated(void) { return 0; }
int  sd_install_dir(char* o, int n) { if (n) o[0] = 0; return 0; }
int  sd_package_server(char* o, int n) { if (n) o[0] = 0; return 0; }
int  sd_package_code(char* o, int n) { if (n) o[0] = 0; return 0; }
int  sd_registration_refused(void) { return 0; }
int  state_load_server(char* o, int n) { if (n) o[0] = 0; return -1; }
int  state_is_local(void) { return 0; }
int  install_all(const char* s, const char* c, SdProgressFn f, void* x, int* o) { (void)s; (void)c; (void)f; (void)x; (void)o; return SD_ENROLL_OTHER; }
int  start_new(char* s, char* i, char* n) { s[0] = i[0] = n[0] = 0; return -1; }
int  start_url(char* o, int n, const char* s, const char* i, int g) { (void)s; (void)i; (void)g; if (n) o[0] = 0; return -1; }
int  start_ready(const char* s, const char* i) { (void)s; (void)i; return 0; }
void enroll_consent(const char* t, int s) { (void)t; (void)s; }

#include "../../src/setup.c"

static const char* g_dir;
static int g_bad;

static void picture(const char* name) {
    char path[MAX_PATH];
    RECT r;
    HDC dc = GetDC(NULL), m = CreateCompatibleDC(dc);
    BITMAPINFOHEADER bi;
    BITMAPFILEHEADER bf;
    HBITMAP b;
    void* px = NULL;
    FILE* f;
    MSG msg;
    int i;
    RedrawWindow(g_wnd, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW);
    for (i = 0; i < 8; i++) {           /* the ticks fade in */
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        Sleep(15);
    }
    GetWindowRect(g_wnd, &r);
    memset(&bi, 0, sizeof bi);
    bi.biSize = sizeof bi; bi.biWidth = r.right - r.left; bi.biHeight = r.bottom - r.top; bi.biPlanes = 1; bi.biBitCount = 32;
    b = CreateDIBSection(dc, (BITMAPINFO*)&bi, DIB_RGB_COLORS, &px, NULL, 0);
    SelectObject(m, b);
    if (!PrintWindow(g_wnd, m, 0)) g_bad++;
    GdiFlush();
    snprintf(path, sizeof path, "%s\\%s-%s.bmp", g_dir, sd_lang_code(sd_lang()), name);
    f = fopen(path, "wb");
    if (!f) { g_bad++; printf("cannot write %s\n", path); return; }
    memset(&bf, 0, sizeof bf);
    bf.bfType = 0x4d42; bf.bfOffBits = sizeof bf + sizeof bi;
    bf.bfSize = bf.bfOffBits + (DWORD)(bi.biWidth * bi.biHeight * 4);
    fwrite(&bf, sizeof bf, 1, f); fwrite(&bi, sizeof bi, 1, f);
    fwrite(px, 4, (size_t)bi.biWidth * bi.biHeight, f);
    fclose(f);
    DeleteDC(m); DeleteObject(b); ReleaseDC(NULL, dc);
}

/* does every text fit into the place it has? What does not is cut off without a word. */
static void fits(const char* name) {
    int i;
    for (i = 0; i < g_nctl; i++) {
        wchar_t t[1000], cls[20];
        HWND h = g_ctl[i].h;
        RECT r, need;
        HDC dc;
        HGDIOBJ old;
        if (!IsWindowVisible(h) || !GetWindowTextW(h, t, 1000)) continue;
        GetClassNameW(h, cls, 20);
        if (_wcsicmp(cls, L"Edit") == 0) continue;
        GetClientRect(h, &r);
        if (_wcsicmp(cls, L"Button") == 0) r.right -= is_ours(h) ? S(8) : S(20);
        need = r;
        dc = GetDC(h);
        old = SelectObject(dc, (HFONT)SendMessageW(h, WM_GETFONT, 0, 0));
        DrawTextW(dc, t, -1, &need, DT_CALCRECT | DT_NOPREFIX | (_wcsicmp(cls, L"Button") == 0 ? DT_SINGLELINE : DT_WORDBREAK));
        SelectObject(dc, old);
        ReleaseDC(h, dc);
        if (need.bottom - need.top > r.bottom - r.top || need.right > r.right) {
            g_bad++;
            printf("DOES NOT FIT  %s-%s  needs %ldx%ld, has %ldx%ld: %ls\n", sd_lang_code(sd_lang()), name,
                   need.right, need.bottom, r.right, r.bottom, t);
        }
    }
}

static void shot(const char* name) { fits(name); picture(name); }

static void reset(void) {
    if (g_wnd) { MSG m; DestroyWindow(g_wnd); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
    g_nctl = 0; g_hot = NULL; g_busy = g_failed = g_stage = g_done = g_running = 0;
    g_registered = g_want_code = g_void = g_enrolled = g_used_code = g_invited = g_alone = g_local = g_new_org = g_wait = 0;
}

static void open_window(void) {
    if (!setup_make()) { printf("no window\n"); exit(1); }
    SetWindowLongPtrW(g_wnd, GWL_EXSTYLE, GetWindowLongPtrW(g_wnd, GWL_EXSTYLE) | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW);
    SetWindowPos(g_wnd, NULL, -8000, 0, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(g_wnd, SW_SHOWNOACTIVATE);
}

static void check(HWND h) { SendMessageW(h, BM_SETCHECK, BST_CHECKED, 0); buttons(); }

static void all_pages(void) {
    int i;
    reset(); open_window(); shot("1-use");
    pick(2); shot("1-use-new");
    pick(0); next(); shot("1-account");
    if (g_page != P_ACCT || page_ready()) { g_bad++; printf("one of the two is chosen for the person\n"); }
    next(); if (g_page != P_ACCT) { g_bad++; printf("went on without a choice\n"); }
    pick_acct(1); shot("1-account-registered"); next();
    if (g_page != P_TERMS || !g_alone || g_local) { g_bad++; printf("the licence does not follow\n"); }
    shot("2-licence");
    next(); if (g_page != P_TERMS) { g_bad++; printf("went on without agreeing\n"); }
    check(g_agree); shot("2-licence-agreed"); next();
    shot("3-consent-solo");
    next(); if (g_page != P_CONSENT) { g_bad++; printf("went on without the ticks\n"); }
    check(g_c[0]); check(g_c[1]); next();
    if (g_page != P_REG) { g_bad++; printf("the optional tick is asked for\n"); }
    shot("4-page-solo");
    next(); shot("4-page-no-browser");
    strcpy(g_start_no, "4821"); g_wait = 1; go(P_REG); shot("4-page-waiting");
    g_wait = 2; g_used_code = 1;
    for (i = 0; i < 3; i++) { char n[20]; g_stage = i; g_busy = 1; g_moved = 200; go(P_WORK); snprintf(n, sizeof n, "5-work-%d", i); if (i != 0) shot(n); }
    g_busy = 0; g_stage = 1; on_done(SD_INSTALL_COPY, SD_INST_ENROLLED); shot("5-failed");
    g_failed = 0; on_done(0, SD_INST_RUNNING); shot("6-done");
    on_done(0, 0); shot("6-done-not-running");

    reset(); open_window(); pick(0); next(); pick_acct(0); shot("1-account-local"); next();
    if (g_page != P_TERMS || !g_local) { g_bad++; printf("without registering: the licence does not follow\n"); }
    shot("2-licence-local"); check(g_agree); next(); shot("3-consent-local");
    if (IsWindowVisible(g_c[2]) || page_ready()) { g_bad++; printf("without registering: the ticks are not the two\n"); }
    check(g_c[0]); check(g_c[1]); install();        /* (install_all of this program does nothing) */
    if (g_page != P_WORK || strcmp(g_job_code, SD_LOCAL_TOKEN) != 0 || g_stage != 1) { g_bad++; printf("without registering: a registration is asked for\n"); }
    { MSG m; int k; for (k = 0; k < 100 && g_busy; k++) { Sleep(20); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); } }
    g_stage = 1; g_busy = 1; g_failed = 0; go(P_WORK); shot("5-work-local"); g_busy = 0;
    on_done(SD_INSTALL_COPY, SD_INST_ENROLLED); shot("5-failed-local"); g_failed = 0;
    on_done(0, SD_INST_RUNNING); shot("6-done-local"); on_done(0, 0); shot("6-done-local-not-running");
    g_done = 0; go(P_TERMS); back(); if (g_page != P_ACCT) { g_bad++; printf("back does not lead to the choice\n"); }
    back(); pick(1); next(); if (g_local || g_page != P_TERMS) { g_bad++; printf("an organization is taken for one without registering\n"); }

    reset(); open_window(); pick(1); next(); check(g_agree); next();
    shot("3-consent-org");
    check(g_c[0]); check(g_c[1]); next();
    if (g_page != P_CONSENT) { g_bad++; printf("an organization's third tick is not asked for\n"); }
    check(g_c[2]); next(); shot("4-code");
    SetWindowTextW(g_code, L"ABCD-EFGH-JKLM"); g_alone = 0; on_done(SD_ENROLL_REJECTED, 0); shot("4-code-refused");

    reset(); open_window(); pick(2); next(); check(g_agree); next(); check(g_c[0]); check(g_c[1]); check(g_c[2]); next();
    if (!g_new_org || g_alone) { g_bad++; printf("a new organization is taken for something else\n"); }
    shot("4-page-org");

    reset(); g_registered = 1; open_window(); shot("7-again"); next(); shot("7-again-licence");
    reset(); g_invited = 1; open_window(); shot("8-invited");
    reset(); g_void = 1; open_window(); shot("9-void");
}

int main(int argc, char** argv) {
    int l;
    if (argc < 2) return 2;
    g_dir = argv[1];
    for (l = 0; l < SD_LANG_COUNT; l++) { sd_lang_set(l); all_pages(); }
    printf("setup_preview: %d problems\n", g_bad);
    return g_bad ? 1 : 0;
}
