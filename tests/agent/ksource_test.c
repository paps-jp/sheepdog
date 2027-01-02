/* What the agent makes of the driver's events (src/ksource.c): the process that
 * really started a process (SD_FEAT_CREATOR_PID) and image loads (SD_EV_IMAGE_LOAD),
 * and what it asks of the driver when it starts (driver loads, on top of what is
 * in effect).
 * Nothing here may reach a real driver: the calls that open the device, talk to
 * it or start its service are replaced by a driver made up in this file before
 * the product's source is read. */
#include <windows.h>
#include <winioctl.h>
#include <string.h>
#include "../../src/sheepdog_sensor.h"
#include "../../src/sheepdog.h"

/* what the self-check puts on the PC's own list of detections (recent.c in the product) */
static int  g_listed;
static SdRule g_listed_rule;
static char g_listed_cat[40];
static void test_tamper_list(const SdRule* r, const SdEvent* e, int act) {
    g_listed++; g_listed_rule = *r; (void)act;
    snprintf(g_listed_cat, sizeof g_listed_cat, "%s", e->category);
}
#define SD_TAMPER_LIST test_tamper_list

#define T_FAKE_DEV ((HANDLE)(ULONG_PTR)0x5D0001)
static struct {
    int present;            /* the device can be opened */
    int has_info;           /* it answers GET_INFO (1.0.2.0 on) */
    int get_cfg_ok, set_ok;
    SD_DRIVER_INFO info;
    SD_CONFIG cfg;          /* what GET_CONFIG hands out */
    SD_CONFIG sent;         /* what the last SET_CONFIG carried */
    DWORD sent_size, open_access;
    int opens, closes, sets, other;   /* other = a call the test did not expect */
    int get_keys_ok, set_keys_ok, key_gets, key_sets;
    DWORD keys_sent_size;
} g_drv;
static SD_REG_KEYS g_keys;      /* what GET_REG_KEYS hands out */
static SD_REG_KEYS g_keys_sent; /* what the last SET_REG_KEYS carried */
static int g_dev_calls = 0;     /* StartService: nothing in this test may start a service */

static HANDLE t_open(DWORD access) {
    g_drv.opens++; g_drv.open_access = access;
    if (!g_drv.present) { SetLastError(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    return T_FAKE_DEV;
}
static BOOL t_close(HANDLE h) {
    if (h == T_FAKE_DEV) { g_drv.closes++; return TRUE; }
    return CloseHandle(h);
}
static BOOL t_ioctl(HANDLE h, DWORD code, const void* in, DWORD insz, void* out, DWORD outsz, DWORD* ret) {
    if (h != T_FAKE_DEV) { g_drv.other++; SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (code == SD_IOCTL_GET_INFO) {
        if (!g_drv.has_info || outsz < sizeof g_drv.info) { SetLastError(ERROR_INVALID_FUNCTION); return FALSE; }
        memcpy(out, &g_drv.info, sizeof g_drv.info); *ret = sizeof g_drv.info; return TRUE;
    }
    if (code == SD_IOCTL_GET_CONFIG) {
        if (!g_drv.get_cfg_ok || outsz < sizeof g_drv.cfg) { SetLastError(ERROR_INVALID_FUNCTION); return FALSE; }
        memcpy(out, &g_drv.cfg, sizeof g_drv.cfg); *ret = sizeof g_drv.cfg; return TRUE;
    }
    if (code == SD_IOCTL_SET_CONFIG) {
        g_drv.sets++; g_drv.sent_size = insz;
        memset(&g_drv.sent, 0, sizeof g_drv.sent);
        memcpy(&g_drv.sent, in, insz < sizeof g_drv.sent ? insz : sizeof g_drv.sent);
        if (!g_drv.set_ok) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
        *ret = 0; return TRUE;
    }
    if (code == SD_IOCTL_GET_REG_KEYS) {
        g_drv.key_gets++;
        if (!g_drv.get_keys_ok || outsz < sizeof g_keys) { SetLastError(ERROR_INVALID_FUNCTION); return FALSE; }
        memcpy(out, &g_keys, sizeof g_keys); *ret = sizeof g_keys; return TRUE;
    }
    if (code == SD_IOCTL_SET_REG_KEYS) {
        g_drv.key_sets++; g_drv.keys_sent_size = insz;
        memset(&g_keys_sent, 0, sizeof g_keys_sent);
        memcpy(&g_keys_sent, in, insz < sizeof g_keys_sent ? insz : sizeof g_keys_sent);
        if (!g_drv.set_keys_ok) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        g_keys = g_keys_sent;       /* as the driver does: the list is replaced whole */
        *ret = 0; return TRUE;
    }
    g_drv.other++;          /* events, kill, isolation: not what this test is about */
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static BOOL t_no_call(void) { g_dev_calls++; SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
#define CreateFileW(a, b, c, d, e, f, g)          t_open(b)
#define CloseHandle(h)                            t_close(h)
#define DeviceIoControl(a, b, c, d, e, f, g, h)   t_ioctl(a, b, c, d, e, f, g)
#define StartServiceA(a, b, c)                    t_no_call()
/* what Windows would say of a number the table does not have */
static struct { unsigned long pid; const char* image; unsigned long long born; int asked; } g_win;
static int t_windows(unsigned long pid, char* image, int imagesz, unsigned long long* born) {
    g_win.asked++;
    if (pid != g_win.pid) { image[0] = 0; return 0; }
    snprintf(image, imagesz, "%s", g_win.image); *born = g_win.born;
    return 1;
}
#define SD_PID_WINDOWS t_windows
#include "../../src/ksource.c"
#include "t.h"

static const char* field(const SdEvent* e, const char* name) {
    int i;
    for (i = 0; i < e->field_count; i++) if (!strcmp(e->fields[i].name, name)) return e->fields[i].value;
    return NULL;
}
static int is(const SdEvent* e, const char* name, const char* want) {
    const char* v = field(e, name);
    return v && !strcmp(v, want);
}

int main(void) {
    static SD_KEVENT k;
    static SdEvent e;
    printf("ksource_test\n");
    CHECK(sizeof(SD_KEVENT) == 2080, "the event the driver hands over is 2080 bytes");
    CHECK(SD_EV_BIT(SD_EV_IMAGE_LOAD) == 0x80 && (SD_EV_MASK_KNOWN & 0x80) && !(SD_EV_MASK_DEFAULT & 0x80),
          "image loads are a known kind that is off by default");

    pidmap_put(100, "C:\\Windows\\explorer.exe", 60, 1000, 0);      /* as the table is filled when the agent starts */
    pidmap_put(200, "C:\\Users\\a\\evil.exe", 100, 2000, 0);

    /* an ordinary start: the parent made the call */
    memset(&k, 0, sizeof k);
    k.kind = SD_EV_PROCESS_CREATE; k.pid = 300; k.ppid = 100; k.extra = 100;
    wcscpy(k.image, L"C:\\Windows\\System32\\cmd.exe"); wcscpy(k.cmdline, L"cmd /c dir");
    CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && !strcmp(e.category, "process_creation"), "a process start is passed on");
    CHECK(is(&e, "ParentProcessId", "100") && is(&e, "ParentImage", "C:\\Windows\\explorer.exe"), "  with its parent");
    CHECK(is(&e, "CreatorProcessId", "100") && is(&e, "CreatorImage", "C:\\Windows\\explorer.exe") && is(&e, "ParentSpoofed", "false"),
          "  and the process that made the call: the same one, so not spoofed");

    /* the parent was chosen: evil.exe starts a process and names explorer as its parent */
    k.pid = 301; k.ppid = 100; k.extra = 200;
    CHECK(kevent_to_sdevent(&k, "PC", &e) == 1, "a start with a chosen parent is passed on");
    CHECK(is(&e, "ParentImage", "C:\\Windows\\explorer.exe") && is(&e, "CreatorProcessId", "200") &&
          is(&e, "CreatorImage", "C:\\Users\\a\\evil.exe") && is(&e, "ParentSpoofed", "true"),
          "  the parent it claims, the process that really made it, and the mark that they differ");

    /* a driver without the feature (1.0.0.0) leaves the field 0: say nothing rather than guess */
    k.pid = 302; k.ppid = 100; k.extra = 0;
    CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && !field(&e, "CreatorProcessId") && !field(&e, "ParentSpoofed") &&
          is(&e, "ParentProcessId", "100"), "an older driver that does not tell the creator: no creator fields at all");

    /* which started which (sd_proc_parent): what a detection says about the line of starters (who.c) */
    {
        unsigned long up = 0;
        char img[300];
        CHECK(sd_proc_parent(300, &up, img, sizeof img) == 1 && up == 100 && !strcmp(img, "C:\\Windows\\explorer.exe"),
              "what started a process that was seen starting: its number and its program (%lu %s)", up, img);
        CHECK(sd_proc_parent(200, &up, img, sizeof img) == 1 && up == 100, "...and one that was running before the agent, by when Windows says each began");
        CHECK(sd_proc_parent(301, &up, img, sizeof img) == 0 && !img[0], "a process whose parent was only claimed: nothing above it is said");
        CHECK(sd_proc_parent(100, &up, img, sizeof img) == 0 && sd_proc_parent(4, &up, img, sizeof img) == 0 && sd_proc_parent(99996, &up, img, sizeof img) == 0,
              "a starter the table does not have, the system itself, a process it never saw: it cannot be told");
        k.kind = SD_EV_PROCESS_CREATE; k.pid = 400; k.ppid = 300; k.extra = 300;
        wcscpy(k.image, L"C:\\Program Files\\PowerShell\\7\\pwsh.exe"); wcscpy(k.cmdline, L"pwsh -c ls");
        kevent_to_sdevent(&k, "PC", &e);
        CHECK(sd_proc_parent(400, &up, img, sizeof img) == 1 && up == 300 && !strcmp(img, "C:\\Windows\\System32\\cmd.exe")
              && sd_proc_parent(up, &up, img, sizeof img) == 1 && up == 100, "two steps up: pwsh <- cmd <- explorer");
        /* cmd (300) ends, and Windows gives its number to a new program */
        k.pid = 300; k.ppid = 200; k.extra = 200;
        wcscpy(k.image, L"C:\\Users\\a\\other.exe"); wcscpy(k.cmdline, L"other");
        kevent_to_sdevent(&k, "PC", &e);
        CHECK(sd_proc_parent(400, &up, img, sizeof img) == 0 && !img[0],
              "the starter's number now belongs to a program that began later: it is not taken for the starter");
        CHECK(sd_proc_parent(300, &up, img, sizeof img) == 1 && up == 200, "...and the new program has its own starter");
        pidmap_put(501, "C:\\a.exe", 200, 0, 0);
        pidmap_put(502, "C:\\b.exe", 200, 1500, 0);
        CHECK(sd_proc_parent(501, &up, img, sizeof img) == 0 && sd_proc_parent(502, &up, img, sizeof img) == 0,
              "when it is not known when a process began, or it began before its starter did: not believed");
    }

    /* the table of numbers: several that share a place, and what is asked when one is gone */
    {
        const unsigned long W = 40000, STEP = PIDSETS * 4;     /* (one place: W, W+STEP, W+2*STEP ...) */
        unsigned long up = 0, i;
        unsigned long long born = 0;
        char img[300], name[40];
        int closes = g_drv.closes;
        memset(&k, 0, sizeof k); memset(&g_win, 0, sizeof g_win);
        k.time100ns = 1000000;
        pidmap_put(W, "C:\\Office\\WINWORD.EXE", 100, 2000, 0);
        for (i = 1; i < 2048; i++) { snprintf(name, sizeof name, "C:\\p%lu.exe", i); pidmap_put(W + 4 * i, name, 100, 3000 + i, 0); }
        CHECK(pidmap_get(W, 0) && pidmap_get(W + 4 * 2047, 0) && !strcmp(pidmap_get(W + 4 * 1000, 0), "C:\\p1000.exe"), "2048 programs, one number after the other: each has its own place");
        for (i = 1; i < 40; i++) {      /* programs that come and go all day, on the place of Word */
            k.kind = SD_EV_PROCESS_CREATE; k.pid = W + i * STEP; k.ppid = 100; wcscpy(k.image, L"C:\\Windows\\System32\\git.exe"); wcscpy(k.cmdline, L"git");
            kevent_to_sdevent(&k, "PC", &e);
            k.kind = SD_EV_PROCESS_EXIT;
            kevent_to_sdevent(&k, "PC", &e);
        }
        k.kind = SD_EV_PROCESS_CREATE; k.pid = 40004 + 4 * 3000; k.ppid = W; wcscpy(k.image, L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"); wcscpy(k.cmdline, L"powershell");
        CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && is(&e, "ParentImage", "C:\\Office\\WINWORD.EXE") && g_win.asked == 0,
              "Word, open since the morning, starts PowerShell after 39 programs on its place have come and gone: it is named");
        CHECK(pidmap_get(W + 39 * STEP, 0) && pidmap_get(W + 38 * STEP, 0) && !pidmap_get(W + 2 * STEP, 0), "one that has ended is known until its place is needed; the first to go was the first to end");
        for (i = 50; i < 54; i++) { snprintf(name, sizeof name, "C:\\r%lu.exe", i); pidmap_put(W + i * STEP, name, 100, 5000 + i, 0); }
        CHECK(!pidmap_row(W) && pidmap_row(W + 50 * STEP) && pidmap_row(W + 53 * STEP), "five that run on one place: the oldest goes");
        g_win.pid = W; g_win.image = "C:\\Office\\WINWORD.EXE"; g_win.born = 2000;
        CHECK(!pidmap_get(W, 0) && g_win.asked == 0, "an event without its time: Windows is not asked");
        k.pid += 4;
        CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && is(&e, "ParentImage", "C:\\Office\\WINWORD.EXE") && g_win.asked == 1, "...and asked for the one that is gone: named again");
        k.pid += 4;
        CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && is(&e, "ParentImage", "C:\\Office\\WINWORD.EXE") && g_win.asked == 1, "the next time the table has it");
        CHECK(sd_proc_parent(k.pid, &up, img, sizeof img) == 1 && up == W && sd_proc_parent(W, &up, img, sizeof img) == 0, "what started that one is not guessed");
        g_win.pid = 77000; g_win.image = "C:\\late.exe"; g_win.born = 1000001;
        k.pid += 4; k.ppid = 77000; k.extra = 0;
        CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && !field(&e, "ParentImage") && !pidmap_row(77000), "one that began after the event was given the number since: not named");
        k.pid += 4; k.ppid = 77004;
        CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && !field(&e, "ParentImage"), "one that Windows does not know either: not named");
        i = (unsigned long)g_win.asked; k.ppid = 4; kevent_to_sdevent(&k, "PC", &e);
        CHECK((unsigned long)g_win.asked == i, "the system itself is not asked about");
        CHECK(pid_windows(GetCurrentProcessId(), img, sizeof img, &born) == 1 && strstr(img, "ksource_test") && born > 0 && !pid_windows(3, img, sizeof img, &born), "Windows, really asked: this program, and a number nobody has");
        g_drv.closes = closes;
    }

    /* a DLL mapped into a process */
    memset(&k, 0, sizeof k);
    k.kind = SD_EV_IMAGE_LOAD; k.pid = 200; k.access = 0x00006000UL;   /* signature level 6 */
    wcscpy(k.image, L"\\Device\\HarddiskVolume3\\Users\\a\\payload.dll");
    CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && e.event_id == 7 && !strcmp(e.category, "image_load"), "a DLL load becomes image_load");
    CHECK(is(&e, "ImageLoaded", "\\Device\\HarddiskVolume3\\Users\\a\\payload.dll") && is(&e, "ProcessId", "200") &&
          is(&e, "Image", "C:\\Users\\a\\evil.exe") && is(&e, "SignatureLevel", "6"), "  with the file, the process it went into and the signature level");

    /* a driver */
    memset(&k, 0, sizeof k);
    k.kind = SD_EV_IMAGE_LOAD; k.pid = 0; k.access = SD_IMG_KERNEL | 0x0000C000UL;
    wcscpy(k.image, L"\\SystemRoot\\System32\\drivers\\vuln.sys");
    CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && e.event_id == 6 && !strcmp(e.category, "driver_load"), "a driver load becomes driver_load");
    CHECK(is(&e, "ImageLoaded", "\\SystemRoot\\System32\\drivers\\vuln.sys") && is(&e, "SignatureLevel", "12") && !field(&e, "ProcessId"),
          "  with the file and the signature level, and no process");

    /* no name from Windows: nothing a rule could match */
    memset(&k, 0, sizeof k);
    k.kind = SD_EV_IMAGE_LOAD; k.pid = 200;
    CHECK(kevent_to_sdevent(&k, "PC", &e) == 0, "an image load without a name is dropped");

    /* a kind this agent does not know (a newer driver) is ignored, not misread */
    memset(&k, 0, sizeof k);
    k.kind = 99; k.pid = 1;
    CHECK(kevent_to_sdevent(&k, "PC", &e) == 0, "a kind this agent does not know is ignored");

    /* the longest strings the driver can hand over, in characters that take three bytes each */
    {
        int i;
        char tiny[20];
        memset(&k, 0, sizeof k);
        k.kind = SD_EV_PROCESS_CREATE; k.pid = 4321; k.ppid = 100;
        wcscpy(k.image, L"C:\\\x8acb\x6c42\x66f8\\");
        for (i = (int)wcslen(k.image); i < SD_STR_MAX - 5; i++) k.image[i] = 0x3042;
        wcscpy(k.image + SD_STR_MAX - 5, L".exe");
        wcscpy(k.cmdline, L"powershell.exe -enc AAAA ");
        for (i = (int)wcslen(k.cmdline); i < SD_STR_MAX - 1; i++) k.cmdline[i] = 0x3042;
        k.cmdline[SD_STR_MAX - 1] = 0;
        CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && field(&e, "CommandLine") && strncmp(field(&e, "CommandLine"), "powershell.exe -enc AAAA \xe3\x81\x82", 28) == 0
              && strlen(field(&e, "CommandLine")) == 25 + (size_t)(SD_STR_MAX - 1 - 25) * 3,
              "a command line of 511 Japanese characters arrives whole (%d bytes), not empty", (int)strlen(field(&e, "CommandLine")));
        CHECK(field(&e, "Image") && strlen(field(&e, "Image")) > 1400 && strcmp(field(&e, "Image") + strlen(field(&e, "Image")) - 4, ".exe") == 0,
              "...and so does the longest path of a program");
        k.kind = SD_EV_IMAGE_LOAD;
        CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && field(&e, "ImageLoaded") && strlen(field(&e, "ImageLoaded")) > 1400,
              "an image load with the longest name is not dropped");
        for (i = 0; i < SD_STR_MAX; i++) k.cmdline[i] = L'A';       /* no end at all */
        k.kind = SD_EV_PROCESS_CREATE;
        CHECK(kevent_to_sdevent(&k, "PC", &e) == 1 && field(&e, "CommandLine") && strlen(field(&e, "CommandLine")) == SD_STR_MAX,
              "a string the driver did not end is read to its size, not past it");
        w2u(L"\x3042\x3044\x3046\x3048\x304a\x304b\x304d\x304f\x3051\x3053", tiny, sizeof tiny);
        CHECK(strlen(tiny) > 0 && strlen(tiny) < sizeof tiny && strlen(tiny) % 3 == 0,
              "into a buffer that is too tiny it is cut at a whole character, not emptied (%d bytes)", (int)strlen(tiny));
    }

    /* ---- what the agent asks of the driver when it starts ---- */
    memset(&g_drv, 0, sizeof g_drv);
    CHECK(sensor_configure() == -1 && g_drv.opens == 1 && g_drv.sets == 0, "no driver: nothing is asked, and it is said to have failed");

    memset(&g_drv, 0, sizeof g_drv);
    g_drv.present = 1;                          /* 1.0.0.0: no GET_INFO */
    CHECK(sensor_configure() == 0 && g_drv.sets == 0 && g_drv.closes == 1 && (g_drv.open_access & GENERIC_WRITE),
          "a driver that does not tell its version: left as it is");

    memset(&g_drv, 0, sizeof g_drv);
    g_drv.present = 1; g_drv.has_info = 1; g_drv.get_cfg_ok = 1; g_drv.set_ok = 1;
    g_drv.info.size = sizeof g_drv.info; g_drv.info.abi = 3; g_drv.info.version = 0x01010000UL;
    g_drv.info.features = SD_FEAT_CONFIG | SD_FEAT_REG_KEYS | SD_FEAT_KILL_GUARD | SD_FEAT_CREATOR_PID;   /* image loads failed to register */
    CHECK(sensor_configure() == 0 && g_drv.sets == 0 && g_drv.closes == 1, "a driver without image loads: not asked for them");

    g_drv.info.features |= SD_FEAT_IMAGE_LOAD;  /* 1.1.0.0 with its defaults */
    g_drv.cfg.size = sizeof g_drv.cfg; g_drv.cfg.event_mask = SD_EV_MASK_DEFAULT;
    g_drv.cfg.access_mask = SD_ACCESS_MASK_DEFAULT; g_drv.cfg.ring_capacity = SD_RING_DEFAULT;
    g_drv.opens = g_drv.closes = 0;
    CHECK(sensor_configure() == 1 && g_drv.sets == 1 && g_drv.opens == 1 && g_drv.closes == 1, "1.1.0.0: asked once, and the handle is given back");
    CHECK(g_drv.sent_size == sizeof(SD_CONFIG) && g_drv.sent.size == sizeof(SD_CONFIG) &&
          g_drv.sent.event_mask == 0xFF && g_drv.sent.flags == SD_CFG_F_IMAGE_KERNEL_ONLY,
          "  for image loads, and for drivers only (never every DLL)");
    CHECK(g_drv.sent.access_mask == SD_ACCESS_MASK_DEFAULT && g_drv.sent.ring_capacity == SD_RING_DEFAULT &&
          g_drv.sent.generation == 0 && g_drv.sent.reserved[0] == 0 && g_drv.sent.reserved[1] == 0,
          "  with the rest as the driver had it");

    /* a configuration someone tuned: kept, apart from the two things the agent asks for */
    g_drv.cfg.event_mask = 0x3F; g_drv.cfg.access_mask = 0x1FFFFF; g_drv.cfg.ring_capacity = 8192; g_drv.cfg.generation = 5;
    g_drv.sets = 0;
    CHECK(sensor_configure() == 1 && g_drv.sent.event_mask == 0xBF && g_drv.sent.access_mask == 0x1FFFFF &&
          g_drv.sent.ring_capacity == 8192 && g_drv.sent.flags == SD_CFG_F_IMAGE_KERNEL_ONLY && g_drv.sent.generation == 0,
          "a tuned configuration is kept: only driver loads are added");

    /* all image loads were on (a test left them): the agent narrows them to drivers */
    g_drv.cfg.event_mask = 0xFF; g_drv.cfg.flags = 0;
    CHECK(sensor_configure() == 1 && g_drv.sent.event_mask == 0xFF && g_drv.sent.flags == SD_CFG_F_IMAGE_KERNEL_ONLY,
          "all image loads on: narrowed to drivers");

    g_drv.set_ok = 0; g_drv.sets = 0; g_drv.closes = 0;
    CHECK(sensor_configure() == -1 && g_drv.sets == 1 && g_drv.closes == 1, "the driver refuses: said to have failed, handle given back");
    g_drv.set_ok = 1; g_drv.get_cfg_ok = 0; g_drv.sets = 0;
    CHECK(sensor_configure() == -1 && g_drv.sets == 0, "what is in effect cannot be read: nothing is sent blind");

    CHECK(g_dev_calls == 0 && g_drv.other == 0, "the test started no service and sent nothing but the three calls above");

    /* ---- the registry places of Word, Excel and the others are added to the driver's list ---- */
    {
        static const wchar_t* const OWN[] = { L"\\CurrentVersion\\Run", L"\\Winlogon\\Shell", L"\\Image File Execution Options" };
        int nwant = (int)(sizeof SD_OFFICE_REG_KEYS / sizeof SD_OFFICE_REG_KEYS[0]), i, k, found;
        memset(&g_drv, 0, sizeof g_drv);
        g_drv.present = g_drv.has_info = g_drv.get_cfg_ok = g_drv.set_ok = 1;
        g_drv.info.size = sizeof g_drv.info; g_drv.info.abi = 3; g_drv.info.version = 0x01010000UL;
        g_drv.info.features = SD_FEAT_CONFIG | SD_FEAT_IMAGE_LOAD;      /* a build that takes no list */
        g_drv.cfg.size = sizeof g_drv.cfg; g_drv.cfg.event_mask = SD_EV_MASK_DEFAULT;
        g_drv.cfg.access_mask = SD_ACCESS_MASK_DEFAULT; g_drv.cfg.ring_capacity = SD_RING_DEFAULT;
        CHECK(sensor_configure() == 1 && g_drv.key_gets == 0 && g_drv.key_sets == 0, "a driver that takes no list is not asked for one; the rest goes on");

        g_drv.info.features |= SD_FEAT_REG_KEYS | SD_FEAT_KILL_GUARD | SD_FEAT_CREATOR_PID;
        g_drv.get_keys_ok = g_drv.set_keys_ok = 1;
        memset(&g_keys, 0, sizeof g_keys);
        g_keys.size = sizeof g_keys; g_keys.count = 3;
        for (i = 0; i < 3; i++) wcscpy(g_keys.key[i], OWN[i]);
        CHECK(sensor_configure() == 1 && g_drv.key_gets == 1 && g_drv.key_sets == 1 && g_drv.keys_sent_size == sizeof(SD_REG_KEYS)
              && g_keys_sent.size == sizeof(SD_REG_KEYS) && g_keys_sent.count == (unsigned long)(3 + nwant),
              "1.1.0.0: its list is read and sent back longer (%lu places)", g_keys_sent.count);
        for (i = 0, found = 0; i < 3; i++) if (wcscmp(g_keys_sent.key[i], OWN[i]) == 0) found++;
        CHECK(found == 3, "what the driver watched before is still there, in its place");
        for (k = 0, found = 0; k < nwant; k++)
            for (i = 0; i < (int)g_keys_sent.count; i++) if (wcscmp(g_keys_sent.key[i], SD_OFFICE_REG_KEYS[k]) == 0) { found++; break; }
        CHECK(found == nwant && wcscmp(g_keys_sent.key[3], L"\\Word\\Security") == 0, "...and each place of Word, Excel and the others is in it once");
        for (i = 0, found = 1; i < (int)g_keys_sent.count; i++)
            if (!g_keys_sent.key[i][0] || wcslen(g_keys_sent.key[i]) >= SD_REG_KEY_CHARS) found = 0;
        CHECK(found && g_keys_sent.reserved[0] == 0 && g_keys_sent.reserved[1] == 0, "a list the driver takes: no empty entry, each with its end");

        g_drv.key_gets = g_drv.key_sets = 0;
        CHECK(sensor_configure() == 1 && g_drv.key_gets == 1 && g_drv.key_sets == 0, "the service starts again: the places are there already, nothing is sent");
        _wcsupr(g_keys.key[4]);
        CHECK(sensor_configure() == 1 && g_drv.key_sets == 0, "...whatever the capitals");

        /* a list with no room for all of them: left as it is */
        g_keys.count = SD_REG_KEYS_MAX - 2;
        for (i = 0; i < (int)g_keys.count; i++) _snwprintf(g_keys.key[i], SD_REG_KEY_CHARS, L"\\Some\\Place%d", i);
        g_drv.key_sets = 0;
        CHECK(sensor_configure() == 1 && g_drv.key_sets == 0 && g_keys.count == SD_REG_KEYS_MAX - 2, "a list with no room for all of them is left as it is");
        /* lists that are not ones to build on */
        g_keys.count = 0;
        CHECK(sensor_configure() == 1 && g_drv.key_sets == 0, "a list said to be empty: nothing is sent");
        g_keys.count = SD_REG_KEYS_MAX + 1;
        CHECK(sensor_configure() == 1 && g_drv.key_sets == 0, "...or longer than there can be");
        g_keys.count = 2; g_keys.key[1][0] = 0;
        CHECK(sensor_configure() == 1 && g_drv.key_sets == 0, "...or with an empty entry");
        /* the driver does not answer, or refuses: the rest still goes on */
        g_keys.count = 1; wcscpy(g_keys.key[0], OWN[0]);
        g_drv.get_keys_ok = 0; g_drv.sets = 0;
        CHECK(sensor_configure() == 1 && g_drv.key_sets == 0 && g_drv.sets == 1, "the list cannot be read: nothing is sent blind, and driver loads are still asked for");
        g_drv.get_keys_ok = 1; g_drv.set_keys_ok = 0; g_drv.sets = 0; g_drv.closes = 0;
        CHECK(sensor_configure() == 1 && g_drv.key_sets == 1 && g_drv.sets == 1 && g_drv.closes == 1 && g_keys.count == 1,
              "the driver refuses the list: its own stays, the rest goes on, the handle is given back");
        CHECK(g_dev_calls == 0 && g_drv.other == 0, "nothing else was sent");
    }
    {   /* the self-check finds the driver's eyes gone: that is on the PC's own list of detections too,
         * in words the person can read, and not once a minute */
        static SdEngine eng;
        static SdSink sink;
        char dir[MAX_PATH], file[MAX_PATH];
        GetTempPathA(sizeof dir, dir);
        snprintf(file, sizeof file, "%sksource-test-%lu.jsonl", dir, GetCurrentProcessId());
        CHECK(sink_open(&sink, file, 0) == 0, "a place for the alert");
        eng.sink = &sink;
        g_selfmon_eng = &eng;
        g_listed = 0; g_tamper_listed = 0;
        emit_tamper("process-create callback did not fire for canary");
        CHECK(g_listed == 1 && strcmp(g_listed_rule.id, "self_tamper_callback") == 0 && strcmp(g_listed_rule.level, "high") == 0
              && strcmp(g_listed_cat, "edr_selfprotect") == 0 && eng.hits == 1,
              "what raises the warning is on the list the page shows (%d, %s)", g_listed, g_listed_rule.id);
        CHECK(strstr(g_listed_rule.ja, "見守りの仕組み") != NULL, "...with what it means, in the person's language");
        emit_tamper("process-create callback did not fire for canary");
        emit_tamper("object callback did not fire for canary access");
        CHECK(g_listed == 1 && eng.hits == 3, "it lasts: the server hears each time, the list gets one line an hour (%d)", g_listed);
        g_tamper_listed = sd_unix_now() - SD_TAMPER_LIST_EVERY - 1;
        emit_tamper("process-create callback did not fire for canary");
        CHECK(g_listed == 2, "an hour later it is listed again");
        g_selfmon_eng = NULL;
        sink_close(&sink);
        DeleteFileA(file);
    }

    /* ---- the self-check does not say "cut" for a busy PC ---- */
    {
        int i;
        /* what the driver reported as started is written down, so the canary is found even when its
         * event was read before its number was known */
        CHECK(!made_has(4321) && !made_has(0), "nothing was started yet");
        made_note(4321);
        CHECK(made_has(4321) && !made_has(4322), "a process the driver reported is found by its number");
        for (i = 0; i < SD_MADE_N - 1; i++) made_note(10000 + i);
        CHECK(made_has(4321), "...as long as fewer than %d others came after it", SD_MADE_N);
        made_note(9);
        CHECK(!made_has(4321) && made_has(9) && made_has(10000 + SD_MADE_N - 2), "...and it is forgotten after that");

        CHECK(canary_verdict(1, 1, 5, 5) == CANARY_OK && canary_verdict(1, 1, 5, 900) == CANARY_OK && canary_verdict(1, 1, -1, -1) == CANARY_OK,
              "both events reported: fine, whatever else was dropped");
        CHECK(canary_verdict(0, 0, 5, 6) == CANARY_BUSY && canary_verdict(0, 1, 0, 52072) == CANARY_BUSY && canary_verdict(1, 0, 7, 8) == CANARY_BUSY,
              "the driver dropped events while the check ran: not judged");
        CHECK(canary_verdict(0, 1, 5, 5) == CANARY_NO_CREATE && canary_verdict(0, 0, 5, 5) == CANARY_NO_CREATE && canary_verdict(1, 0, 5, 5) == CANARY_NO_ACCESS,
              "nothing dropped and an event missing: that is what it says");
        CHECK(canary_verdict(0, 1, -1, 5) == CANARY_NO_CREATE && canary_verdict(1, 0, 5, -1) == CANARY_NO_ACCESS,
              "the count could not be had: a missing event is not excused by it");
    }
    /* ---- the sensor could not be opened: how soon it is tried again (service.c) ---- */
    {
        unsigned long long up = 0;
        int tries = 0;
        CHECK(svc_retry_ms(0) == 3000 && svc_retry_ms(119999) == 3000, "right after the start: again in a few seconds");
        CHECK(svc_retry_ms(120000) == 60000 && svc_retry_ms(86400000ULL * 60) == 60000, "from two minutes on: once a minute");
        while (up < 3600000) { up += svc_retry_ms(up); tries++; }
        CHECK(tries <= 100, "a PC that never gets its sensor is not kept busy (%d tries in the first hour)", tries);
    }
    return FINISH("ksource_test");
}
