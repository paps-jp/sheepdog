/* Which programs use the camera or the microphone (src/capuse.c): what a tray may say and what is
 * taken of it, what is remembered and for how long, what a tray hands over and how often.
 * Usage: capuse_test <scratch folder>. No camera and no microphone is opened. It writes only into
 * the scratch folder. Run it in the test VM. */
#include <windows.h>
#include "../../src/sheepdog.h"

static int test_ask(const char* request, char* out, int cap);
#define SD_CU_ASK test_ask
#include "../../src/capuse.c"
#include <tlhelp32.h>
#include "t.h"

static char g_said[16][64];
static int  g_said_n, g_nobody;
static int test_ask(const char* request, char* out, int cap) {
    if (g_nobody) return -1;
    if (g_said_n < 16) sd_copy(g_said[g_said_n], sizeof g_said[0], request);
    g_said_n++;
    return snprintf(out, (size_t)cap, "+");
}

static int file_has(const char* path, const char* what) {
    char* d = sd_file_tail(path, 64 * 1024);
    int r = d && strstr(d, what) != NULL;
    free(d);
    return r;
}

int main(int argc, char** argv) {
    const char* scratch = argc > 1 ? argv[1] : ".";
    const long long T = 1800000000LL, DAY = 86400;
    char file[MAX_PATH], out[128], self[SD_APP_PATHSZ], big[SD_APP_PATHSZ];
    wchar_t w[MAX_PATH];
    unsigned long pid = 0;
    long long at = 0;
    HANDLE tok = NULL;
    SdAsk a;
    int i;
    snprintf(file, sizeof file, "%s\\capuse.tsv", scratch);
    DeleteFileA(file);

    /* --- what may be said --- */
    CHECK(cu_parse("camera 1234", &pid) == SD_USED_CAMERA && pid == 1234 && cu_parse("microphone 7", &pid) == SD_USED_MIC && pid == 7, "camera and microphone, with a number");
    CHECK(!cu_parse("camera", &pid) && !cu_parse("camera ", &pid) && !cu_parse("camera 0", &pid) && !cu_parse("camera -1", &pid) && !cu_parse("camera 12 x", &pid)
          && !cu_parse("screen 12", &pid) && !cu_parse("camera 99999999999", &pid) && !cu_parse("", &pid) && !cu_parse("camera C:\\x.exe", &pid), "...and nothing else");

    /* --- what is remembered --- */
    cu_load(file, 7, T);
    cu_note("C:\\x\\rec.exe", SD_USED_MIC, T);
    CHECK(capuse_of("C:\\X\\REC.exe", T + 5, &at) == SD_USED_MIC && at == T, "the microphone was used: remembered with when, whatever the case of the letters");
    CHECK(capuse_of("C:\\x\\other.exe", T, &at) == 0 && at == 0, "another program did not");
    cu_note("C:\\x\\rec.exe", SD_USED_CAMERA, T + 10 * DAY);
    CHECK(capuse_of("C:\\x\\rec.exe", T + 20 * DAY, &at) == (SD_USED_MIC | SD_USED_CAMERA) && at == T + 10 * DAY, "...the camera later: both, the last time counts");
    CHECK(capuse_of("C:\\x\\rec.exe", T + 31 * DAY, NULL) == SD_USED_CAMERA && capuse_of("C:\\x\\rec.exe", T + 41 * DAY, NULL) == 0, "each is forgotten after 30 days");
    CHECK(!file_has(file, "rec") && !file_has(file, "\\") && file_has(file, "for\t"), "the file has numbers: no name, no place");
    cu_load(file, 7, T + 11 * DAY);
    CHECK(capuse_of("C:\\x\\rec.exe", T + 11 * DAY, NULL) == 3, "it is still known after a restart");
    cu_load(file, 7, T + 60 * DAY);
    CHECK(g_cu_n == 0, "...not when it is too old");
    cu_load(file, 7, T - 5 * DAY);
    CHECK(capuse_of("C:\\x\\rec.exe", T - 5 * DAY, &at) == 3 && at == T - 5 * DAY, "the clock was put back: nothing lies in the days to come");
    cu_load(file, 8, T);
    CHECK(g_cu_n == 0, "registered with somebody else: nothing is known");
    cu_load(file, 7, T);                /* the screen (screens.c hands it over): beside the other two */
    g_cu_n = 0;
    capuse_saw("C:\\x\\see.exe", SD_USED_SCREEN, T);
    CHECK(g_cu_n == 0 && !capuse_on(), "not registered: a program that captures the screen is not remembered");
    g_cu_on = 1;
    capuse_saw("C:\\x\\see.exe", SD_USED_SCREEN, T);
    cu_note("C:\\x\\see.exe", SD_USED_CAMERA, T + DAY);
    CHECK(capuse_on() && capuse_of("C:\\x\\see.exe", T + 2 * DAY, &at) == (SD_USED_SCREEN | SD_USED_CAMERA) && at == T + DAY, "registered: it is, with the camera");
    cu_load(file, 7, T + 2 * DAY);
    CHECK(capuse_of("C:\\x\\see.exe", T + 30 * DAY + 5, NULL) == SD_USED_CAMERA && capuse_of("C:\\x\\see.exe", T + 2 * DAY, NULL) == 5, "...after a restart too, each for 30 days");
    g_cu_on = 0;
    {   /* as an agent before this one wrote it */
        FILE* f = fopen(file, "wb");
        if (f) { fputs("for\t0000000000000007\n00000000000000aa\t5\t1800000000\n", f); fclose(f); }
        cu_load(file, 7, T);
        CHECK(g_cu_n == 1 && g_cu[0].at[0] == 5 && g_cu[0].at[1] == T && g_cu[0].at[2] == 0, "the file of an older agent is read");
    }
    {   /* a file that is not ours, or broken */
        FILE* f = fopen(file, "wb");
        if (f) { fputs("for\t0000000000000007\nxyz\n12\t5\n00000000000000aa\t-5\t1800000000\n", f); fclose(f); }
        cu_load(file, 7, T);
        CHECK(g_cu_n == 1 && g_cu[0].at[0] == 0, "lines that cannot be read are passed over (%d)", g_cu_n);
    }
    cu_load(file, 9, T);
    for (i = 0; i < CU_MAX + 3; i++) { snprintf(big, sizeof big, "C:\\x\\p%d.exe", i); cu_note(big, SD_USED_MIC, T + i); }
    CHECK(g_cu_n == CU_MAX && !capuse_of("C:\\x\\p0.exe", T + 300, NULL) && capuse_of("C:\\x\\p258.exe", T + 300, NULL), "full: the one unused longest goes");

    /* --- who may say it, and of which program --- */
    cu_load(file, 7, T);
    g_cu_n = 0; g_cu_path[0] = 0;
    memset(&a, 0, sizeof a);
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    a.token = tok; a.sid = "";
    GetModuleFileNameW(NULL, w, MAX_PATH);
    WideCharToMultiByte(CP_UTF8, 0, w, -1, self, sizeof self, NULL, NULL);
    a.what = "?";
    CHECK(cu_asked(&a, out, sizeof out) > 0 && strcmp(out, "+off\n") == 0, "not registered: it is not to be looked at");
    snprintf(big, sizeof big, "microphone %lu", GetCurrentProcessId());
    a.what = big;
    CHECK(cu_asked(&a, out, sizeof out) > 0 && out[0] == '-' && g_cu_n == 0, "...and nothing is taken");
    g_cu_on = 1;
    a.what = "?";
    CHECK(cu_asked(&a, out, sizeof out) > 0 && strcmp(out, "+on\n") == 0, "registered: it is");
    a.what = big;
    CHECK(cu_asked(&a, out, sizeof out) > 0 && out[0] == '+' && capuse_of(self, sd_unix_now(), NULL) == SD_USED_MIC, "a program of the same sign-in: which one it is, is looked up here");
    a.what = "camera 999999";
    CHECK(cu_asked(&a, out, sizeof out) > 0 && out[0] == '-' && g_cu_n == 1, "no such process: not taken");
    {   /* a process of another sign-in */
        HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32W pe;
        DWORD mine = 0, its = 0;
        unsigned long other = 0;
        pe.dwSize = sizeof pe;
        ProcessIdToSessionId(GetCurrentProcessId(), &mine);
        if (s != INVALID_HANDLE_VALUE) {
            if (Process32FirstW(s, &pe)) do {
                if (pe.th32ProcessID > 4 && ProcessIdToSessionId(pe.th32ProcessID, &its) && its != mine) { other = pe.th32ProcessID; break; }
            } while (Process32NextW(s, &pe));
            CloseHandle(s);
        }
        if (other) {
            char path[SD_APP_PATHSZ];
            CHECK(!cu_program(tok, other, path, sizeof path) && !path[0], "a program of another sign-in is not taken");
        } else printf("  skip  nobody else is signed in here\n");
    }
    CHECK(!cu_program(NULL, GetCurrentProcessId(), self, sizeof self), "nobody asks: nothing is taken");

    /* --- the tray: what is handed over, and how often --- */
    {
        CuNow one[3] = { { 11, SD_USED_MIC, 0 }, { 11, SD_USED_MIC, 0 }, { 12, SD_USED_CAMERA, 0 } };
        CHECK(cu_tell(one, 3, T) == 2 && strcmp(g_said[0], "using microphone 11") == 0 && strcmp(g_said[1], "using camera 12") == 0, "each program once, with two microphones too");
        CHECK(cu_tell(one, 3, T + 5) == 0 && g_said_n == 2, "...and not again while it goes on");
        CHECK(cu_tell(one, 3, T + CU_AGAIN_SECS) == 2, "...but once an hour");
        CHECK(cu_tell(one, 0, T + CU_AGAIN_SECS + 5) == 0 && g_told_n == 0 && cu_tell(one, 1, T + CU_AGAIN_SECS + 10) == 1, "ended and begun again: said again");
        g_told_n = 0; g_nobody = 1;
        CHECK(cu_tell(one, 1, T) == 0, "nobody answers");
        g_nobody = 0;
        CHECK(cu_tell(one, 1, T + 5) == 1, "...it is said at the next look");
    }

    /* --- the cameras --- */
    {
        CuNow list[CU_NOW];
        unsigned long p[2];
        p[0] = GetCurrentProcessId(); p[1] = 999999;
        cu_camera_set(p, 2);
        CHECK(cu_cameras(list, 0) == 1 && list[0].pid == p[0] && list[0].kind == SD_USED_CAMERA, "a program that ended is not using it any more");
        cu_camera_set(NULL, 0);
        CHECK(cu_cameras(list, 0) == 0, "a report that names nobody: no camera is in use");
    }
    {   /* asking Windows, where there may be no camera and no microphone at all */
        CuNow list[CU_NOW];
        IMMDeviceEnumerator* e = NULL;
        IMFSensorActivityMonitor* m;
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        CoCreateInstance(&CU_CLSID_ENUM, NULL, CLSCTX_ALL, &CU_IID_ENUM, (void**)&e);
        i = cu_microphones(e, list, 0);
        CHECK(i >= 0 && i <= CU_NOW && cu_microphones(NULL, list, 0) == 0, "Windows is asked about the microphones (%d in use)", i);
        for (i--; i >= 0; i--) if (list[i].pid == GetCurrentProcessId()) break;
        CHECK(i < 0, "...and asking is not using");
        m = cu_monitor();
        printf("  note  the monitor of the cameras: %s\n", m ? "there" : "not on this Windows");
        if (m) { Sleep(300); IMFSensorActivityMonitor_Stop(m); IMFSensorActivityMonitor_Release(m); }
        if (e) IMMDeviceEnumerator_Release(e);
    }
    if (tok) CloseHandle(tok);
    DeleteFileA(file);
    return FINISH("capuse_test");
}
