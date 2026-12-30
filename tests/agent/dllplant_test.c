/* setup runs elevated out of a folder a user unpacked. A DLL planted beside
 * the exe under the name of one it imports must not be loaded.
 *   dllplant_test <scratch dir> <sheepdog.exe> <sheepdogw.exe> <fake.dll> */
#include <windows.h>
#include "t.h"

static const char* const PLANT[] = { "winhttp.dll", "wevtapi.dll", "wtsapi32.dll", "crypt32.dll", "version.dll", "dpapi.dll" };

static DWORD run(const char* dir, const char* exe, const char* args) {
    char cmd[MAX_PATH * 2]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 0xFFFFFFFF;
    snprintf(cmd, sizeof cmd, "\"%s\\%s\" %s", dir, exe, args);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, dir, &si, &pi)) return 0xFFFFFFFE;
    if (WaitForSingleObject(pi.hProcess, 20000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 0xDEAD);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}

int main(int argc, char** argv) {
    char dir[MAX_PATH], p[MAX_PATH], marker[MAX_PATH];
    DWORD clean, planted;
    int i;
    if (argc < 5) { printf("usage: dllplant_test <scratch dir> <sheepdog.exe> <sheepdogw.exe> <fake.dll>\n"); return 2; }
    printf("dllplant_test\n");
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);   /* inherited: no dialogs */
    snprintf(dir, sizeof dir, "%s\\dllplant", argv[1]);
    CreateDirectoryA(dir, NULL);
    snprintf(p, sizeof p, "%s\\sheepdog.exe", dir);  CopyFileA(argv[2], p, FALSE);
    snprintf(p, sizeof p, "%s\\sheepdogw.exe", dir); CopyFileA(argv[3], p, FALSE);
    snprintf(marker, sizeof marker, "%s\\planted-dll-was-loaded.txt", dir);
    DeleteFileA(marker);

    clean = run(dir, "sheepdog.exe", "--help");
    for (i = 0; i < (int)(sizeof PLANT / sizeof PLANT[0]); i++) {
        snprintf(p, sizeof p, "%s\\%s", dir, PLANT[i]);
        CopyFileA(argv[4], p, FALSE);
    }
    planted = run(dir, "sheepdog.exe", "--help");
    CHECK(planted == clean, "sheepdog.exe runs the same with planted DLLs beside it (exit 0x%08lX, without them 0x%08lX)", planted, clean);
    CHECK(GetFileAttributesA(marker) == INVALID_FILE_ATTRIBUTES, "none of the planted DLLs was loaded by sheepdog.exe");
    /* --help: sheepdogw.exe exits at once without opening any window */
    planted = run(dir, "sheepdogw.exe", "--help");
    CHECK(planted == clean, "sheepdogw.exe runs the same with planted DLLs beside it (exit 0x%08lX)", planted);
    CHECK(GetFileAttributesA(marker) == INVALID_FILE_ATTRIBUTES, "none of the planted DLLs was loaded by sheepdogw.exe");

    for (i = 0; i < (int)(sizeof PLANT / sizeof PLANT[0]); i++) { snprintf(p, sizeof p, "%s\\%s", dir, PLANT[i]); DeleteFileA(p); }
    snprintf(p, sizeof p, "%s\\sheepdog.exe", dir);  DeleteFileA(p);
    snprintf(p, sizeof p, "%s\\sheepdogw.exe", dir); DeleteFileA(p);
    DeleteFileA(marker);
    RemoveDirectoryA(dir);
    return FINISH("dllplant_test");
}
