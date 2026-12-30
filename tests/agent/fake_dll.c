/* A stand-in for a DLL planted beside the exe (dllplant_test). If it is ever
 * loaded it leaves a file behind. It has none of the real DLL's exports. */
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) {
    (void)h; (void)r;
    if (why == DLL_PROCESS_ATTACH) {
        HANDLE f = CreateFileA("planted-dll-was-loaded.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    return TRUE;
}
