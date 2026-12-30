/* Shared by the agent tests: a check that prints and counts. */
#ifndef SD_TEST_H
#define SD_TEST_H
#include <stdio.h>
static int g_checks, g_failed;
#define CHECK(cond, ...) do { \
        g_checks++; \
        if (cond) printf("  ok    "); else { g_failed++; printf("  FAIL  "); } \
        printf(__VA_ARGS__); printf("\n"); \
    } while (0)
#define SKIP(...) do { printf("  skip  "); printf(__VA_ARGS__); printf("\n"); } while (0)
#define FINISH(name) (printf("%s: %d checks, %d failed\n\n", name, g_checks, g_failed), g_failed ? 1 : 0)

static int test_is_elevated(void) {
    HANDLE tok; TOKEN_ELEVATION te; DWORD n = 0; int r = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 0;
    if (GetTokenInformation(tok, TokenElevation, &te, sizeof te, &n)) r = te.TokenIsElevated != 0;
    CloseHandle(tok);
    return r;
}
#endif
