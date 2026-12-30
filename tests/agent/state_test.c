/* Where this PC's API key is kept (src/state.c), against a throw-away key
 * under HKCU instead of HKLM\SOFTWARE\sheepdog. Changes nothing else. */
#define SD_REG_HIVE HKEY_CURRENT_USER
#define SD_REG_PATH "Software\\sheepdog-statetest"
#include "../../src/state.c"
#include <stdarg.h>
#include <aclapi.h>
#include "t.h"

void sd_log(const char* fmt, ...) { va_list a; va_start(a, fmt); printf("        [log] "); vprintf(fmt, a); printf("\n"); va_end(a); }

/* the owner may always rewrite the ACL: used to look inside and to clean up */
static void open_up(void) {
    HKEY k; PSECURITY_DESCRIPTOR sd = NULL;
    if (RegOpenKeyExA(SD_REG_HIVE, SD_REG_SECRET, 0, WRITE_DAC, &k) != ERROR_SUCCESS) return;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;CI;KA;;;WD)", SDDL_REVISION_1, &sd, NULL);
    RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd); RegCloseKey(k);
}
static void wipe(void) { open_up(); RegDeleteTreeA(SD_REG_HIVE, SD_REG_PATH); RegDeleteKeyA(SD_REG_HIVE, SD_REG_PATH); }
static int secret_sddl(char* out, int outsz) {
    HKEY k; PSECURITY_DESCRIPTOR sd = NULL; char* str = NULL; int ok = 0;
    out[0] = 0;
    if (RegOpenKeyExA(SD_REG_HIVE, SD_REG_SECRET, 0, READ_CONTROL, &k) != ERROR_SUCCESS) return 0;
    if (GetSecurityInfo(k, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_SUCCESS &&
        ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &str, NULL)) {
        snprintf(out, outsz, "%s", str); ok = 1;
    }
    if (str) LocalFree(str);
    if (sd) LocalFree(sd);
    RegCloseKey(k);
    return ok;
}
static int key_beside_server(void) {
    HKEY k; DWORD sz = 0; LONG r;
    if (RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return -1;
    r = RegQueryValueExA(k, "AgentKey", NULL, NULL, NULL, &sz);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

int main(void) {
    char srv[512], key[256], sddl[256];
    int r, admin = test_is_elevated();
    HKEY k; DATA_BLOB in, out; LONG e;

    printf("state_test (%s)\n", admin ? "elevated" : "not elevated");
    wipe();

    r = state_save("https://console.example", "KEY-abc-123");
    CHECK(r == 0, "a new registration is saved");
    CHECK(secret_sddl(sddl, sizeof sddl) && strcmp(sddl, "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)") == 0,
          "the key's subkey is for SYSTEM and Administrators only (%s)", sddl);
    CHECK(!state_is_local() && sd_key_is_local("local-ab") && !sd_key_is_local("KEY-abc-123"), "a registered PC is not one used without registering");
    CHECK(key_beside_server() == 0, "no key is stored beside the server address");
    CHECK(state_load_server(srv, sizeof srv) == 0 && strcmp(srv, "https://console.example") == 0,
          "any user can read the server address");
    if (!admin) {
        r = state_load(srv, sizeof srv, key, sizeof key);
        CHECK(r != 0 && key[0] == 0, "a user who is not an administrator cannot read the key");
        e = RegOpenKeyExA(SD_REG_HIVE, SD_REG_SECRET, 0, KEY_QUERY_VALUE, &k);
        CHECK(e == ERROR_ACCESS_DENIED, "opening the subkey directly is refused (err %ld)", e);
        if (e == ERROR_SUCCESS) RegCloseKey(k);
        open_up();      /* test only: look at what was stored */
    } else SKIP("refusal for non-administrators (this run is elevated)");
    r = state_load(srv, sizeof srv, key, sizeof key);
    CHECK(r == 0 && strcmp(key, "KEY-abc-123") == 0, "what was stored decrypts to the same key");

    /* the layout older builds wrote: the key beside the server address */
    wipe();
    RegCreateKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL);
    RegSetValueExA(k, "ServerUrl", 0, REG_SZ, (const BYTE*)"https://old.example", 20);
    in.pbData = (BYTE*)"OLD-KEY-9"; in.cbData = 9;
    CryptProtectData(&in, L"sheepdog-agent-key", NULL, NULL, NULL, CRYPTPROTECT_LOCAL_MACHINE, &out);
    RegSetValueExA(k, "AgentKey", 0, REG_BINARY, out.pbData, out.cbData);
    RegCloseKey(k); LocalFree(out.pbData);
    r = state_load(srv, sizeof srv, key, sizeof key);
    CHECK(r == 0 && strcmp(key, "OLD-KEY-9") == 0, "a key in the older place is still read");
    CHECK(key_beside_server() == 0, "and is moved out of the place every user can read");
    CHECK(secret_sddl(sddl, sizeof sddl) && strcmp(sddl, "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)") == 0,
          "into the closed subkey (%s)", sddl);

    /* both places hold a key: this build never leaves one beside the server address, so that one
     * was written later, by an older build that registered again. It is the registration in force. */
    wipe();
    state_save("https://console.example", "FIRST-KEY");
    open_up();
    RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_WRITE, &k);
    in.pbData = (BYTE*)"LATER-KEY"; in.cbData = 9;
    CryptProtectData(&in, L"sheepdog-agent-key", NULL, NULL, NULL, CRYPTPROTECT_LOCAL_MACHINE, &out);
    RegSetValueExA(k, "AgentKey", 0, REG_BINARY, out.pbData, out.cbData);
    RegCloseKey(k); LocalFree(out.pbData);
    r = state_load(srv, sizeof srv, key, sizeof key);
    CHECK(r == 0 && strcmp(key, "LATER-KEY") == 0 && key_beside_server() == 0,
          "a key an older build stored later is the one used, and it is moved behind the ACL");
    open_up();
    r = state_load(srv, sizeof srv, key, sizeof key);
    CHECK(r == 0 && strcmp(key, "LATER-KEY") == 0, "and it is still the key on the next read");

    /* something beside the server address that is not a key must not cost us the real one */
    RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_WRITE, &k);
    RegSetValueExA(k, "AgentKey", 0, REG_BINARY, (const BYTE*)"not a protected blob", 20);
    RegCloseKey(k);
    r = state_load(srv, sizeof srv, key, sizeof key);
    CHECK(r == 0 && strcmp(key, "LATER-KEY") == 0, "a value there that does not decrypt is ignored and the stored key still works");

    /* a server address stored without its terminating NUL */
    RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_WRITE, &k);
    RegSetValueExA(k, "ServerUrl", 0, REG_SZ, (const BYTE*)"https://a.example", 17);
    RegCloseKey(k);
    memset(srv, 'X', sizeof srv);
    CHECK(state_load_server(srv, sizeof srv) == 0 && strcmp(srv, "https://a.example") == 0,
          "a server address stored without its terminator is read whole and no further (%.40s)", srv);

    wipe();
    CHECK(state_load(srv, sizeof srv, key, sizeof key) != 0, "no registration: nothing is loaded");
    CHECK(state_load_server(srv, sizeof srv) != 0 && srv[0] == 0, "no registration: no server address");
    e = RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_READ, &k);
    CHECK(e != ERROR_SUCCESS, "the test key is gone again");
    if (e == ERROR_SUCCESS) RegCloseKey(k);
    return FINISH("state_test");
}
