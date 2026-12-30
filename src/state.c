/* Enrollment state under HKLM\SOFTWARE\sheepdog:
 *
 *   ServerUrl            plain text. Every user may read it (the tray needs it).
 *   secret\AgentKey      this PC's API key. The subkey is readable by SYSTEM and
 *                        Administrators only; the value is DPAPI-encrypted on top
 *                        (machine scope, so the LocalSystem service can decrypt
 *                        what setup wrote).
 *
 * Machine-scope DPAPI alone does not hide the key from the PC's own users: any
 * of them can decrypt it. With the key a user could post alerts as this PC and
 * swallow its commands (isolate, kill), so the key sits behind the subkey's ACL.
 * Older builds kept AgentKey beside ServerUrl; it is moved the first time the
 * service (or an administrator) reads it. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <wincrypt.h>
#include <sddl.h>
#include <string.h>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

#ifndef SD_REG_HIVE                         /* the tests build with another hive and path */
#define SD_REG_HIVE HKEY_LOCAL_MACHINE
#endif
#ifndef SD_REG_PATH
#define SD_REG_PATH "SOFTWARE\\sheepdog"
#endif
#define SD_REG_SECRET SD_REG_PATH "\\secret"
#define SD_SECRET_SDDL "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)"

/* open (creating if needed) the subkey that holds the key, with its closed ACL */
static LONG open_secret_for_write(HKEY* out) {
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    LONG r;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(SD_SECRET_SDDL, SDDL_REVISION_1, &sd, NULL))
        return (LONG)GetLastError();
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = sd;
    r = RegCreateKeyExA(SD_REG_HIVE, SD_REG_SECRET, 0, NULL, 0, KEY_WRITE | WRITE_DAC, &sa, out, NULL);
    /* the descriptor above only applies to a key made right now: set it on one that was already there */
    if (r == ERROR_SUCCESS)
        r = RegSetKeySecurity(*out, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
    if (r != ERROR_SUCCESS && *out) { RegCloseKey(*out); *out = NULL; }
    LocalFree(sd);
    return r;
}

/* store an already encrypted key and remove the copy older builds left readable */
static LONG store_blob(const BYTE* blob, DWORD len) {
    HKEY hk = NULL, parent;
    LONG r = open_secret_for_write(&hk);
    if (r != ERROR_SUCCESS) return r;
    r = RegSetValueExA(hk, "AgentKey", 0, REG_BINARY, blob, len);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS) return r;
    if (RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_SET_VALUE, &parent) == ERROR_SUCCESS) {
        RegDeleteValueA(parent, "AgentKey");
        RegCloseKey(parent);
    }
    return ERROR_SUCCESS;
}

int state_save(const char* server, const char* key) {
    HKEY hk;
    DATA_BLOB in, out;
    LONG r = RegCreateKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, NULL, 0,
                             KEY_WRITE, NULL, &hk, NULL);
    if (r != ERROR_SUCCESS) { sd_log("state: reg create failed %ld (run as Administrator)", r); return -1; }

    in.pbData = (BYTE*)key;
    in.cbData = (DWORD)strlen(key);
    if (!CryptProtectData(&in, L"sheepdog-agent-key", NULL, NULL, NULL,
                          CRYPTPROTECT_LOCAL_MACHINE, &out)) {
        sd_log("state: CryptProtectData failed %lu", GetLastError());
        RegCloseKey(hk);
        return -1;
    }
    /* the key first: a server address without a key would look registered */
    r = store_blob(out.pbData, out.cbData);
    LocalFree(out.pbData);
    if (r != ERROR_SUCCESS) {
        sd_log("state: could not store this PC's key (err %ld)", r);
        RegCloseKey(hk);
        return -1;
    }
    r = RegSetValueExA(hk, "ServerUrl", 0, REG_SZ, (const BYTE*)server, (DWORD)strlen(server) + 1);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS) { sd_log("state: could not store the server address (err %ld)", r); return -1; }
    return 0;
}

int state_load_server(char* out, int outsz) {
    HKEY hk;
    DWORD type = 0, sz = (DWORD)outsz;
    LONG r;
    if (outsz > 0) out[0] = 0;
    if (RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS)
        return -1;
    r = RegQueryValueExA(hk, "ServerUrl", NULL, &type, (BYTE*)out, &sz);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS || type != REG_SZ) { if (outsz > 0) out[0] = 0; return -1; }
    /* a value stored without its terminator */
    if (outsz > 0) out[sz < (DWORD)outsz ? sz : (DWORD)outsz - 1] = 0;
    return 0;
}

/* Small numbers kept beside the server address (HKLM\SOFTWARE\sheepdog; only
 * SYSTEM and Administrators can write there). Used for the isolation record. */
int state_get_dword(const char* name, unsigned long* out) {
    HKEY hk;
    DWORD type = 0, v = 0, sz = sizeof v;
    LONG r;
    *out = 0;
    r = RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_QUERY_VALUE, &hk);
    if (r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND) return -1;
    if (r != ERROR_SUCCESS) return (int)r;
    r = RegQueryValueExA(hk, name, NULL, &type, (BYTE*)&v, &sz);
    RegCloseKey(hk);
    if (r == ERROR_FILE_NOT_FOUND) return -1;
    if (r == ERROR_MORE_DATA || (r == ERROR_SUCCESS && (type != REG_DWORD || sz != sizeof v))) return (int)ERROR_INVALID_DATA;
    if (r != ERROR_SUCCESS) return (int)r;
    *out = v;
    return 0;
}

/* 0 = stored, otherwise the Windows error. `create` = 0 leaves a PC that has no
 * sheepdog key at all untouched (and reports success: there is nothing to turn off). */
long state_set_dword(const char* name, unsigned long v, int create) {
    HKEY hk;
    DWORD d = (DWORD)v;
    LONG r;
    if (create)
        r = RegCreateKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL);
    else
        r = RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_SET_VALUE, &hk);
    if (r == ERROR_FILE_NOT_FOUND && !create) return 0;
    if (r != ERROR_SUCCESS) return r;
    r = RegSetValueExA(hk, name, 0, REG_DWORD, (const BYTE*)&d, sizeof d);
    RegCloseKey(hk);
    return r;
}

/* decrypt a stored blob into key. 1 = ok. */
static int unprotect_key(const BYTE* blob, DWORD blen, char* key, int klen) {
    DATA_BLOB in, out;
    int n;
    in.pbData = (BYTE*)blob;
    in.cbData = blen;
    if (!CryptUnprotectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_LOCAL_MACHINE, &out)) return 0;
    n = (int)out.cbData;
    if (n > klen - 1) n = klen - 1;
    memcpy(key, out.pbData, n);
    key[n] = 0;
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return 1;
}

int sd_key_is_local(const char* key) { return strncmp(key, SD_LOCAL_KEY, sizeof SD_LOCAL_KEY - 1) == 0; }

int state_is_local(void) {
    char server[512], key[256];
    int r = state_load(server, sizeof server, key, sizeof key) == 0 && sd_key_is_local(key);
    SecureZeroMemory(key, sizeof key);
    return r;
}

int state_load(char* server, int slen, char* key, int klen) {
    HKEY hk;
    DWORD type = 0, otype = 0;
    BYTE blob[8192], oblob[8192];
    DWORD blen = sizeof blob, olen = sizeof oblob;
    LONG r, ro;

    if (klen > 0) key[0] = 0;
    if (state_load_server(server, slen) != 0) return -1;

    r = RegOpenKeyExA(SD_REG_HIVE, SD_REG_SECRET, 0, KEY_QUERY_VALUE, &hk);
    if (r == ERROR_SUCCESS) {
        r = RegQueryValueExA(hk, "AgentKey", NULL, &type, blob, &blen);
        RegCloseKey(hk);
    }
    if (r == ERROR_ACCESS_DENIED) {
        sd_log("state: this PC's key can only be read by the service or an administrator");
        return -1;
    }

    /* An older build kept the key beside ServerUrl, where every user can read
     * it. This build never leaves one there, so a key found there was written
     * by an older build AFTER anything in the closed place: it is the
     * registration that goes with the ServerUrl we just read. If it decrypts,
     * it is the one to use, and it is moved behind the ACL when we may. */
    ro = RegOpenKeyExA(SD_REG_HIVE, SD_REG_PATH, 0, KEY_QUERY_VALUE, &hk);
    if (ro == ERROR_SUCCESS) {
        ro = RegQueryValueExA(hk, "AgentKey", NULL, &otype, oblob, &olen);
        RegCloseKey(hk);
    }
    if (ro == ERROR_SUCCESS && otype == REG_BINARY && unprotect_key(oblob, olen, key, klen)) {
        if (store_blob(oblob, olen) == ERROR_SUCCESS)
            sd_log("state: moved this PC's key to where only the service and administrators can read it");
        return 0;
    }

    if (r != ERROR_SUCCESS || type != REG_BINARY) return -1;
    if (!unprotect_key(blob, blen, key, klen)) {
        sd_log("state: CryptUnprotectData failed %lu", GetLastError());
        if (klen > 0) key[0] = 0;
        return -1;
    }
    return 0;
}
