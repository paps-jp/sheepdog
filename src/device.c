/* Which machine this is, for the management server: so that one PC stays one line on its
 * list when sheepdog (or Windows) is installed on it again, and a copy of a virtual machine
 * is a PC of its own (server/app/devices.py has the rules).
 *
 * Two values go with the registration and with every heartbeat:
 *
 *   hw     from the main board's own number (the "system UUID" of its SMBIOS table). It
 *          stays when Windows is installed again; a hypervisor gives every copy of a virtual
 *          machine a new one. Empty when the board has none worth the name (all 0, all F).
 *   os_id  from the number Windows gave itself when it was installed (MachineGuid). A copy
 *          of a virtual machine keeps it, so it only stands in where there is no hw.
 *
 * Neither number leaves the PC as it is: what is sent is the first half of a SHA-256 over a
 * fixed label and the number. The server can tell "the same machine" from "another one" and
 * nothing else; the number itself (which other software and the maker's support also use to
 * name this machine) is not on the server.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <stdlib.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

#define DEVICE_LABEL_HW "sheepdog-device-v1:hw:"
#define DEVICE_LABEL_OS "sheepdog-device-v1:os:"

/* the first 16 bytes of SHA-256(label + data) as 32 hex digits; "" when it cannot be made */
static void device_hash(const char* label, const void* data, DWORD len, char out[SD_DEVICE_ID_LEN + 1]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    unsigned char digest[32];
    int i, ok = 0;
    out[0] = 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) return;
    if (BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) >= 0
        && BCryptHashData(h, (PUCHAR)label, (ULONG)strlen(label), 0) >= 0
        && BCryptHashData(h, (PUCHAR)data, len, 0) >= 0
        && BCryptFinishHash(h, digest, sizeof digest, 0) >= 0) ok = 1;
    if (h) BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) return;
    for (i = 0; i < SD_DEVICE_ID_LEN / 2; i++) snprintf(out + i * 2, 3, "%02x", digest[i]);
}

/* The system UUID in a raw SMBIOS table (the structures, without the header Windows puts in
 * front): 1 = found and worth the name, 0 = none. A table that is cut off or wrong is "none",
 * never read past its end. */
int device_uuid_in_smbios(const unsigned char* t, unsigned len, unsigned char uuid[16]) {
    unsigned p = 0;
    while (p + 4 <= len) {
        unsigned type = t[p], flen = t[p + 1], q;
        if (flen < 4 || p + flen > len) return 0;
        if (type == 1 && flen >= 0x18) {                /* System Information; the UUID is there since SMBIOS 2.1 */
            int i, zero = 1, ff = 1;
            memcpy(uuid, t + p + 8, 16);
            for (i = 0; i < 16; i++) { if (uuid[i] != 0x00) zero = 0; if (uuid[i] != 0xff) ff = 0; }
            return !(zero || ff);                       /* all 0 = not present, all F = not set */
        }
        if (type == 127) return 0;                      /* end of table */
        /* the strings that follow the structure end with two zero bytes */
        for (q = p + flen; q + 1 < len && (t[q] || t[q + 1]); q++) {}
        if (q + 1 >= len) return 0;
        p = q + 2;
    }
    return 0;
}

static void device_hw(char out[SD_DEVICE_ID_LEN + 1]) {
    unsigned char uuid[16];
    unsigned char* raw;
    UINT need;
    out[0] = 0;
    need = GetSystemFirmwareTable('RSMB', 0, NULL, 0);
    if (need < 8 || need > 1024 * 1024) return;
    raw = (unsigned char*)malloc(need);
    if (!raw) return;
    /* RawSMBIOSData: 4 bytes of versions, a DWORD length, then the table */
    if (GetSystemFirmwareTable('RSMB', 0, raw, need) == need) {
        DWORD tlen;
        memcpy(&tlen, raw + 4, sizeof tlen);
        if (tlen <= need - 8 && device_uuid_in_smbios(raw + 8, tlen, uuid))
            device_hash(DEVICE_LABEL_HW, uuid, sizeof uuid, out);
    }
    free(raw);
}

static void device_os(char out[SD_DEVICE_ID_LEN + 1]) {
    char guid[80];
    DWORD sz = sizeof guid;
    char* c;
    out[0] = 0;
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid",
                     RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, guid, &sz) != ERROR_SUCCESS) return;
    guid[sizeof guid - 1] = 0;
    if (strlen(guid) < 16) return;
    for (c = guid; *c; c++) if (*c >= 'A' && *c <= 'Z') *c = (char)(*c + 32);
    device_hash(DEVICE_LABEL_OS, guid, (DWORD)strlen(guid), out);
}

/* Both, worked out once (neither changes while Windows runs). Either may be "". */
void sd_device_ids(char hw[SD_DEVICE_ID_LEN + 1], char os_id[SD_DEVICE_ID_LEN + 1]) {
    static char s_hw[SD_DEVICE_ID_LEN + 1], s_os[SD_DEVICE_ID_LEN + 1];
    static LONG s_state;    /* 0 = not yet, 1 = someone is at it, 2 = done */
    if (InterlockedCompareExchange(&s_state, 1, 0) == 0) {
        device_hw(s_hw);
        device_os(s_os);
        InterlockedExchange(&s_state, 2);
    }
    while (s_state != 2) Sleep(1);
    if (hw) memcpy(hw, s_hw, sizeof s_hw);
    if (os_id) memcpy(os_id, s_os, sizeof s_os);
}
