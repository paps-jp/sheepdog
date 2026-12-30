/* Who signed a file, what it hashes to, and what version it says it is.
 *
 * update.c runs a downloaded installer as SYSTEM and swaps the rules the PC is
 * watched with. The server that offers them is not trusted with that: a file is
 * taken only when Windows accepts its Authenticode signature (the chain, and
 * that no certificate in it has been revoked) AND the organisation that signed
 * it is the one that signed this program. The organisation is told by the
 * fields a certificate authority checks before it issues a code-signing
 * certificate: O, the registration number (SERIALNUMBER) and the country. Not
 * by the thumbprint: the certificate is renewed every few years. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <ctype.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "version.lib")

int sd_file_sha256(const char* path, char hex[65]) {
    static const char H[] = "0123456789abcdef";
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    unsigned char buf[8192], digest[32];
    HANDLE f;
    DWORD got = 0;
    int rc = -1, i;
    hex[0] = 0;
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) goto done;
    if (BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) < 0) goto done;
    for (;;) {
        if (!ReadFile(f, buf, sizeof buf, &got, NULL)) goto done;
        if (got == 0) break;
        if (BCryptHashData(h, buf, got, 0) < 0) goto done;
    }
    if (BCryptFinishHash(h, digest, sizeof digest, 0) < 0) goto done;
    for (i = 0; i < 32; i++) { hex[i * 2] = H[digest[i] >> 4]; hex[i * 2 + 1] = H[digest[i] & 15]; }
    hex[64] = 0;
    rc = 0;
done:
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(f);
    return rc;
}

static void cert_attr(PCCERT_CONTEXT cert, const char* oid, char* out, int outsz) {
    out[0] = 0;
    /* returns 1 (the terminator alone) when the certificate has no such field */
    CertGetNameStringA(cert, CERT_NAME_ATTR_TYPE, 0, (void*)oid, out, (DWORD)outsz);
}

/* 0 = Windows accepts the file's own (embedded) signature, and *out says who
 * signed it. Otherwise *err is what WinVerifyTrust answered. */
int sd_file_signer(const char* path, SdSigner* out, unsigned long* err) {
    static GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wchar_t wpath[MAX_PATH * 2];
    WINTRUST_FILE_INFO fi;
    WINTRUST_DATA wd;
    LONG st;
    int rc = -1;

    memset(out, 0, sizeof *out);
    if (err) *err = 0;
    if (!MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, (int)(sizeof wpath / sizeof wpath[0]))) return -1;

    memset(&fi, 0, sizeof fi);
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = wpath;
    memset(&wd, 0, sizeof wd);
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_DISABLE_MD2_MD4;

    st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    if (st == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA* prov = WTHelperProvDataFromStateData(wd.hWVTStateData);
        CRYPT_PROVIDER_SGNR* sgnr = prov ? WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : NULL;
        CRYPT_PROVIDER_CERT* pc = sgnr ? WTHelperGetProvCertFromChain(sgnr, 0) : NULL;
        if (pc && pc->pCert) {
            cert_attr(pc->pCert, szOID_ORGANIZATION_NAME, out->org, sizeof out->org);
            cert_attr(pc->pCert, szOID_DEVICE_SERIAL_NUMBER, out->serial, sizeof out->serial);
            cert_attr(pc->pCert, szOID_COUNTRY_NAME, out->country, sizeof out->country);
            rc = 0;
        } else if (err) *err = (unsigned long)TRUST_E_NOSIGNATURE;
    } else if (err) *err = (unsigned long)st;

    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    return rc;
}

/* ---- for the list of running programs (apps.c) ----
 * Who made a file, as far as this PC can tell by itself. This is not the check above: nothing is
 * run or trusted because of the answer, it is shown to a person. So no server is asked whether a
 * certificate was revoked (a PC cut off from the network must still answer, and a list of a hundred
 * programs must not wait for one), and the signature Windows keeps for its own files in a catalog,
 * not in the file, counts too. */
#ifndef MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG
#define MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG 0x00020000
#endif

static void cert_text(PCCERT_CONTEXT cert, DWORD type, const char* oid, char* out, int outsz) {
    wchar_t w[256];
    char u[600];
    out[0] = 0;
    w[0] = 0;
    if (CertGetNameStringW(cert, type, 0, (void*)oid, w, (DWORD)(sizeof w / sizeof w[0])) <= 1) return;
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, u, sizeof u, NULL, NULL)) return;
    sd_clean_utf8(u, out, outsz);
}

/* what a finished WinVerifyTrust says about the signer: 1 = there is one */
static int trust_signer(HANDLE state, char* org, int orgsz, int* kind) {
    CRYPT_PROVIDER_DATA* prov = WTHelperProvDataFromStateData(state);
    CRYPT_PROVIDER_SGNR* sgnr = prov ? WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : NULL;
    CRYPT_PROVIDER_CERT* pc = sgnr ? WTHelperGetProvCertFromChain(sgnr, 0) : NULL;
    *kind = SD_APPK_OTHER;
    if (!pc || !pc->pCert) return 0;
    cert_text(pc->pCert, CERT_NAME_ATTR_TYPE, szOID_ORGANIZATION_NAME, org, orgsz);
    if (!org[0]) cert_text(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, NULL, org, orgsz);
    if (sgnr->pChainContext) {
        /* Microsoft's own: the chain ends in one of Microsoft's roots (asked of Windows, not read
         * from the name, which anybody may put in a certificate of their own making) */
        /* two questions: the roots Windows itself is signed under, then (the flag asks for it
         * instead of those, not as well) the one Microsoft's other programs are signed under */
        static const DWORD ROOTS[] = { 0, MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG };
        int i, ms = 0;
        for (i = 0; !ms && i < 2; i++) {
            CERT_CHAIN_POLICY_PARA para;
            CERT_CHAIN_POLICY_STATUS st;
            memset(&para, 0, sizeof para); para.cbSize = sizeof para;
            para.dwFlags = ROOTS[i];
            memset(&st, 0, sizeof st); st.cbSize = sizeof st;
            ms = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, sgnr->pChainContext, &para, &st) && st.dwError == 0;
        }
        /* under those roots Microsoft also signs for others (what the Store hands out): its own
         * are the ones it puts its own name on */
        if (ms) {
            char o[128], cn[128];
            cert_text(pc->pCert, CERT_NAME_ATTR_TYPE, szOID_ORGANIZATION_NAME, o, sizeof o);
            cert_text(pc->pCert, CERT_NAME_ATTR_TYPE, szOID_COMMON_NAME, cn, sizeof cn);
            if (strcmp(o, "Microsoft Corporation") == 0) *kind = strncmp(cn, "Microsoft Windows", 17) == 0 ? SD_APPK_WINDOWS : SD_APPK_MS;
        }
    }
    return 1;
}

/* one question to Windows, answered from what is on this PC. 0 = accepted, and who signed */
static LONG trust_ask(WINTRUST_DATA* wd, char* org, int orgsz, int* kind) {
    static GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG st;
    wd->cbStruct = sizeof *wd;
    wd->dwUIChoice = WTD_UI_NONE;
    wd->fdwRevocationChecks = WTD_REVOKE_NONE;
    wd->dwStateAction = WTD_STATEACTION_VERIFY;
    wd->dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4;
    st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, wd);
    if (st == ERROR_SUCCESS && !trust_signer(wd->hWVTStateData, org, orgsz, kind)) st = TRUST_E_NOSIGNATURE;
    wd->dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, wd);
    return st;
}

static void trust_open(SdTrust* t) {
    if (t->tried) return;
    t->tried = 1;
    if (!CryptCATAdminAcquireContext2((HCATADMIN*)&t->cat[0], NULL, BCRYPT_SHA256_ALGORITHM, NULL, 0)) t->cat[0] = NULL;
    if (!CryptCATAdminAcquireContext2((HCATADMIN*)&t->cat[1], NULL, BCRYPT_SHA1_ALGORITHM, NULL, 0)) t->cat[1] = NULL;
}

/* the file's place in one of Windows' catalogs (SHA-256 ones first, then the older kind). 0 = accepted */
static LONG trust_catalog(SdTrust* t, const wchar_t* path, HANDLE file, char* org, int orgsz, int* kind) {
    int i;
    trust_open(t);
    for (i = 0; i < 2; i++) {
        HCATADMIN admin = (HCATADMIN)t->cat[i];
        BYTE hash[64];
        DWORD hl = sizeof hash, k;
        HCATINFO ci;
        CATALOG_INFO info;
        WINTRUST_CATALOG_INFO wci;
        WINTRUST_DATA wd;
        wchar_t tag[2 * sizeof hash + 1];
        LONG st;
        if (!admin) continue;
        SetFilePointer(file, 0, NULL, FILE_BEGIN);
        if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, &hl, hash, 0)) continue;
        ci = CryptCATAdminEnumCatalogFromHash(admin, hash, hl, 0, NULL);
        if (!ci) continue;
        memset(&info, 0, sizeof info); info.cbStruct = sizeof info;
        if (!CryptCATCatalogInfoFromContext(ci, &info, 0)) { CryptCATAdminReleaseCatalogContext(admin, ci, 0); continue; }
        for (k = 0; k < hl; k++) swprintf(tag + 2 * k, 3, L"%02X", hash[k]);
        memset(&wci, 0, sizeof wci); wci.cbStruct = sizeof wci;
        wci.pcwszCatalogFilePath = info.wszCatalogFile;
        wci.pcwszMemberFilePath = path;
        wci.pcwszMemberTag = tag;
        wci.pbCalculatedFileHash = hash;
        wci.cbCalculatedFileHash = hl;
        wci.hCatAdmin = admin;
        memset(&wd, 0, sizeof wd);
        wd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wd.pCatalog = &wci;
        st = trust_ask(&wd, org, orgsz, kind);
        CryptCATAdminReleaseCatalogContext(admin, ci, 0);
        if (st == ERROR_SUCCESS) return st;
    }
    return TRUST_E_NOSIGNATURE;
}

/* ---- programs that came as a package (the Store's way) ----
 * Such a program is signed as a whole: its files are listed, by their hashes, in a catalog inside
 * the package (AppxMetadata\CodeIntegrity.cat), and the catalog carries the signature. The files
 * themselves mostly carry none. Packages live in one folder only Windows writes to.
 * Measured on Windows 11 (12-27, 39 packages): 12 of them, the calculator among them, could not
 * be looked up in their catalog by the hash, and no catalog could be gone through member by
 * member; for those the package's signature is what is asked. */

/* "C:\Program Files\WindowsApps\<package>\..." -> the package's folder and its name. 0 = not in a package */
static int package_of(const wchar_t* path, wchar_t* root, int rootsz, char* pkg, int pkgsz) {
    wchar_t base[MAX_PATH + 16];
    const wchar_t* rest;
    const wchar_t* end;
    const wchar_t* us;
    size_t n, len;
    DWORD got = GetEnvironmentVariableW(L"ProgramW6432", base, MAX_PATH);
    if (!got || got >= MAX_PATH) got = GetEnvironmentVariableW(L"ProgramFiles", base, MAX_PATH);
    if (!got || got >= MAX_PATH) return 0;
    wcscat(base, L"\\WindowsApps\\");
    n = wcslen(base);
    if (_wcsnicmp(path, base, n) != 0) return 0;
    rest = path + n;
    end = wcschr(rest, L'\\');
    if (!end || end == rest) return 0;
    len = (size_t)(end - path);
    if ((int)len >= rootsz) return 0;
    memcpy(root, path, len * sizeof(wchar_t));
    root[len] = 0;
    /* <name>_<version>_<architecture>_<resource>_<publisher id>: the name says which program */
    us = wcschr(rest, L'_');
    if (!us || us > end) us = end;
    {
        wchar_t w[128];
        char u[400];
        size_t k = (size_t)(us - rest);
        if (k >= sizeof w / sizeof w[0]) k = sizeof w / sizeof w[0] - 1;
        memcpy(w, rest, k * sizeof(wchar_t));
        w[k] = 0;
        u[0] = 0;
        WideCharToMultiByte(CP_UTF8, 0, w, -1, u, sizeof u, NULL, NULL);
        sd_clean_utf8(u, pkg, pkgsz);
    }
    return 1;
}

/* "24803D75-212C-471A-BC57-9EF86AB91435": what the Store puts where a publisher's name would be */
static int looks_like_id(const char* s) {
    int i;
    if (strlen(s) != 36) return 0;
    for (i = 0; i < 36; i++) {
        int dash = (i == 8 || i == 13 || i == 18 || i == 23);
        if (dash ? s[i] != '-' : !isxdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

/* What the package says its publisher is called (PublisherDisplayName of its manifest). The
 * package's own words, which the signature of the package covers; "" when it only points at a
 * text somewhere else ("ms-resource:...") or says nothing. */
static void package_publisher(const wchar_t* root, char* out, int outsz) {
    static const char OPEN[] = "<PublisherDisplayName>";
    wchar_t file[MAX_PATH + 40];
    HANDLE f;
    char* buf;
    DWORD got = 0;
    const DWORD MAXB = 512 * 1024;
    out[0] = 0;
    if (swprintf(file, sizeof file / sizeof file[0], L"%ls\\AppxManifest.xml", root) < 0) return;
    f = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    buf = (char*)malloc(MAXB + 1);
    if (buf && ReadFile(f, buf, MAXB, &got, NULL)) {
        char* a;
        char* b;
        buf[got] = 0;
        a = strstr(buf, OPEN);
        b = a ? strstr(a, "</PublisherDisplayName>") : NULL;
        if (a && b && b - a < 300) {
            char raw[320], txt[320];
            size_t i, o = 0;
            a += sizeof OPEN - 1;
            memcpy(raw, a, (size_t)(b - a));
            raw[b - a] = 0;
            for (i = 0; raw[i]; ) {                          /* the five things XML writes another way */
                static const struct { const char* from; char to; } ENT[] = { { "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' }, { "&apos;", '\'' } };
                int e, hit = 0;
                for (e = 0; e < 5 && !hit; e++) {
                    size_t l = strlen(ENT[e].from);
                    if (strncmp(raw + i, ENT[e].from, l) == 0) { txt[o++] = ENT[e].to; i += l; hit = 1; }
                }
                if (!hit) txt[o++] = raw[i++];
            }
            txt[o] = 0;
            sd_clean_utf8(txt, out, outsz);
            if (_strnicmp(out, "ms-resource:", 12) == 0) out[0] = 0;
        }
    }
    free(buf);
    CloseHandle(f);
}

/* the file's place in its package's catalog. 0 = accepted */
static LONG trust_package(SdTrust* t, const wchar_t* path, HANDLE file, const wchar_t* root, char* org, int orgsz, int* kind) {
    wchar_t cat[MAX_PATH + 40], tag[2 * 64 + 1];
    BYTE hash[2][64];
    DWORD hl[2] = { 0, 0 }, k;
    WINTRUST_CATALOG_INFO wci;
    WINTRUST_DATA wd;
    HANDLE hc;
    int i, found = -1;
    if (swprintf(cat, sizeof cat / sizeof cat[0], L"%ls\\AppxMetadata\\CodeIntegrity.cat", root) < 0) return TRUST_E_NOSIGNATURE;
    if (GetFileAttributesW(cat) == INVALID_FILE_ATTRIBUTES) return TRUST_E_NOSIGNATURE;
    trust_open(t);
    for (i = 0; i < 2; i++) {
        if (!t->cat[i]) continue;
        SetFilePointer(file, 0, NULL, FILE_BEGIN);
        hl[i] = sizeof hash[i];
        if (!CryptCATAdminCalcHashFromFileHandle2((HCATADMIN)t->cat[i], file, &hl[i], hash[i], 0)) hl[i] = 0;
    }
    /* under which name the catalog has the file: looked up by the hash; where the catalog cannot be
     * gone through, the hash written out is the name such catalogs use */
    tag[0] = 0;
    hc = CryptCATOpen(cat, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
    if (hc && hc != INVALID_HANDLE_VALUE) {
        CRYPTCATMEMBER* m = NULL;
        while (found < 0 && (m = CryptCATEnumerateMember(hc, m)) != NULL) {
            if (!m->pIndirectData || !m->pwszReferenceTag || wcslen(m->pwszReferenceTag) >= sizeof tag / sizeof tag[0]) continue;
            for (i = 0; i < 2 && found < 0; i++)
                if (hl[i] && m->pIndirectData->Digest.cbData == hl[i] && memcmp(m->pIndirectData->Digest.pbData, hash[i], hl[i]) == 0) {
                    found = i;
                    wcscpy(tag, m->pwszReferenceTag);
                }
        }
        CryptCATClose(hc);
        if (found < 0) return TRUST_E_NOSIGNATURE;           /* the catalog was read, and the file is not in it */
    }
    for (i = 0; i < 2; i++) {
        LONG st;
        if (!hl[i] || (found >= 0 && found != i)) continue;
        if (found < 0) for (k = 0; k < hl[i]; k++) swprintf(tag + 2 * k, 3, L"%02X", hash[i][k]);
        memset(&wci, 0, sizeof wci); wci.cbStruct = sizeof wci;
        wci.pcwszCatalogFilePath = cat;
        wci.pcwszMemberFilePath = path;
        wci.pcwszMemberTag = tag;
        wci.pbCalculatedFileHash = hash[i];
        wci.cbCalculatedFileHash = hl[i];
        memset(&wd, 0, sizeof wd);
        wd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wd.pCatalog = &wci;
        st = trust_ask(&wd, org, orgsz, kind);
        if (st == ERROR_SUCCESS) return st;
    }
    /* The file could not be looked up in the catalog (many of these catalogs can neither be gone
     * through nor asked by the hash). What can still be asked is who signed the package the file
     * is in: the catalog's own signature. That, and that the file is in the package's folder, which
     * only Windows writes to, is what "signed" then rests on. */
    {
        WINTRUST_FILE_INFO fi;
        memset(&fi, 0, sizeof fi); fi.cbStruct = sizeof fi;
        fi.pcwszFilePath = cat;
        memset(&wd, 0, sizeof wd);
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;
        return trust_ask(&wd, org, orgsz, kind) == ERROR_SUCCESS ? ERROR_SUCCESS : TRUST_E_NOSIGNATURE;
    }
}

/* SD_SIG_OK: Windows accepts a signature of the file, `org` is who signed and `kind` says whether
 * that is Microsoft (SD_APPK_STORE: it is in a package of somebody else's). SD_SIG_NONE: it has none. SD_SIG_BAD: it has one Windows does not accept.
 * SD_SIG_UNKNOWN: the file could not be read. */
int sd_file_trust(SdTrust* t, const wchar_t* path, char* org, int orgsz, int* kind) {
    WINTRUST_FILE_INFO fi;
    WINTRUST_DATA wd;
    HANDLE f;
    LONG own;
    org[0] = 0;
    *kind = SD_APPK_OTHER;
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return SD_SIG_UNKNOWN;
    memset(&fi, 0, sizeof fi); fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = path;
    fi.hFile = f;
    memset(&wd, 0, sizeof wd);
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    own = trust_ask(&wd, org, orgsz, kind);
    if (own != ERROR_SUCCESS && trust_catalog(t, path, f, org, orgsz, kind) == ERROR_SUCCESS) own = ERROR_SUCCESS;
    if (own != ERROR_SUCCESS) {
        wchar_t root[MAX_PATH];
        char pkg[SD_APP_ORGSZ];
        if (package_of(path, root, MAX_PATH, pkg, sizeof pkg) && trust_package(t, path, f, root, org, orgsz, kind) == ERROR_SUCCESS) {
            own = ERROR_SUCCESS;
            if (*kind == SD_APPK_OTHER) {
                /* somebody else's program, handed out by the Store: the signature is the Store's,
                 * under a number. Who it is from: what the package says, or else the package's name */
                *kind = SD_APPK_STORE;
                if (!org[0] || looks_like_id(org)) package_publisher(root, org, orgsz);
                if (!org[0]) sd_copy(org, orgsz, pkg);
            }
        }
    }
    CloseHandle(f);
    if (own == ERROR_SUCCESS) return SD_SIG_OK;
    org[0] = 0;
    *kind = SD_APPK_OTHER;
    return (own == TRUST_E_NOSIGNATURE || own == TRUST_E_SUBJECT_FORM_UNKNOWN || own == TRUST_E_PROVIDER_UNKNOWN) ? SD_SIG_NONE : SD_SIG_BAD;
}

void sd_trust_close(SdTrust* t) {
    int i;
    for (i = 0; i < 2; i++) if (t->cat[i]) { CryptCATAdminReleaseContext((HCATADMIN)t->cat[i], 0); t->cat[i] = NULL; }
    t->tried = 0;
}

/* The version information of a file, to free(); NULL = it has none. */
static void* ver_read(const wchar_t* path) {
    DWORD dummy = 0, size = GetFileVersionInfoSizeW(path, &dummy);
    void* data;
    if (!size || size > 1024 * 1024) return NULL;
    data = malloc(size);
    if (data && !GetFileVersionInfoW(path, 0, size, data)) { free(data); data = NULL; }
    return data;
}

/* One text of it (FileDescription, CompanyName, ...), at most 120 letters; "" = not there. */
static void ver_text(const void* data, const wchar_t* what, char* out, int outsz) {
    static const wchar_t* const FALLBACK[] = { L"040904B0", L"040904E4", L"041104B0", L"000004B0" };
    struct { WORD lang, cp; }* tr = NULL;
    wchar_t key[80];
    wchar_t* val = NULL;
    UINT n = 0;
    int i;
    out[0] = 0;
    if (VerQueryValueW(data, L"\\VarFileInfo\\Translation", (void**)&tr, &n) && tr && n >= 4) {
        swprintf(key, sizeof key / sizeof key[0], L"\\StringFileInfo\\%04x%04x\\%ls", tr->lang, tr->cp, what);
        if (!VerQueryValueW(data, key, (void**)&val, &n) || !n) val = NULL;
    }
    for (i = 0; !val && i < (int)(sizeof FALLBACK / sizeof FALLBACK[0]); i++) {
        swprintf(key, sizeof key / sizeof key[0], L"\\StringFileInfo\\%ls\\%ls", FALLBACK[i], what);
        if (!VerQueryValueW(data, key, (void**)&val, &n) || !n) val = NULL;
    }
    if (val) {
        char u[512];
        int len = (int)wcsnlen(val, n);
        if (len > 120) len = 120;
        len = WideCharToMultiByte(CP_UTF8, 0, val, len, u, sizeof u - 1, NULL, NULL);
        u[len > 0 ? len : 0] = 0;
        sd_clean_utf8(u, out, outsz);
    }
}

/* What a program calls itself (FileDescription of its version information). Text out of the file:
 * anybody can write anything there, so it is shown beside who signed the file, never instead. */
void sd_file_description(const wchar_t* path, char* out, int outsz) {
    void* data;
    if (outsz <= 0) return;
    out[0] = 0;
    data = ver_read(path);
    if (data) ver_text(data, L"FileDescription", out, outsz);
    free(data);
}

/* All a program says of itself, with " | " between: company, product, description, and the names
 * it was built under. `product` gets the first two alone, "" = it names neither. */
void sd_file_names(const wchar_t* path, char* product, int psz, char* names, int nsz) {
    static const wchar_t* const WHAT[] = { L"CompanyName", L"ProductName", L"FileDescription", L"OriginalFilename", L"InternalName" };
    void* data;
    char one[400];
    int i, n = 0;
    if (psz > 0) product[0] = 0;
    if (nsz > 0) names[0] = 0;
    data = ver_read(path);
    if (!data) return;
    for (i = 0; i < 5; i++) {
        ver_text(data, WHAT[i], one, sizeof one);
        if (one[0] && n < nsz - 1) {
            n += snprintf(names + n, (size_t)(nsz - n), "%s%s", n ? " | " : "", one);
            if (n > nsz - 1) n = nsz - 1;
        }
        if (i == 1) sd_copy(product, psz, names);
    }
    free(data);
}

/* The same organisation: its name and its registration number, both present.
 * A certificate without a registration number (the kind anybody can get with
 * a made-up company name) is nobody's equal. */
int sd_same_signer(const SdSigner* a, const SdSigner* b) {
    return a->org[0] && a->serial[0] && a->country[0]
        && strcmp(a->org, b->org) == 0 && strcmp(a->serial, b->serial) == 0 && strcmp(a->country, b->country) == 0;
}

/* ProductVersion (the binary numbers) and OriginalFilename of a PE file. Both
 * sit in a resource the signature covers. 0 = ok.
 * Not for the path the calling process itself runs from: Windows then reads
 * the running image, not the file that is on the disk now. */
int sd_file_version(const char* path, unsigned v[4], char* orig, int origsz) {
    DWORD dummy = 0, size = GetFileVersionInfoSizeA(path, &dummy);
    void* data;
    VS_FIXEDFILEINFO* ffi = NULL;
    UINT n = 0;
    int rc = -1;
    v[0] = v[1] = v[2] = v[3] = 0;
    if (orig && origsz > 0) orig[0] = 0;
    if (!size || size > 1024 * 1024) return -1;
    data = malloc(size);
    if (!data) return -1;
    if (GetFileVersionInfoA(path, 0, size, data) && VerQueryValueA(data, "\\", (void**)&ffi, &n) && ffi && n >= sizeof *ffi
        && ffi->dwSignature == 0xFEEF04BD) {
        struct { WORD lang, cp; }* tr = NULL;
        v[0] = HIWORD(ffi->dwProductVersionMS); v[1] = LOWORD(ffi->dwProductVersionMS);
        v[2] = HIWORD(ffi->dwProductVersionLS); v[3] = LOWORD(ffi->dwProductVersionLS);
        rc = 0;
        if (orig && VerQueryValueA(data, "\\VarFileInfo\\Translation", (void**)&tr, &n) && tr && n >= 4) {
            char key[80];
            char* val = NULL;
            snprintf(key, sizeof key, "\\StringFileInfo\\%04x%04x\\OriginalFilename", tr->lang, tr->cp);
            if (VerQueryValueA(data, key, (void**)&val, &n) && val) sd_copy(orig, origsz, val);
        }
    }
    free(data);
    return rc;
}

/* "1.0.2" / "2026.12.26.1": one to four numbers with dots between, nothing else. */
int sd_version_parse(const char* s, unsigned v[4]) {
    int i = 0;
    v[0] = v[1] = v[2] = v[3] = 0;
    if (!s || !*s) return 0;
    for (;;) {
        unsigned long n = 0;
        int digits = 0;
        while (*s >= '0' && *s <= '9') { n = n * 10 + (unsigned long)(*s - '0'); s++; if (++digits > 5 || n > 65535) return 0; }
        if (!digits) return 0;
        v[i++] = (unsigned)n;
        if (*s == 0) return 1;
        if (*s != '.' || i == 4) return 0;
        s++;
    }
}

int sd_version_cmp(const unsigned a[4], const unsigned b[4]) {
    int i;
    for (i = 0; i < 4; i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
