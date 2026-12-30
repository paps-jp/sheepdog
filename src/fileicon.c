/* fileicon.c - the picture Windows shows for a file, as the bytes of an .ico the page can show.
 *
 * Used by the tray's page (localui.c) for the programs it lists, so that a person recognises
 * them the way they look in the Start menu. It runs as the signed-in person, like Explorer.
 *
 * The file's own picture is taken only from a disk of this PC (a file on the network or on a
 * drive that is gone could keep the page's one thread waiting); for anything else, and for a
 * file without a picture of its own, the picture Windows has for that kind of file is used -
 * asked by the name alone, the file is not opened for it. Windows does the reading of the file
 * (SHDefExtractIcon, the same call Explorer's own handler for programs ends in): nothing of
 * the file is parsed here. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include "sheepdog.h"
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

#define FI_SIZE 32

/* 1 = the file is on a disk that is part of this PC */
static int on_local_disk(const wchar_t* path) {
    wchar_t root[4];
    UINT type;
    if (!((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) || path[1] != L':' || path[2] != L'\\') return 0;
    root[0] = path[0]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
    type = GetDriveTypeW(root);
    return type == DRIVE_FIXED || type == DRIVE_RAMDISK;
}

/* the pixels of an icon as an .ico file (one picture, 32 bits with transparency); NULL = not this one */
static unsigned char* icon_to_ico(HICON hi, int* len) {
    ICONINFO ii;
    BITMAP bm;
    BITMAPINFO bi;
    HDC dc;
    unsigned char *out = NULL, *px, *mask = NULL;
    int w, h, i, total, has_alpha = 0, mask_row;
    if (!GetIconInfo(hi, &ii)) return NULL;
    if (!ii.hbmColor || !GetObjectW(ii.hbmColor, sizeof bm, &bm) || bm.bmWidth != bm.bmHeight || bm.bmWidth < 16 || bm.bmWidth > 64) goto done;
    w = bm.bmWidth; h = bm.bmHeight;
    mask_row = ((w + 31) / 32) * 4;
    total = 6 + 16 + 40 + w * h * 4 + mask_row * h;
    out = (unsigned char*)calloc(1, (size_t)total);
    mask = (unsigned char*)malloc((size_t)w * h * 4);
    if (!out || !mask) { free(out); out = NULL; goto done; }
    px = out + 6 + 16 + 40;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = h;              /* bottom-up, as an .ico wants it */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    dc = GetDC(NULL);
    if (!dc || GetDIBits(dc, ii.hbmColor, 0, (UINT)h, px, &bi, DIB_RGB_COLORS) != h) { if (dc) ReleaseDC(NULL, dc); free(out); out = NULL; goto done; }
    for (i = 0; i < w * h; i++) if (px[i * 4 + 3]) { has_alpha = 1; break; }
    if (!has_alpha) {
        /* an old picture without transparency of its own: what its mask leaves out is see-through */
        bi.bmiHeader.biHeight = h;
        if (ii.hbmMask && GetDIBits(dc, ii.hbmMask, 0, (UINT)h, mask, &bi, DIB_RGB_COLORS) == h)
            for (i = 0; i < w * h; i++) px[i * 4 + 3] = mask[i * 4] ? 0 : 255;
        else
            for (i = 0; i < w * h; i++) px[i * 4 + 3] = 255;
    }
    ReleaseDC(NULL, dc);
    /* ICONDIR, ICONDIRENTRY, BITMAPINFOHEADER (the height counts the mask too); the mask stays zero */
    out[2] = 1; out[4] = 1;
    out[6] = (unsigned char)w; out[7] = (unsigned char)h;
    out[10] = 1; out[12] = 32;
    i = total - 22;
    out[14] = (unsigned char)i; out[15] = (unsigned char)(i >> 8); out[16] = (unsigned char)(i >> 16);
    out[18] = 22;
    out[22] = 40;
    out[26] = (unsigned char)w;
    i = h * 2;
    out[30] = (unsigned char)i;
    out[34] = 1; out[36] = 32;
    *len = total;
done:
    free(mask);
    if (ii.hbmColor) DeleteObject(ii.hbmColor);
    if (ii.hbmMask) DeleteObject(ii.hbmMask);
    return out;
}

/* The picture of the file at `path` (UTF-8) as an .ico, to free(); *len gets its size.
 * NULL = there is none to show. */
unsigned char* sd_file_icon(const char* path, int* len) {
    wchar_t w[SD_APP_PATHSZ + 8];
    HICON hi = NULL;
    SHFILEINFOW sfi;
    unsigned char* out = NULL;
    HRESULT co;
    *len = 0;
    if (!path || !path[0] || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, w, SD_APP_PATHSZ + 8)) return NULL;
    co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (on_local_disk(w) && GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES
        && SHDefExtractIconW(w, 0, 0, &hi, NULL, FI_SIZE) == S_OK && hi) {
        out = icon_to_ico(hi, len);
        DestroyIcon(hi);
    }
    if (!out) {
        /* the picture for this kind of file, by its name alone */
        const wchar_t* name = wcsrchr(w, L'\\');
        memset(&sfi, 0, sizeof sfi);
        if (SHGetFileInfoW(name ? name + 1 : w, FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi, SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES) && sfi.hIcon) {
            out = icon_to_ico(sfi.hIcon, len);
            DestroyIcon(sfi.hIcon);
        }
    }
    if (SUCCEEDED(co)) CoUninitialize();
    return out;
}
