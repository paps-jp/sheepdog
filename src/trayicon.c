/* trayicon.c - the shield by the clock, drawn at run time: as an icon, and as a small picture
 * for a menu.
 *
 * Nothing here touches the driver, the network, the service or a file. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

/* Drawn at run time (no .ico resource): a shield with a check or a "!".
 * The glyph differs as well as the colour, so the state does not rely on
 * colour alone. Coordinates are in a 32x32 design space. */
static const float SHIELD[12][2] = {
    {16.0f, 2.5f}, {27.0f, 6.5f}, {27.0f, 14.7f}, {26.18f, 19.51f}, {23.9f, 23.53f},
    {20.42f, 26.82f}, {16.0f, 29.5f}, {11.58f, 26.82f}, {8.1f, 23.53f}, {5.82f, 19.51f},
    {5.0f, 14.7f}, {5.0f, 6.5f}
};

static int in_shield(float x, float y) {
    int i, j, c = 0;
    for (i = 0, j = 11; i < 12; j = i++) {
        float xi = SHIELD[i][0], yi = SHIELD[i][1], xj = SHIELD[j][0], yj = SHIELD[j][1];
        if (((yi > y) != (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi) + xi)) c = !c;
    }
    return c;
}

/* squared distance from (px,py) to segment a-b */
static float seg_d2(float px, float py, float ax, float ay, float bx, float by) {
    float dx = bx - ax, dy = by - ay, t, cx, cy;
    float len2 = dx * dx + dy * dy;
    t = len2 > 0 ? ((px - ax) * dx + (py - ay) * dy) / len2 : 0;
    if (t < 0) t = 0;
    if (t > 1) t = 1;
    cx = ax + t * dx - px; cy = ay + t * dy - py;
    return cx * cx + cy * cy;
}

static int in_glyph(float x, float y, int warn) {
    const float r2 = 1.3f * 1.3f;   /* half stroke width, squared */
    if (warn)
        return seg_d2(x, y, 16, 9, 16, 17) < r2 || seg_d2(x, y, 16, 21.6f, 16, 21.6f) < 1.5f * 1.5f;
    return seg_d2(x, y, 10.5f, 15.5f, 14.5f, 19.5f) < r2 || seg_d2(x, y, 14.5f, 19.5f, 21.5f, 11.5f) < r2;
}

/* size x size pixels, top row first, as 0xAARRGGBB. premul = 1: the colours already times the
 * alpha, which is what a menu wants of a picture. */
static void shield_pixels(DWORD* px, int size, int warn, int premul) {
    const int SS = 4;   /* 4x4 supersampling */
    const unsigned fr = warn ? 0xD9 : 0x00, fg = warn ? 0x3A : 0x9B, fb = warn ? 0x48 : 0x9A;
    int x, y, sx, sy;
    for (y = 0; y < size; y++) {
        for (x = 0; x < size; x++) {
            unsigned cover = 0, white = 0, a, r, g, b;
            for (sy = 0; sy < SS; sy++) {
                for (sx = 0; sx < SS; sx++) {
                    float u = (x + (sx + 0.5f) / SS) * 32.0f / size;
                    float v = (y + (sy + 0.5f) / SS) * 32.0f / size;
                    if (!in_shield(u, v)) continue;
                    cover++;
                    if (in_glyph(u, v, warn)) white++;
                }
            }
            if (!cover) { px[y * size + x] = 0; continue; }
            a = cover * 255 / (SS * SS);
            r = (white * 255 + (cover - white) * fr) / cover;
            g = (white * 255 + (cover - white) * fg) / cover;
            b = (white * 255 + (cover - white) * fb) / cover;
            if (premul) { r = r * a / 255; g = g * a / 255; b = b * a / 255; }
            px[y * size + x] = (a << 24) | (r << 16) | (g << 8) | b;
        }
    }
}

HICON sd_trayicon_make(int size, int warn) {
    BITMAPV5HEADER bi;
    ICONINFO ii;
    HBITMAP color, mask;
    DWORD* px = NULL;
    BYTE* maskbits;
    HICON icon;
    HDC dc;

    memset(&bi, 0, sizeof bi);
    bi.bV5Size = sizeof bi;
    bi.bV5Width = size;
    bi.bV5Height = -size;              /* top-down */
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000; bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask = 0x000000FF; bi.bV5AlphaMask = 0xFF000000;

    dc = GetDC(NULL);
    color = CreateDIBSection(dc, (BITMAPINFO*)&bi, DIB_RGB_COLORS, (void**)&px, NULL, 0);
    ReleaseDC(NULL, dc);
    if (!color || !px) return LoadIconW(NULL, MAKEINTRESOURCEW(32518));  /* IDI_SHIELD */

    shield_pixels(px, size, warn, 0);

    maskbits = (BYTE*)calloc((size_t)((size + 15) / 16 * 2) * size, 1);
    mask = CreateBitmap(size, size, 1, 1, maskbits);
    free(maskbits);

    memset(&ii, 0, sizeof ii);
    ii.fIcon = TRUE;
    ii.hbmMask = mask;
    ii.hbmColor = color;
    icon = CreateIconIndirect(&ii);
    DeleteObject(color);
    DeleteObject(mask);
    return icon ? icon : LoadIconW(NULL, MAKEINTRESOURCEW(32518));
}

/* The same shield as a picture for a menu item (to DeleteObject), or NULL. */
HBITMAP sd_trayicon_bitmap(int size, int warn) {
    BITMAPINFO bi;
    HBITMAP bmp;
    DWORD* px = NULL;
    HDC dc;
    if (size < 8 || size > 256) return NULL;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = size;
    bi.bmiHeader.biHeight = -size;      /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    dc = GetDC(NULL);
    bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void**)&px, NULL, 0);
    ReleaseDC(NULL, dc);
    if (!bmp || !px) { if (bmp) DeleteObject(bmp); return NULL; }
    shield_pixels(px, size, warn, 1);
    return bmp;
}
