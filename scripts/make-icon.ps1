# Makes src\sheepdog.ico.
#
# The picture is drawn with the same calculation as sd_trayicon_make() in src\trayicon.c (a 12-point shield, a check mark,
# 4x4 supersampling, the color #009B9A). This way the tray icon for the "protected" state ("守られています")
# and the icon of the exe look the same.
#
#   .\scripts\make-icon.ps1                 # writes src\sheepdog.ico again
#   .\scripts\make-icon.ps1 -Check          # checks that the current .ico is the same as the generated one
#   .\scripts\make-icon.ps1 -PreviewDir d   # also writes a PNG for each size to d (to look at)
#
# When you change the coordinates or colors in trayicon.c, change the same place in this script and run it again.
# Works in both Windows PowerShell 5.1 and PowerShell 7.

[CmdletBinding()]
param(
    [string]$OutFile,
    [switch]$Check,
    [string]$PreviewDir
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutFile) { $OutFile = Join-Path $Root 'src\sheepdog.ico' }

# 16-64 go in as 32-bit BMP, 256 as PNG (the usual form of a Windows .ico)
$Sizes = 16, 20, 24, 32, 40, 48, 64, 256

Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;

public static class SheepdogIcon
{
    // the same as SHIELD[12][2] in src\trayicon.c (design coordinates, 32x32)
    static readonly float[,] SHIELD = {
        {16.0f, 2.5f}, {27.0f, 6.5f}, {27.0f, 14.7f}, {26.18f, 19.51f}, {23.9f, 23.53f},
        {20.42f, 26.82f}, {16.0f, 29.5f}, {11.58f, 26.82f}, {8.1f, 23.53f}, {5.82f, 19.51f},
        {5.0f, 14.7f}, {5.0f, 6.5f}
    };

    static bool InShield(float x, float y)
    {
        bool c = false;
        for (int i = 0, j = 11; i < 12; j = i++) {
            float xi = SHIELD[i, 0], yi = SHIELD[i, 1], xj = SHIELD[j, 0], yj = SHIELD[j, 1];
            if (((yi > y) != (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi) + xi)) c = !c;
        }
        return c;
    }

    static float SegD2(float px, float py, float ax, float ay, float bx, float by)
    {
        float dx = bx - ax, dy = by - ay;
        float len2 = dx * dx + dy * dy;
        float t = len2 > 0 ? ((px - ax) * dx + (py - ay) * dy) / len2 : 0;
        if (t < 0) t = 0;
        if (t > 1) t = 1;
        float cx = ax + t * dx - px, cy = ay + t * dy - py;
        return cx * cx + cy * cy;
    }

    // the check mark (in_glyph of trayicon.c, the side where warn = 0)
    static bool InGlyph(float x, float y)
    {
        const float r2 = 1.3f * 1.3f;
        return SegD2(x, y, 10.5f, 15.5f, 14.5f, 19.5f) < r2 || SegD2(x, y, 14.5f, 19.5f, 21.5f, 11.5f) < r2;
    }

    // top to bottom, 4 bytes a pixel (B, G, R, A); the alpha is not multiplied in
    public static byte[] Render(int size)
    {
        const int SS = 4;
        const uint fr = 0x00, fg = 0x9B, fb = 0x9A;   // #009B9A
        byte[] px = new byte[size * size * 4];
        for (int y = 0; y < size; y++) {
            for (int x = 0; x < size; x++) {
                uint cover = 0, white = 0;
                for (int sy = 0; sy < SS; sy++) {
                    for (int sx = 0; sx < SS; sx++) {
                        float u = (x + (sx + 0.5f) / SS) * 32.0f / size;
                        float v = (y + (sy + 0.5f) / SS) * 32.0f / size;
                        if (!InShield(u, v)) continue;
                        cover++;
                        if (InGlyph(u, v)) white++;
                    }
                }
                if (cover == 0) continue;
                int o = (y * size + x) * 4;
                px[o + 0] = (byte)((white * 255 + (cover - white) * fb) / cover);
                px[o + 1] = (byte)((white * 255 + (cover - white) * fg) / cover);
                px[o + 2] = (byte)((white * 255 + (cover - white) * fr) / cover);
                px[o + 3] = (byte)(cover * 255 / (SS * SS));
            }
        }
        return px;
    }

    // the BMP inside an .ico: BITMAPINFOHEADER (twice the height), BGRA from the bottom up, a 1-bit AND mask
    static byte[] BmpEntry(int size, byte[] px)
    {
        int maskStride = ((size + 31) / 32) * 4;
        MemoryStream ms = new MemoryStream();
        BinaryWriter w = new BinaryWriter(ms);
        w.Write(40); w.Write(size); w.Write(size * 2);
        w.Write((short)1); w.Write((short)32);
        w.Write(0); w.Write(size * size * 4 + maskStride * size);
        w.Write(0); w.Write(0); w.Write(0); w.Write(0);
        for (int y = size - 1; y >= 0; y--) w.Write(px, y * size * 4, size * 4);
        for (int y = size - 1; y >= 0; y--) {
            byte[] row = new byte[maskStride];
            for (int x = 0; x < size; x++)
                if (px[(y * size + x) * 4 + 3] == 0) row[x / 8] |= (byte)(0x80 >> (x % 8));
            w.Write(row);
        }
        w.Flush();
        return ms.ToArray();
    }

    static readonly uint[] CRC = MakeCrc();
    static uint[] MakeCrc()
    {
        uint[] t = new uint[256];
        for (uint n = 0; n < 256; n++) {
            uint c = n;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[n] = c;
        }
        return t;
    }

    static void Chunk(Stream s, string type, byte[] data)
    {
        byte[] head = new byte[8];
        head[0] = (byte)(data.Length >> 24); head[1] = (byte)(data.Length >> 16);
        head[2] = (byte)(data.Length >> 8);  head[3] = (byte)data.Length;
        for (int i = 0; i < 4; i++) head[4 + i] = (byte)type[i];
        uint c = 0xFFFFFFFFu;
        for (int i = 4; i < 8; i++) c = CRC[(c ^ head[i]) & 0xFF] ^ (c >> 8);
        for (int i = 0; i < data.Length; i++) c = CRC[(c ^ data[i]) & 0xFF] ^ (c >> 8);
        c ^= 0xFFFFFFFFu;
        s.Write(head, 0, 8);
        s.Write(data, 0, data.Length);
        s.Write(new byte[] { (byte)(c >> 24), (byte)(c >> 16), (byte)(c >> 8), (byte)c }, 0, 4);
    }

    // a PNG of 8-bit RGBA (no filter); Pack() below does the compression
    public static byte[] Png(int size, byte[] px)
    {
        byte[] raw = new byte[(size * 4 + 1) * size];
        for (int y = 0; y < size; y++) {
            int o = y * (size * 4 + 1);
            raw[o] = 0;   // no filter
            for (int x = 0; x < size; x++) {
                int s = (y * size + x) * 4, d = o + 1 + x * 4;
                raw[d] = px[s + 2]; raw[d + 1] = px[s + 1]; raw[d + 2] = px[s]; raw[d + 3] = px[s + 3];
            }
        }
        MemoryStream z = new MemoryStream();
        z.WriteByte(0x78); z.WriteByte(0x01);
        byte[] packed = Pack(raw, size * 4 + 1);
        z.Write(packed, 0, packed.Length);
        uint a = 1, b = 0;
        for (int i = 0; i < raw.Length; i++) { a = (a + raw[i]) % 65521; b = (b + a) % 65521; }
        uint adler = (b << 16) | a;
        z.Write(new byte[] { (byte)(adler >> 24), (byte)(adler >> 16), (byte)(adler >> 8), (byte)adler }, 0, 4);

        MemoryStream ms = new MemoryStream();
        ms.Write(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, 0, 8);
        byte[] ihdr = new byte[13];
        ihdr[0] = (byte)(size >> 24); ihdr[1] = (byte)(size >> 16); ihdr[2] = (byte)(size >> 8); ihdr[3] = (byte)size;
        Array.Copy(ihdr, 0, ihdr, 4, 4);
        ihdr[8] = 8; ihdr[9] = 6;   // 8bit, RGBA
        Chunk(ms, "IHDR", ihdr);
        Chunk(ms, "IDAT", z.ToArray());
        Chunk(ms, "IEND", new byte[0]);
        return ms.ToArray();
    }

    // Deflate with fixed Huffman codes (one block). Matches are looked for at three distances only: the row
    // above (stride), the pixel to the left (4) and the byte before (1). Most of the picture is transparent or of
    // one colour, so that makes it small enough. It is written here because the output of .NET's DeflateStream
    // differs between versions, and -Check could not compare it.
    static byte[] Pack(byte[] raw, int stride)
    {
        int[] dists = { stride, 4, 1 };
        BitSink o = new BitSink();
        o.Bits(1, 1);      // BFINAL
        o.Bits(1, 2);      // BTYPE = 01 (fixed Huffman)
        int i = 0;
        while (i < raw.Length) {
            int best = 0, bestDist = 0;
            for (int k = 0; k < dists.Length; k++) {
                int d = dists[k], len = 0;
                if (i < d) continue;
                while (len < 258 && i + len < raw.Length && raw[i + len] == raw[i + len - d]) len++;
                if (len > best) { best = len; bestDist = d; }
            }
            if (best >= 3) { o.Match(best, bestDist); i += best; }
            else { o.Symbol(raw[i]); i++; }
        }
        o.Symbol(256);
        return o.ToArray();
    }

    sealed class BitSink
    {
        readonly MemoryStream ms = new MemoryStream();
        uint acc; int n;
        public void Bits(uint v, int count)   // from the lowest bit
        {
            acc |= v << n; n += count;
            while (n >= 8) { ms.WriteByte((byte)acc); acc >>= 8; n -= 8; }
        }
        void Huff(uint code, int len)         // a Huffman code goes from the highest bit
        {
            uint r = 0;
            for (int k = 0; k < len; k++) r |= ((code >> k) & 1u) << (len - 1 - k);
            Bits(r, len);
        }
        public void Symbol(int s)
        {
            if (s < 144)      Huff((uint)(0x30 + s), 8);
            else if (s < 256) Huff((uint)(0x190 + s - 144), 9);
            else if (s < 280) Huff((uint)(s - 256), 7);
            else              Huff((uint)(0xC0 + s - 280), 8);
        }
        static readonly int[] LBASE = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
        static readonly int[] LEXTRA = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
        static readonly int[] DBASE = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
        static readonly int[] DEXTRA = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
        public void Match(int len, int dist)
        {
            int k = 28;
            while (LBASE[k] > len) k--;
            Symbol(257 + k);
            if (LEXTRA[k] > 0) Bits((uint)(len - LBASE[k]), LEXTRA[k]);
            int d = 29;
            while (DBASE[d] > dist) d--;
            Huff((uint)d, 5);                  // a distance code has a fixed length of 5 bits
            if (DEXTRA[d] > 0) Bits((uint)(dist - DBASE[d]), DEXTRA[d]);
        }
        public byte[] ToArray()
        {
            if (n > 0) { ms.WriteByte((byte)acc); acc = 0; n = 0; }
            return ms.ToArray();
        }
    }

    public static byte[] Ico(int[] sizes)
    {
        byte[][] img = new byte[sizes.Length][];
        for (int i = 0; i < sizes.Length; i++) {
            byte[] px = Render(sizes[i]);
            img[i] = sizes[i] >= 256 ? Png(sizes[i], px) : BmpEntry(sizes[i], px);
        }
        MemoryStream ms = new MemoryStream();
        BinaryWriter w = new BinaryWriter(ms);
        w.Write((short)0); w.Write((short)1); w.Write((short)sizes.Length);
        int offset = 6 + 16 * sizes.Length;
        for (int i = 0; i < sizes.Length; i++) {
            w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
            w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
            w.Write((byte)0); w.Write((byte)0);
            w.Write((short)1); w.Write((short)32);
            w.Write(img[i].Length); w.Write(offset);
            offset += img[i].Length;
        }
        for (int i = 0; i < sizes.Length; i++) w.Write(img[i]);
        w.Flush();
        return ms.ToArray();
    }
}
'@

$bytes = [SheepdogIcon]::Ico([int[]]$Sizes)

if ($PreviewDir) {
    New-Item -ItemType Directory -Force -Path $PreviewDir | Out-Null
    foreach ($s in $Sizes) {
        $png = [SheepdogIcon]::Png($s, [SheepdogIcon]::Render($s))
        [IO.File]::WriteAllBytes((Join-Path $PreviewDir ("sheepdog-{0}.png" -f $s)), $png)
    }
    Write-Host "見本の PNG を $PreviewDir に書きました。"
}

if ($Check) {
    if (-not (Test-Path -LiteralPath $OutFile)) { Write-Host "ありません: $OutFile" -ForegroundColor Red; exit 1 }
    $have = [IO.File]::ReadAllBytes($OutFile)
    if ($have.Length -eq $bytes.Length -and [Convert]::ToBase64String($have) -eq [Convert]::ToBase64String($bytes)) {
        Write-Host "同じです: $OutFile ($($have.Length) バイト)"
        exit 0
    }
    Write-Host "生成結果と違います: $OutFile (make-icon.ps1 を流し直してください)" -ForegroundColor Red
    exit 1
}

[IO.File]::WriteAllBytes($OutFile, $bytes)
Write-Host ("書きました: {0} ({1} バイト、大きさ {2})" -f $OutFile, $bytes.Length, ($Sizes -join ', '))
