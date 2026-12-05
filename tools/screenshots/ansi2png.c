// ansi2png FRAME OUT.png COLS ROWS FONT.ttf TITLE
//
// Renders one terminal frame, text plus the SGR codes bxtop uses, to a PNG that
// looks like a terminal window. Used by shoot.sh for the README screenshots.
// Block elements (the bars) are drawn as rectangles; bold is faked by
// double-striking, since the repo ships only the regular weight of the font.
#define STB_TRUETYPE_IMPLEMENTATION
#include "stb_truetype.h"
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "stb_image_write.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { unsigned char r, g, b; } Rgb;
typedef struct { unsigned cp; Rgb fg; int bold, inverse; } Cell;

static const Rgb BG = {0x1d, 0x1f, 0x27}, FG = {0xd5, 0xd9, 0xe0};
static const Rgb RED = {0xe0, 0x6c, 0x75}, YELLOW = {0xe5, 0xc0, 0x7b}, CYAN = {0x56, 0xb6, 0xc2};
static const Rgb CHROME = {0x2a, 0x2d, 0x37};

static int W, H;
static unsigned char *img;

static void put(int x, int y, Rgb c, float a) {
    if (x < 0 || y < 0 || x >= W || y >= H || a <= 0) return;
    if (a > 1) a = 1;
    unsigned char *p = img + 3 * (y * W + x);
    p[0] = p[0] + (c.r - p[0]) * a; p[1] = p[1] + (c.g - p[1]) * a; p[2] = p[2] + (c.b - p[2]) * a;
}
static void rect(int x0, int y0, int w, int h, Rgb c) {
    for (int y = y0; y < y0 + h; y++) for (int x = x0; x < x0 + w; x++) put(x, y, c, 1);
}
static void disc(float cx, float cy, float r, Rgb c) {
    for (int y = cy - r - 1; y <= cy + r + 1; y++) for (int x = cx - r - 1; x <= cx + r + 1; x++) {
        float d = sqrtf((x + .5f - cx) * (x + .5f - cx) + (y + .5f - cy) * (y + .5f - cy));
        put(x, y, c, r + .5f - d);
    }
}
static Rgb mix(Rgb a, Rgb b, float t) {
    Rgb r = {a.r + (b.r - a.r) * t, a.g + (b.g - a.g) * t, a.b + (b.b - a.b) * t};
    return r;
}

static stbtt_fontinfo font;
static float scale;
static int ascent, cw, ch;

static void glyph(unsigned cp, int x, int y, Rgb c, int bold) {
    if (cp >= 0x2588 && cp <= 0x258f) { // full and left-eighth blocks
        int eighths = 8 - (cp - 0x2588);
        rect(x, y, cw * eighths / 8, ch, c);
        return;
    }
    if (cp == ' ') return;
    if (!stbtt_FindGlyphIndex(&font, cp)) cp = '?';
    int w, h, xo, yo;
    unsigned char *bm = stbtt_GetCodepointBitmap(&font, scale, scale, cp, &w, &h, &xo, &yo);
    for (int pass = 0; pass <= bold; pass++)
        for (int j = 0; j < h; j++) for (int i = 0; i < w; i++)
            put(x + xo + i + pass, y + ascent + yo + j, c, bm[j * w + i] / 255.f);
    stbtt_FreeBitmap(bm, 0);
}

static unsigned utf8(const unsigned char **s) {
    const unsigned char *p = *s;
    unsigned c = *p++;
    int n = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : 0;
    if (n) c &= 0x3f >> n;
    while (n-- && (*p & 0xc0) == 0x80) c = c << 6 | (*p++ & 0x3f);
    *s = p;
    return c;
}

int main(int argc, char **argv) {
    if (argc < 7) return fprintf(stderr, "usage: ansi2png FRAME OUT.png COLS ROWS FONT.ttf TITLE\n"), 2;
    int cols = atoi(argv[3]), rows = atoi(argv[4]);
    FILE *f = fopen(argv[1], "rb");
    static unsigned char text[1 << 20];
    size_t n = fread(text, 1, sizeof text - 1, f); text[n] = 0; fclose(f);
    f = fopen(argv[5], "rb");
    static unsigned char ttf[1 << 22];
    fread(ttf, 1, sizeof ttf, f); fclose(f);
    stbtt_InitFont(&font, ttf, 0);

    scale = stbtt_ScaleForPixelHeight(&font, 30);
    int a, d, gap, adv, lsb;
    stbtt_GetFontVMetrics(&font, &a, &d, &gap);
    stbtt_GetCodepointHMetrics(&font, 'M', &adv, &lsb);
    ascent = a * scale + 3;
    cw = adv * scale + .5f;
    ch = (a - d) * scale * 1.18f + .5f;

    // parse the frame into cells
    Cell *grid = calloc(cols * rows, sizeof *grid);
    for (int i = 0; i < cols * rows; i++) grid[i].cp = ' ', grid[i].fg = FG;
    Rgb fg = FG; int bold = 0, dim = 0, inverse = 0, r = 0, c = 0;
    for (const unsigned char *p = text; *p;) {
        if (*p == 0x1b && p[1] == '[') {
            p += 2;
            int params[8] = {0}, np = 0; char priv = 0;
            if (*p == '?') priv = *p++;
            while ((*p >= '0' && *p <= '9') || *p == ';') {
                if (*p == ';') np++; else params[np] = params[np] * 10 + *p - '0';
                p++;
            }
            char cmd = *p++;
            if (cmd == 'm' && !priv) for (int i = 0; i <= np; i++) switch (params[i]) {
                case 0: fg = FG; bold = dim = inverse = 0; break;
                case 1: bold = 1; break;
                case 2: dim = 1; break;
                case 22: bold = dim = 0; break;
                case 7: inverse = 1; break;
                case 27: inverse = 0; break;
                case 31: fg = RED; break;
                case 33: fg = YELLOW; break;
                case 36: fg = CYAN; break;
                case 39: fg = FG; break;
            }
            else if (cmd == 'H') r = c = 0;
            continue;
        }
        if (*p == '\r') { c = 0; p++; continue; }
        if (*p == '\n') { r++; p++; continue; }
        unsigned cp = utf8(&p);
        if (cp < 0x20) continue;
        if (r < rows && c < cols) {
            Cell *cell = &grid[r * cols + c];
            cell->cp = cp; cell->fg = dim ? mix(fg, BG, .5f) : fg; cell->bold = bold; cell->inverse = inverse;
        }
        c++;
    }

    int pad = 28, bar = 52;
    W = cols * cw + 2 * pad; H = rows * ch + 2 * pad + bar;
    img = malloc(W * H * 3);
    for (int i = 0; i < W * H; i++) memcpy(img + 3 * i, &BG, 3);
    rect(0, 0, W, bar, CHROME);
    Rgb dots[3] = {{0xff, 0x5f, 0x57}, {0xfe, 0xbc, 0x2e}, {0x28, 0xc8, 0x40}};
    for (int i = 0; i < 3; i++) disc(28 + i * 34, bar / 2.f, 10, dots[i]);
    // title, centred
    const unsigned char *t = (const unsigned char *)argv[6];
    int tl = 0; for (const unsigned char *q = t; *q;) utf8(&q), tl++;
    int tx = (W - tl * cw) / 2;
    for (const unsigned char *q = t; *q; tx += cw) glyph(utf8(&q), tx, (bar - ch) / 2, mix(FG, CHROME, .35f), 0);

    for (int y = 0; y < rows; y++) for (int x = 0; x < cols; x++) {
        Cell *cell = &grid[y * cols + x];
        int px = pad + x * cw, py = bar + pad + y * ch;
        Rgb col = cell->fg;
        if (cell->inverse) { rect(px, py, cw, ch, mix(BG, FG, .18f)); }
        glyph(cell->cp, px, py, col, cell->bold);
    }
    // RGBA, with the window's corners rounded off (transparent)
    unsigned char *out = malloc(W * H * 4);
    for (int i = 0; i < W * H; i++) memcpy(out + 4 * i, img + 3 * i, 3), out[4 * i + 3] = 255;
    int rad = 14;
    for (int y = 0; y < rad; y++) for (int x = 0; x < rad; x++) {
        float dx = rad - x - .5f, dy = rad - y - .5f, cover = rad + .5f - sqrtf(dx * dx + dy * dy);
        unsigned char al = cover >= 1 ? 255 : cover <= 0 ? 0 : cover * 255;
        int xs[2] = {x, W - 1 - x}, ys[2] = {y, H - 1 - y};
        for (int i = 0; i < 2; i++) for (int j = 0; j < 2; j++) out[4 * (ys[j] * W + xs[i]) + 3] = al;
    }
    return !stbi_write_png(argv[2], W, H, 4, out, W * 4);
}
