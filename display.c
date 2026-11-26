#include "display.h"

#include <stddef.h>

#include "console.h"
#include "framebuffer.h"
#include "kprintf.h"
#include "thread.h"
#include "timer.h"

/* How long the guest keeps the screen still, so that the host can take the
   screendump and compare it with the checksum printed below. */
#define DISPLAY_HOLD_TICKS 8u

static void draw_colour_bar(uint64_t x, uint64_t y, uint64_t width,
                            uint64_t height)
{
    static const uint32_t colours[8][3] = {
        { 0x00, 0x00, 0x00 }, { 0xAA, 0x00, 0x00 }, { 0x00, 0xAA, 0x00 },
        { 0xAA, 0x55, 0x00 }, { 0x00, 0x00, 0xAA }, { 0xAA, 0x00, 0xAA },
        { 0x00, 0xAA, 0xAA }, { 0xAA, 0xAA, 0xAA },
    };
    uint64_t step = width / 8u;

    for (unsigned index = 0; index < 8u; index++) {
        framebuffer_fill_rect(x + step * index, y, step, height,
                              framebuffer_pack(colours[index][0],
                                               colours[index][1],
                                               colours[index][2]));
    }
}

static void draw_checkerboard(uint64_t x, uint64_t y, uint64_t width,
                              uint64_t height, uint64_t cell)
{
    uint32_t dark = framebuffer_pack(0x18, 0x1C, 0x28);
    uint32_t light = framebuffer_pack(0x3A, 0x44, 0x60);

    for (uint64_t row = 0; row < height; row += cell) {
        for (uint64_t column = 0; column < width; column += cell) {
            uint32_t color = (((row / cell) + (column / cell)) & 1u) ? light
                                                                      : dark;

            framebuffer_fill_rect(x + column, y + row, cell, cell, color);
        }
    }
}

static void draw_text_line(uint64_t x, uint64_t y, const char *text,
                           uint32_t scale, uint32_t foreground,
                           uint32_t background)
{
    console_draw_text(x, y, text, scale, foreground, background);
}

int display_test(void)
{
    if (!framebuffer_ready() || !console_ready()) {
        kprintf("display: no framebuffer\n");
        return 0;
    }

    const struct framebuffer_info *info = framebuffer_info();
    uint64_t width = info->width;
    uint64_t height = info->height;
    uint32_t ink = framebuffer_pack(0xE8, 0xEC, 0xF4);
    uint32_t paper = framebuffer_pack(0x08, 0x0A, 0x12);
    uint32_t accent = framebuffer_pack(0x20, 0x80, 0xC0);
    uint32_t warm = framebuffer_pack(0xF0, 0xA0, 0x30);

    framebuffer_clear(paper);

    /* Header band with the kernel name. */
    framebuffer_fill_rect(0, 0, width, 96, accent);
    draw_text_line(32, 16, "KESTREL", 6, ink, accent);
    draw_text_line(420, 32, "M9 DISPLAY", 4, ink, accent);

    /* Geometry and milestone, in the middle of the screen. */
    draw_text_line(32, 140, "FRAMEBUFFER GOP", 3, warm, paper);
    draw_text_line(32, 176, "CONSOLE TEXT GRID", 3, warm, paper);
    draw_text_line(32, 212, "USB HID - NEXT MILESTONE", 3, warm, paper);

    draw_colour_bar(32, 256, width - 64u, 56u);
    draw_checkerboard(32, 336, width - 64u, 144u, 20u);

    draw_text_line(32, 492u, "KESTREL M9 - FRAMEBUFFER AND CONSOLE", 2, ink,
                   paper);
    draw_text_line(32, 516u, "CHECKSUM BELOW DESCRIBES THESE PIXELS", 2,
                   framebuffer_pack(0x90, 0xA0, 0xC0), paper);

    /* The text console lives in its own grid below the graphics, so that the
       kernel log and the banner can share the screen. */
    console_set_origin(32, 544u);
    console_clear();
    console_set_color(CONSOLE_COLOR_BRIGHT_WHITE, CONSOLE_COLOR_BLUE);
    console_write(" KESTREL M9 - CONSOLE GRID\r\n");
    console_set_color(CONSOLE_COLOR_BRIGHT_GREEN, CONSOLE_COLOR_DEFAULT);
    console_write(" text console on the GOP framebuffer, 16x16 cells\r\n");
    console_set_color(CONSOLE_COLOR_BROWN, CONSOLE_COLOR_DEFAULT);
    console_write(" the boot log is mirrored here, one line per message\r\n");
    console_set_color(CONSOLE_COLOR_DEFAULT, CONSOLE_COLOR_DEFAULT);

    /* The image must not change after the checksum: the host photographs the
       screen and compares it with the number printed here. */
    console_set_mirror(false);

    uint32_t checksum = framebuffer_crc32();

    kprintf("display: ready geometry=%llux%llu bpp=%u pitch=%llu crc32=0x%08x\n",
            (unsigned long long)width, (unsigned long long)height,
            (unsigned)info->bpp, (unsigned long long)info->pitch, checksum);

    /* Hold the screen still long enough for the host to take its shot. */
    thread_sleep_ticks((uint64_t)timer_hz() * DISPLAY_HOLD_TICKS);
    return 1;
}
