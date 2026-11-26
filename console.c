#include "console.h"

#include <stddef.h>

#include "font8x8.h"
#include "framebuffer.h"
#include "serial.h"
#include "string.h"

/* The font is 8x8; two pixels per source pixel gives a 16x16 cell, close to
   what a text mode of the same resolution looks like. */
#define CONSOLE_SCALE 2u
#define CONSOLE_CELL_WIDTH  (FONT8X8_WIDTH * CONSOLE_SCALE)
#define CONSOLE_CELL_HEIGHT (FONT8X8_HEIGHT * CONSOLE_SCALE)

#define CONSOLE_ESCAPE_MAX 16u

struct console_cell {
    char character;
    uint8_t foreground;
    uint8_t background;
};

static const uint32_t g_default_foreground[3] = { 0xD8, 0xD8, 0xD8 };
static const uint32_t g_default_background[3] = { 0x10, 0x10, 0x18 };

static const uint32_t g_palette[CONSOLE_COLOR_BRIGHT_WHITE + 1][3] = {
    { 0xD8, 0xD8, 0xD8 }, /* 0: default, overridden below */
    { 0x00, 0x00, 0x00 }, /* 1: black */
    { 0xAA, 0x00, 0x00 }, /* 2: red */
    { 0x00, 0xAA, 0x00 }, /* 3: green */
    { 0xAA, 0x55, 0x00 }, /* 4: brown */
    { 0x00, 0x00, 0xAA }, /* 5: blue */
    { 0xAA, 0x00, 0xAA }, /* 6: magenta */
    { 0x00, 0xAA, 0xAA }, /* 7: cyan */
    { 0xAA, 0xAA, 0xAA }, /* 8: white */
    { 0x55, 0x55, 0x55 }, /* 9: bright black */
    { 0xFF, 0x55, 0x55 }, /* 10: bright red */
    { 0x55, 0xFF, 0x55 }, /* 11: bright green */
    { 0xFF, 0xFF, 0x55 }, /* 12: bright brown */
    { 0x55, 0x55, 0xFF }, /* 13: bright blue */
    { 0xFF, 0x55, 0xFF }, /* 14: bright magenta */
    { 0x55, 0xFF, 0xFF }, /* 15: bright cyan */
    { 0xFF, 0xFF, 0xFF }, /* 16: bright white */
};

static struct console_cell g_cells[CONSOLE_MAX_COLUMNS * CONSOLE_MAX_ROWS];

static unsigned g_columns;
static unsigned g_rows;
static unsigned g_cursor_x;
static unsigned g_cursor_y;
static uint64_t g_origin_x;
static uint64_t g_origin_y;
static uint8_t g_foreground = CONSOLE_COLOR_DEFAULT;
static uint8_t g_background = CONSOLE_COLOR_DEFAULT;
static int g_ready;
static int g_mirror = 1;

static int g_escape_state;
static char g_escape_params[CONSOLE_ESCAPE_MAX];
static unsigned g_escape_length;

static void cell_paint(unsigned column, unsigned row, char character,
                       uint8_t foreground, uint8_t background)
{
    uint64_t x = g_origin_x + (uint64_t)column * CONSOLE_CELL_WIDTH;
    uint64_t y = g_origin_y + (uint64_t)row * CONSOLE_CELL_HEIGHT;

    framebuffer_fill_rect(x, y, CONSOLE_CELL_WIDTH, CONSOLE_CELL_HEIGHT,
                          console_color_bg(background));

    const uint8_t *glyph = font8x8_glyph((unsigned char)character);
    uint32_t ink = console_color(foreground);

    for (unsigned line = 0; line < FONT8X8_HEIGHT; line++) {
        uint8_t bits = glyph[line];

        for (unsigned bit = 0; bit < FONT8X8_WIDTH; bit++) {
            if (((bits >> bit) & 1u) == 0) {
                continue;
            }
            framebuffer_fill_rect(x + bit * CONSOLE_SCALE,
                                  y + line * CONSOLE_SCALE,
                                  CONSOLE_SCALE, CONSOLE_SCALE, ink);
        }
    }
}

static void cells_clear(void)
{
    for (unsigned index = 0; index < CONSOLE_MAX_COLUMNS * CONSOLE_MAX_ROWS;
         index++) {
        g_cells[index].character = ' ';
        g_cells[index].foreground = CONSOLE_COLOR_DEFAULT;
        g_cells[index].background = CONSOLE_COLOR_DEFAULT;
    }
}

static void row_clear(unsigned row)
{
    for (unsigned column = 0; column < g_columns; column++) {
        struct console_cell *cell = &g_cells[row * g_columns + column];

        cell->character = ' ';
        cell->foreground = CONSOLE_COLOR_DEFAULT;
        cell->background = g_background;
    }
}

static void console_scroll(void)
{
    const struct framebuffer_info *info = framebuffer_info();
    uint64_t grid_height = (uint64_t)g_rows * CONSOLE_CELL_HEIGHT;

    if (info == NULL || g_rows == 0) {
        return;
    }

    uint8_t *base = (uint8_t *)(uintptr_t)framebuffer_address();

    if (base != NULL && grid_height > CONSOLE_CELL_HEIGHT) {
        memmove(base + g_origin_y * info->pitch + CONSOLE_CELL_HEIGHT * info->pitch,
                base + g_origin_y * info->pitch,
                (size_t)((grid_height - CONSOLE_CELL_HEIGHT) * info->pitch));
    }

    framebuffer_fill_rect(g_origin_x, g_origin_y + grid_height - CONSOLE_CELL_HEIGHT,
                          (uint64_t)g_columns * CONSOLE_CELL_WIDTH,
                          CONSOLE_CELL_HEIGHT, console_color_bg(g_background));

    memmove(&g_cells[0], &g_cells[g_columns],
            (size_t)((g_rows - 1u) * g_columns * sizeof(g_cells[0])));
    row_clear(g_rows - 1u);
    g_cursor_y = g_rows - 1u;
}

static void console_newline(void)
{
    g_cursor_x = 0;
    g_cursor_y++;

    if (g_cursor_y >= g_rows) {
        console_scroll();
    }
}

static void console_put_character(char character)
{
    if (g_columns == 0 || g_rows == 0) {
        return;
    }

    struct console_cell *cell = &g_cells[g_cursor_y * g_columns + g_cursor_x];

    cell->character = character;
    cell->foreground = g_foreground;
    cell->background = g_background;
    cell_paint(g_cursor_x, g_cursor_y, character, g_foreground, g_background);

    g_cursor_x++;
    if (g_cursor_x >= g_columns) {
        console_newline();
    }
}

static void apply_selective_graphic_rendition(const char *parameters)
{
    unsigned values[8];
    unsigned count = 0;
    const char *cursor = parameters;
    int bold = 0;

    while (*cursor != '\0' && count < 8u) {
        unsigned value = 0;
        int digits = 0;

        while (*cursor >= '0' && *cursor <= '9') {
            value = value * 10u + (unsigned)(*cursor - '0');
            cursor++;
            digits = 1;
        }
        values[count++] = digits ? value : 0u;

        if (*cursor == ';') {
            cursor++;
            continue;
        }
        break;
    }

    for (unsigned index = 0; index < count; index++) {
        unsigned value = values[index];

        if (value == 0u) {
            g_foreground = CONSOLE_COLOR_DEFAULT;
            g_background = CONSOLE_COLOR_DEFAULT;
            bold = 0;
        } else if (value == 1u) {
            bold = 1;
        } else if (value == 22u) {
            bold = 0;
        } else if (value >= 30u && value <= 37u) {
            g_foreground = (uint8_t)(CONSOLE_COLOR_BLACK + (value - 30u) +
                                     (bold ? 8u : 0u));
        } else if (value >= 90u && value <= 97u) {
            g_foreground =
                (uint8_t)(CONSOLE_COLOR_BRIGHT_BLACK + (value - 90u));
        } else if (value == 39u) {
            g_foreground = CONSOLE_COLOR_DEFAULT;
        } else if (value >= 40u && value <= 47u) {
            g_background = (uint8_t)(CONSOLE_COLOR_BLACK + (value - 40u) +
                                     (bold ? 8u : 0u));
        } else if (value >= 100u && value <= 107u) {
            g_background =
                (uint8_t)(CONSOLE_COLOR_BRIGHT_BLACK + (value - 100u));
        } else if (value == 49u) {
            g_background = CONSOLE_COLOR_DEFAULT;
        }
    }
}

static void apply_escape(unsigned char final)
{
    switch (final) {
    case 'm':
        apply_selective_graphic_rendition(g_escape_params);
        break;
    case 'J':
        if (g_escape_params[0] == '\0' || g_escape_params[0] == '2') {
            console_clear();
        }
        break;
    case 'H':
        g_cursor_x = 0;
        g_cursor_y = 0;
        break;
    case 'K':
        for (unsigned column = g_cursor_x; column < g_columns; column++) {
            struct console_cell *cell = &g_cells[g_cursor_y * g_columns + column];

            cell->character = ' ';
            cell->foreground = g_foreground;
            cell->background = g_background;
            cell_paint(column, g_cursor_y, ' ', g_foreground, g_background);
        }
        break;
    default:
        break;
    }
}

void console_init(void)
{
    if (g_ready) {
        return;
    }
    if (!framebuffer_ready()) {
        return;
    }

    const struct framebuffer_info *info = framebuffer_info();

    g_origin_x = 0;
    g_origin_y = 0;
    g_columns = (unsigned)(info->width / CONSOLE_CELL_WIDTH);
    g_rows = (unsigned)(info->height / CONSOLE_CELL_HEIGHT);
    if (g_columns > CONSOLE_MAX_COLUMNS) {
        g_columns = CONSOLE_MAX_COLUMNS;
    }
    if (g_rows > CONSOLE_MAX_ROWS) {
        g_rows = CONSOLE_MAX_ROWS;
    }
    if (g_columns == 0 || g_rows == 0) {
        return;
    }

    cells_clear();
    g_cursor_x = 0;
    g_cursor_y = 0;
    g_foreground = CONSOLE_COLOR_DEFAULT;
    g_background = CONSOLE_COLOR_DEFAULT;
    g_escape_state = 0;
    g_escape_length = 0;

    framebuffer_clear(console_color_bg(g_background));
    g_ready = 1;
}

void console_set_origin(uint64_t x, uint64_t y)
{
    if (!g_ready) {
        return;
    }
    const struct framebuffer_info *info = framebuffer_info();

    if (x >= info->width || y >= info->height) {
        return;
    }

    g_origin_x = x;
    g_origin_y = y;
    g_columns = (unsigned)((info->width - x) / CONSOLE_CELL_WIDTH);
    g_rows = (unsigned)((info->height - y) / CONSOLE_CELL_HEIGHT);
    if (g_columns > CONSOLE_MAX_COLUMNS) {
        g_columns = CONSOLE_MAX_COLUMNS;
    }
    if (g_rows > CONSOLE_MAX_ROWS) {
        g_rows = CONSOLE_MAX_ROWS;
    }
    if (g_columns == 0) {
        g_columns = 1;
    }
    if (g_rows == 0) {
        g_rows = 1;
    }

    cells_clear();
    g_cursor_x = 0;
    g_cursor_y = 0;
}

bool console_ready(void)
{
    return g_ready != 0;
}

void console_clear(void)
{
    if (!g_ready) {
        return;
    }

    framebuffer_fill_rect(g_origin_x, g_origin_y,
                          (uint64_t)g_columns * CONSOLE_CELL_WIDTH,
                          (uint64_t)g_rows * CONSOLE_CELL_HEIGHT,
                          console_color_bg(g_background));
    for (unsigned row = 0; row < g_rows; row++) {
        row_clear(row);
    }
    g_cursor_x = 0;
    g_cursor_y = 0;
}

void console_putc(char c)
{
    if (!g_ready) {
        return;
    }

    if (g_escape_state == 1) {
        if (c == '[') {
            g_escape_state = 2;
            g_escape_length = 0;
            g_escape_params[0] = '\0';
        } else {
            g_escape_state = 0;
        }
        return;
    }

    if (g_escape_state == 2) {
        if ((c >= '0' && c <= '9') || c == ';' || c == '?') {
            if (g_escape_length + 1u < CONSOLE_ESCAPE_MAX) {
                g_escape_params[g_escape_length++] = c;
                g_escape_params[g_escape_length] = '\0';
            }
            return;
        }
        g_escape_state = 0;
        apply_escape((unsigned char)c);
        return;
    }

    switch (c) {
    case '\n':
        console_newline();
        return;
    case '\r':
        g_cursor_x = 0;
        return;
    case '\b':
        if (g_cursor_x > 0) {
            g_cursor_x--;
        }
        return;
    case '\t': {
        unsigned next = (g_cursor_x + 8u) & ~7u;

        if (next >= g_columns) {
            next = g_columns - 1u;
        }
        g_cursor_x = next;
        return;
    }
    case '\033':
        g_escape_state = 1;
        return;
    default:
        break;
    }

    if ((unsigned char)c < 32u) {
        return;
    }
    console_put_character(c);
}

void console_write(const char *text)
{
    if (text == NULL) {
        return;
    }
    for (const char *cursor = text; *cursor != '\0'; cursor++) {
        console_putc(*cursor);
    }
}

void console_set_color(uint8_t foreground, uint8_t background)
{
    g_foreground = foreground;
    g_background = background;
}

uint8_t console_foreground(void)
{
    return g_foreground;
}

uint8_t console_background(void)
{
    return g_background;
}

unsigned console_columns(void)
{
    return g_columns;
}

unsigned console_rows(void)
{
    return g_rows;
}

void console_set_mirror(bool enabled)
{
    g_mirror = enabled ? 1 : 0;
}

bool console_mirror(void)
{
    return g_mirror != 0;
}

void console_out(char c)
{
    serial_putc(c);
    if (g_ready && g_mirror) {
        console_putc(c);
    }
}

void console_out_string(const char *text)
{
    if (text == NULL) {
        return;
    }
    for (const char *cursor = text; *cursor != '\0'; cursor++) {
        console_out(*cursor);
    }
}

uint32_t console_color(uint8_t index)
{
    if (index == CONSOLE_COLOR_DEFAULT) {
        return framebuffer_pack(g_default_foreground[0],
                                g_default_foreground[1],
                                g_default_foreground[2]);
    }
    if (index > CONSOLE_COLOR_BRIGHT_WHITE) {
        index = CONSOLE_COLOR_DEFAULT;
    }
    return framebuffer_pack(g_palette[index][0], g_palette[index][1],
                            g_palette[index][2]);
}

uint32_t console_color_bg(uint8_t index)
{
    if (index == CONSOLE_COLOR_DEFAULT) {
        return framebuffer_pack(g_default_background[0],
                                g_default_background[1],
                                g_default_background[2]);
    }
    if (index > CONSOLE_COLOR_BRIGHT_WHITE) {
        index = CONSOLE_COLOR_DEFAULT;
    }
    return framebuffer_pack(g_palette[index][0], g_palette[index][1],
                            g_palette[index][2]);
}

uint64_t console_draw_text(uint64_t x, uint64_t y, const char *text,
                           uint32_t scale, uint32_t foreground,
                           uint32_t background)
{
    uint64_t cursor = x;

    if (text == NULL || scale == 0) {
        return 0;
    }

    for (const char *character = text; *character != '\0'; character++) {
        const uint8_t *glyph = font8x8_glyph((unsigned char)*character);

        for (unsigned line = 0; line < FONT8X8_HEIGHT; line++) {
            uint8_t bits = glyph[line];

            for (unsigned bit = 0; bit < FONT8X8_WIDTH; bit++) {
                uint32_t color = ((bits >> bit) & 1u) ? foreground : background;

                framebuffer_fill_rect(cursor + bit * scale, y + line * scale,
                                      scale, scale, color);
            }
        }
        cursor += FONT8X8_WIDTH * scale;
    }
    return cursor - x;
}
