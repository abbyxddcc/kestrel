#ifndef KESTREL_CONSOLE_H
#define KESTREL_CONSOLE_H

#include <stdbool.h>
#include <stdint.h>

/* Palette entries. 0 is the default pair, 1 to 16 are the ANSI colours. */
#define CONSOLE_COLOR_DEFAULT          0
#define CONSOLE_COLOR_BLACK            1
#define CONSOLE_COLOR_RED              2
#define CONSOLE_COLOR_GREEN            3
#define CONSOLE_COLOR_BROWN            4
#define CONSOLE_COLOR_BLUE             5
#define CONSOLE_COLOR_MAGENTA          6
#define CONSOLE_COLOR_CYAN             7
#define CONSOLE_COLOR_WHITE            8
#define CONSOLE_COLOR_BRIGHT_BLACK     9
#define CONSOLE_COLOR_BRIGHT_RED       10
#define CONSOLE_COLOR_BRIGHT_GREEN     11
#define CONSOLE_COLOR_BRIGHT_BROWN     12
#define CONSOLE_COLOR_BRIGHT_BLUE      13
#define CONSOLE_COLOR_BRIGHT_MAGENTA   14
#define CONSOLE_COLOR_BRIGHT_CYAN      15
#define CONSOLE_COLOR_BRIGHT_WHITE     16

#define CONSOLE_MAX_COLUMNS 200
#define CONSOLE_MAX_ROWS    100

/* Brings the console up on the framebuffer Limine reported. Does nothing when
   there is no framebuffer: the kernel keeps running on the serial port. */
void console_init(void);
bool console_ready(void);

/* Erases the screen and puts the cursor back at the top left. */
void console_clear(void);

/* Moves the text grid away from the top left corner, so that a banner can
   live above it. The grid keeps its own cell buffer and scrolls inside the
   area it owns. */
void console_set_origin(uint64_t x, uint64_t y);

/* Writes one character, honouring the escape sequences a terminal expects:
   CR, LF, BS, TAB, and the CSI sequences for colours, home and erase. */
void console_putc(char c);
void console_write(const char *text);

void console_set_color(uint8_t foreground, uint8_t background);
uint8_t console_foreground(void);
uint8_t console_background(void);

unsigned console_columns(void);
unsigned console_rows(void);

/* When the mirror is on, console_out() also writes to the screen. The kernel
   log goes through console_out(), so the screen follows the serial port. */
void console_set_mirror(bool enabled);
bool console_mirror(void);

/* Writes to the serial port and, when the mirror is on, to the screen. */
void console_out(char c);
void console_out_string(const char *text);

/* Packed pixel of a palette entry. */
uint32_t console_color(uint8_t index);
uint32_t console_color_bg(uint8_t index);

/* Draws text straight on the framebuffer at pixel coordinates, outside the
   text grid. Returns the width drawn, in pixels. */
uint64_t console_draw_text(uint64_t x, uint64_t y, const char *text,
                           uint32_t scale, uint32_t foreground,
                           uint32_t background);

#endif
