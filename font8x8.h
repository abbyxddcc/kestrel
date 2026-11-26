#ifndef KESTREL_FONT8X8_H
#define KESTREL_FONT8X8_H

#include <stdint.h>

#define FONT8X8_WIDTH  8
#define FONT8X8_HEIGHT 8

/* Rows of a glyph, one byte per row, least significant bit first: the pixel
   at column n of a row is bit n of that byte. Characters outside the table
   are drawn as a question mark. */
const uint8_t *font8x8_glyph(unsigned char character);

#endif
