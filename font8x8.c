#include "font8x8.h"

/* Public domain 8x8 bitmap font by Daniel Hepper (dhepper/font8x8), derived
   from Marcel Sondaar's IBM VGA font. Vendored under third_party/font8x8 with
   an include guard and a constant table so it lands in .rodata. */
#include "../third_party/font8x8/font8x8_basic.h"

const uint8_t *font8x8_glyph(unsigned char character)
{
    if (character > 127u) {
        character = '?';
    }
    return (const uint8_t *)font8x8_basic[character];
}
