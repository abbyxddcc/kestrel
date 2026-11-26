#ifndef KESTREL_KASLR_H
#define KESTREL_KASLR_H

#include <stdint.h>

/* Address the image is linked at (linker.ld). Limine slides a relocatable
   (PIE) kernel above it by a random multiple of the segment alignment when
   limine.conf says `kaslr: yes` (ADR 046). */
#define KERNEL_LINK_BASE 0xffffffff80000000ull

/* Runtime address minus link address: 0 without KASLR. */
uint64_t kaslr_slide(void);

/* Base of the region holding the kernel stack arena and the TLS buffer
   arena, drawn once at boot inside a dedicated PML4 slot. Fixed arenas in
   the top 2 GiB would collide with a slid image and hand an attacker the
   address of every kernel stack. */
uint64_t kaslr_region_base(void);

#endif
