/* Kernel address space layout randomisation (ADR 046).
 *
 * Limine relocates the PIE image itself (R_X86_64_RELATIVE/RELR) and picks
 * the slide; the kernel only needs to know it, to translate runtime
 * addresses back to the link addresses its symbol table was built with.
 * The stack and TLS arenas, which the kernel places on its own, get a base
 * of their own drawn here. */

#include "kaslr.h"

#include "stack_guard.h"

extern char __text_start[];

/* PML4 slot 480: above the randomised HHDM (Limine keeps it inside the
   first quarter of the higher half) and the MMIO alias at PAGING_MMIO_BASE,
   below the image's top 2 GiB. */
#define REGION_START 0xfffff00000000000ull
#define REGION_SPAN 0x4000000000ull   /* 256 GiB of possible bases */
#define REGION_ALIGN 0x200000ull      /* 2 MiB: 131072 positions */

static uint64_t g_region;

uint64_t kaslr_slide(void)
{
    /* __text_start is reached RIP-relative in a PIE kernel: this is the
       address the code really runs at. */
    return (uint64_t)(uintptr_t)__text_start - KERNEL_LINK_BASE;
}

uint64_t kaslr_region_base(void)
{
    if (g_region == 0) {
        g_region = REGION_START +
                   (boot_entropy() % (REGION_SPAN / REGION_ALIGN)) *
                       REGION_ALIGN;
    }
    return g_region;
}
