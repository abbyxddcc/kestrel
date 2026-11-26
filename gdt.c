#include "gdt.h"
#include "paging.h"

#include <stddef.h>

#include "kprintf.h"
#include "percpu.h"

/* 64-bit TSS, Intel SDM vol. 3A, section 7.2.3. Fields after `ist` are
   reserved on a TSS without an I/O bitmap. */
struct tss64 {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist[7];
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
} __attribute__((packed));

struct gdt_pointer {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

/* Emergency stack for #DF. Without IST, a double fault pushes its frame onto
   a stack that is already broken, which turns any diagnostic into a triple
   fault. 16 KiB is enough for the handler and its printfs. */
static uint8_t double_fault_stack[16384] __attribute__((aligned(16)));

/* NMI and #MC can arrive at any instruction, including the two between
   SYSCALL and the switch to the kernel stack in syscall_entry, where RSP is
   still the user's: without IST the CPU would push their frames onto user
   memory (and SMAP would turn that into a #DF). Each gets its own stack so
   an NMI during #MC handling cannot reuse the same one. */
static uint8_t nmi_stack[8192] __attribute__((aligned(16)));
static uint8_t machine_check_stack[8192] __attribute__((aligned(16)));

/* One GDT and TSS per CPU, all in one page so that gdt_hide() can alias it
   read-only at GDT_ALIAS: each CPU's GDTR points at its own slot there. 256
   bytes per CPU (7 descriptors, then the TSS), 8 CPUs, half a page. */
struct cpu_tables {
    uint64_t gdt[8];
    struct tss64 tss;
} __attribute__((aligned(256)));

static struct cpu_tables g_tables[KESTREL_MAX_CPUS] __attribute__((aligned(4096)));
static int g_hidden;

_Static_assert(sizeof(g_tables) <= 4096, "per-CPU tables exceed one page");

extern void gdt_load(struct gdt_pointer *pointer);

/* 64-bit TSS descriptor is 16 bytes: it occupies two GDT slots, Intel SDM
   vol. 3A, section 7.2.3, figure 7-4. */
static void set_tss_descriptor(uint64_t *gdt, uint64_t base, uint32_t limit)
{
    uint64_t low = (limit & 0xFFFFull) | ((base & 0xFFFFFFull) << 16) |
                   (0x89ull << 40) /* present, DPL 0, 64-bit TSS available */
                   | (((uint64_t)(limit >> 16) & 0xF) << 48) |
                   (((base >> 24) & 0xFFull) << 56);

    gdt[3] = low;
    gdt[4] = (base >> 32) & 0xFFFFFFFFull;
}

void gdt_init_cpu(unsigned cpu, uint64_t double_fault_top, uint64_t nmi_top,
                  uint64_t machine_check_top)
{
    struct cpu_tables *tables = &g_tables[cpu];
    uint64_t *gdt = tables->gdt;
    struct tss64 *tss = &tables->tss;
    struct gdt_pointer pointer;

    gdt[0] = 0;
    /* Long mode code: L=1, D=0, granularity 1. Every descriptor is marked
       accessed up front: the CPU would otherwise set the bit itself on first
       load, a write the read-only alias of gdt_hide() would turn into a
       fault. */
    gdt[1] = 0x00AF9B000000FFFFull;
    /* Data segment: base and limit are ignored in long mode. */
    gdt[2] = 0x00CF93000000FFFFull;
    /* Ring 3 data: present, DPL 3, type 3 (read/write, accessed). */
    gdt[5] = 0x00CFF3000000FFFFull;
    /* Ring 3 code: present, DPL 3, type 11 (execute/read, accessed), L=1. */
    gdt[6] = 0x00AFFB000000FFFFull;

    tss->rsp0 = 0; /* set by the scheduler once ring 3 exists */
    tss->iomap_base = (uint16_t)sizeof(*tss);
    tss->ist[0] = double_fault_top;
    tss->ist[1] = nmi_top;
    tss->ist[2] = machine_check_top;
    set_tss_descriptor(gdt, (uint64_t)(uintptr_t)tss,
                       (uint32_t)sizeof(*tss) - 1);

    /* ltr marks the TSS descriptor busy, a write: it goes through the
       writable original, the read-only alias comes after. */
    pointer.limit = (uint16_t)(7 * sizeof(uint64_t) - 1);
    pointer.base = (uint64_t)(uintptr_t)gdt;
    gdt_load(&pointer);

    uint16_t selector = GDT_TSS;
    __asm__ volatile("ltr %0" : : "rm"(selector));

    if (g_hidden) {
        pointer.base = GDT_ALIAS + (uint64_t)cpu * sizeof(struct cpu_tables);
        __asm__ volatile("lgdt %0" : : "m"(pointer));
    }
}

void gdt_init(void)
{
    gdt_init_cpu(0,
                 (uint64_t)(uintptr_t)double_fault_stack +
                     sizeof(double_fault_stack),
                 (uint64_t)(uintptr_t)nmi_stack + sizeof(nmi_stack),
                 (uint64_t)(uintptr_t)machine_check_stack +
                     sizeof(machine_check_stack));
}

/* Same reason as idt_hide(): sgdt in ring 3 would reveal the slide. The TSS
   descriptor turned busy at ltr above, the other descriptors are already
   accessed, so the CPU has nothing left to write and the alias is read-only.
   Application processors load their slot of the alias in gdt_init_cpu. */
void gdt_hide(void)
{
    uint64_t physical = paging_translate((uint64_t)(uintptr_t)g_tables);
    struct gdt_pointer pointer;

    if (physical == 0 || paging_translate(GDT_ALIAS) != 0 ||
        !paging_map(GDT_ALIAS, physical & ~0xFFFull, 0x1000, PAGING_NX)) {
        return;
    }
    g_hidden = 1;
    pointer.limit = (uint16_t)(7 * sizeof(uint64_t) - 1);
    pointer.base = GDT_ALIAS; /* the bootstrap CPU's slot */
    __asm__ volatile("lgdt %0" : : "m"(pointer));
}

uint64_t gdt_ist_top(unsigned index)
{
    return (index < 7) ? g_tables[percpu_cpu()].tss.ist[index] : 0;
}

void gdt_set_rsp0(uint64_t top)
{
    g_tables[percpu_cpu()].tss.rsp0 = top;
}
