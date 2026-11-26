#include "percpu.h"

#define MSR_GS_BASE 0xC0000101u
#define MSR_KERNEL_GS_BASE 0xC0000102u

struct percpu g_percpu[KESTREL_MAX_CPUS];

static void write_msr(uint32_t msr, uint64_t value)
{
    __asm__ volatile("wrmsr" : : "c"(msr), "a"((uint32_t)value),
                     "d"((uint32_t)(value >> 32)));
}

void percpu_init_cpu(unsigned cpu, uint32_t lapic_id)
{
    struct percpu *block = &g_percpu[cpu];

    block->kernel_rsp = 0;
    block->user_rsp = 0;
    block->self = block;
    block->current = 0;
    /* idle and online belong to the bootstrap CPU's bookkeeping. */
    block->cpu = cpu;
    block->lapic_id = lapic_id;
    block->loaded_cr3 = 0;
    block->tlb_gen = 0;
    block->user_gs = 0;
    block->prev = 0;
    block->slice = 0;
    block->need_resched = 0;
    write_msr(MSR_GS_BASE, (uint64_t)(uintptr_t)block);
    write_msr(MSR_KERNEL_GS_BASE, 0);
}

unsigned percpu_online(void)
{
    unsigned count = 0;

    for (unsigned cpu = 0; cpu < KESTREL_MAX_CPUS; cpu++) {
        count += g_percpu[cpu].online != 0;
    }
    return count;
}

void percpu_set_kernel_rsp(uint64_t rsp)
{
    percpu_self()->kernel_rsp = rsp;
}

void percpu_set_user_gs(uint64_t base)
{
    struct percpu *self = percpu_self();

    if (self->user_gs != base) {
        write_msr(MSR_KERNEL_GS_BASE, base);
        self->user_gs = base;
    }
}
