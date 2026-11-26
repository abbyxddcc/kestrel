#ifndef KESTREL_PERCPU_H
#define KESTREL_PERCPU_H

#include <stdint.h>

/* CPUs the kernel drives; any beyond stay parked by Limine. */
#define KESTREL_MAX_CPUS 8u

struct thread;

/* One block per CPU, reached through GS while in the kernel: every ring
   transition (SYSCALL, interrupt from ring 3, the way back) runs swapgs, so
   in ring 0 GS_BASE is this CPU's block and KERNEL_GS_BASE holds the user's
   GS base (ADR 064). The first fields are an ABI with syscall_entry.asm and
   the inline accessors below: do not reorder. */
struct percpu {
    uint64_t kernel_rsp;    /* 0: top of the current thread's kernel stack */
    uint64_t user_rsp;      /* 8: user RSP parked by syscall_entry */
    struct percpu *self;    /* 16 */
    struct thread *current; /* 24 */
    struct thread *idle;    /* 32 */
    uint32_t cpu;           /* 40: dense index, 0 is the bootstrap CPU */
    uint32_t lapic_id;      /* 44 */
    uint64_t loaded_cr3;    /* CR3 this CPU runs on */
    uint64_t tlb_gen;       /* kernel TLB generation it has flushed up to */
    uint64_t user_gs;       /* value in KERNEL_GS_BASE (user GS base) */
    struct thread *prev;    /* switched out, until schedule_tail */
    unsigned slice;
    int need_resched;
    volatile int online;
};

extern struct percpu g_percpu[KESTREL_MAX_CPUS];

static inline struct percpu *percpu_self(void)
{
    struct percpu *self;

    __asm__ volatile("mov %%gs:16, %0" : "=r"(self));
    return self;
}

static inline unsigned percpu_cpu(void)
{
    uint32_t cpu;

    __asm__ volatile("movl %%gs:40, %0" : "=r"(cpu));
    return cpu;
}

/* Fills block `cpu` and points GS_BASE at it, KERNEL_GS_BASE at 0. Must run
   after gdt_load(), which reloads GS and clears its base. */
void percpu_init_cpu(unsigned cpu, uint32_t lapic_id);

/* CPUs that finished bringing themselves up, the bootstrap one included. */
unsigned percpu_online(void);

/* Top of the kernel stack the next SYSCALL lands on, for this CPU. Called by
   the scheduler for every incoming thread. */
void percpu_set_kernel_rsp(uint64_t rsp);

/* Writes the user GS base held in KERNEL_GS_BASE while in the kernel. */
void percpu_set_user_gs(uint64_t base);

#endif
