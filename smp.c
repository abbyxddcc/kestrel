#include "smp.h"

#include <stddef.h>

#include "fpu.h"
#include "gdt.h"
#include "idt.h"
#include "kprintf.h"
#include "lapic.h"
#include "paging.h"
#include "percpu.h"
#include "space.h"
#include "stack.h"
#include "syscall.h"
#include "thread.h"
#include "timer.h"

/* IST stacks of an application processor, in pages: the same sizes as the
   bootstrap CPU's static ones (#DF 16 KiB, NMI and #MC 8 KiB each). */
#define AP_DF_PAGES 4u
#define AP_NMI_PAGES 2u
#define AP_MC_PAGES 2u

/* How long the bootstrap CPU waits for one processor, in ticks. */
#define AP_START_TIMEOUT 1000u

void context_switch(uint64_t *save_rsp, uint64_t new_rsp, void *save_fpu,
                    void *load_fpu);

/* What the bootstrap CPU prepares for each processor before releasing it:
   its index and the stacks it cannot allocate itself without the kernel
   lock. Read once by ap_entry. */
struct ap_boot {
    unsigned cpu;
    uint64_t double_fault_top;
    uint64_t nmi_top;
    uint64_t machine_check_top;
    struct thread *idle;
};

static struct ap_boot g_ap_boot[KESTREL_MAX_CPUS];

/* The context ap_entry abandons when it switches to its idle thread. */
static uint64_t g_ap_scratch_rsp[KESTREL_MAX_CPUS];
static uint8_t g_ap_scratch_fpu[KESTREL_MAX_CPUS][FPU_AREA_SIZE]
    __attribute__((aligned(16)));

/* First kernel code of an application processor, on the stack Limine gave
   it, with Limine's GDT and the kernel's page tables (Limine loads the same
   CR3 on every CPU). Brings the CPU to the bootstrap CPU's state, then
   becomes its idle thread and never returns (ADR 065). */
static void ap_entry(struct limine_mp_info *info)
{
    struct ap_boot *boot = (struct ap_boot *)(uintptr_t)info->extra_argument;
    unsigned cpu = boot->cpu;

    paging_init_cpu();
    gdt_init_cpu(cpu, boot->double_fault_top, boot->nmi_top,
                 boot->machine_check_top);
    idt_load_cpu();
    /* After gdt_init_cpu, which reloads GS and clears its base. */
    percpu_init_cpu(cpu, info->lapic_id);
    fpu_init();
    syscall_init_cpu();
    lapic_init_cpu();

    struct percpu *self = percpu_self();
    struct thread *idle = boot->idle;

    self->idle = idle;
    self->loaded_cr3 = space_kernel();
    percpu_set_kernel_rsp((uint64_t)(uintptr_t)idle->stack_top);
    gdt_set_rsp0((uint64_t)(uintptr_t)idle->stack_top);
    timer_start_cpu();
    __atomic_store_n(&self->online, 1, __ATOMIC_RELEASE);

    /* The idle thread starts like any new thread: in the scheduler's
       critical section, which its schedule_tail closes. It never holds the
       kernel lock. */
    sched_enter_first(idle);
    context_switch(&g_ap_scratch_rsp[cpu], idle->rsp, g_ap_scratch_fpu[cpu],
                   idle->fpu);
    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}

static int prepare(unsigned cpu)
{
    struct ap_boot *boot = &g_ap_boot[cpu];
    uint8_t *df = stack_alloc(AP_DF_PAGES);
    uint8_t *nmi = stack_alloc(AP_NMI_PAGES);
    uint8_t *mc = stack_alloc(AP_MC_PAGES);

    if (df == NULL || nmi == NULL || mc == NULL) {
        return 0;
    }
    boot->cpu = cpu;
    boot->double_fault_top = (uint64_t)(uintptr_t)df;
    boot->nmi_top = (uint64_t)(uintptr_t)nmi;
    boot->machine_check_top = (uint64_t)(uintptr_t)mc;
    boot->idle = sched_make_idle(cpu);
    return boot->idle != NULL;
}

unsigned smp_init(struct limine_mp_response *mp)
{
    unsigned next = 1;

    if (mp == NULL) {
        return percpu_online();
    }
    g_percpu[0].lapic_id = mp->bsp_lapic_id;

    for (uint64_t index = 0; index < mp->cpu_count; index++) {
        struct limine_mp_info *info = mp->cpus[index];

        if (info->lapic_id == mp->bsp_lapic_id) {
            continue;
        }
        if (next >= KESTREL_MAX_CPUS) {
            break; /* the rest stay parked by Limine */
        }
        if (!prepare(next)) {
            kprintf("kestrel: smp: no memory for cpu %u\n", next);
            break;
        }
        info->extra_argument = (uint64_t)(uintptr_t)&g_ap_boot[next];
        __atomic_store_n(&info->goto_address, ap_entry, __ATOMIC_SEQ_CST);

        /* The processor needs no kernel lock to come up (only the
           scheduler's, ADR 067); the clock runs without it too. */
        uint64_t deadline = timer_ticks() + AP_START_TIMEOUT;

        while (!__atomic_load_n(&g_percpu[next].online, __ATOMIC_ACQUIRE) &&
               timer_ticks() < deadline) {
            __asm__ volatile("pause");
        }
        if (!g_percpu[next].online) {
            kprintf("kestrel: smp: cpu %u (lapic %u) did not start\n", next,
                    (unsigned)info->lapic_id);
            break;
        }
        next++;
    }
    return percpu_online();
}
