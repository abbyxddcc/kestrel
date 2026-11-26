#include "idt.h"

#include "kallsyms.h"
#include "thread.h"
#include "kprintf.h"
#include "lock.h"
#include "panic.h"
#include "test.h"

#define EXCEPTION_COUNT 32
#define PAGE_FAULT_VECTOR 14
#define BREAKPOINT_VECTOR 3

static const char *const exception_names[EXCEPTION_COUNT] = {
    "divide error",
    "debug",
    "non-maskable interrupt",
    "breakpoint",
    "overflow",
    "bound range exceeded",
    "invalid opcode",
    "device not available",
    "double fault",
    "coprocessor segment overrun",
    "invalid TSS",
    "segment not present",
    "stack-segment fault",
    "general protection fault",
    "page fault",
    "reserved",
    "x87 floating-point exception",
    "alignment check",
    "machine check",
    "SIMD floating-point exception",
    "virtualization exception",
    "control protection exception",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "hypervisor injection exception",
    "VMM communication exception",
    "security exception",
    "reserved",
};

/* Tests trigger int3 and expect to survive it; nothing else is recoverable. */
volatile unsigned g_breakpoint_hits;

static uint64_t read_cr2(void)
{
    uint64_t value;
    __asm__ volatile("mov %%cr2, %0" : "=r"(value));
    return value;
}

static void dump_registers(const struct trap_frame *frame)
{
    kprintf("  rip=%p cs=0x%x rflags=%p\n", (void *)frame->rip,
            (unsigned)frame->cs, (void *)frame->rflags);
    kprintf("  rax=%p rbx=%p rcx=%p rdx=%p\n", (void *)frame->rax,
            (void *)frame->rbx, (void *)frame->rcx, (void *)frame->rdx);
    kprintf("  rsi=%p rdi=%p rbp=%p r8 =%p\n", (void *)frame->rsi,
            (void *)frame->rdi, (void *)frame->rbp, (void *)frame->r8);
    kprintf("  r9 =%p r10=%p r11=%p r12=%p\n", (void *)frame->r9,
            (void *)frame->r10, (void *)frame->r11, (void *)frame->r12);
    kprintf("  r13=%p r14=%p r15=%p\n", (void *)frame->r13,
            (void *)frame->r14, (void *)frame->r15);
}

/* POSIX signal a fault from ring 3 turns into (Linux numbering). */
#define SIGILL 4
#define SIGTRAP 5
#define SIGBUS 7
#define SIGFPE 8
#define SIGSEGV 11

static int signal_for_vector(unsigned vector)
{
    switch (vector) {
    case 0:  /* #DE */
    case 16: /* #MF */
    case 19: /* #XM */
        return SIGFPE;
    case 1:  /* #DB */
    case 3:  /* #BP */
        return SIGTRAP;
    case 6:  /* #UD */
        return SIGILL;
    case 12: /* #SS */
    case 17: /* #AC */
        return SIGBUS;
    default: /* #GP, #PF, #OF, #BR, ... */
        return SIGSEGV;
    }
}

void exception_dispatch(struct trap_frame *frame)
{
    unsigned vector = (unsigned)frame->vector;
    const char *name = (vector < EXCEPTION_COUNT) ? exception_names[vector]
                                                  : "unknown";
    /* NMI, #DF and #MC can strike anywhere, even while this CPU spins for
       the kernel lock or holds it: they never take it, and they panic. */
    int locked = vector != 2 && vector != 8 && vector != 18;

    /* Another CPU panics and stops this one (ADR 066). */
    if (vector == 2 && panic_in_progress()) {
        panic_stop_cpu();
    }

    if (locked) {
        bkl_enter();
    }

    /* A fault in ring 3 is the process's problem, not the kernel's: it is
       killed with the matching signal and its parent sees it in wait4. A
       panic here let any unprivileged program stop the machine with one
       null dereference. #DF, NMI and #MC are never caused by user code
       alone and stay fatal. */
    if ((frame->cs & 3u) == 3u && vector != 2 && vector != 8 &&
        vector != 18) {
        struct thread *self = thread_current();
        int signal = signal_for_vector(vector);

        kprintf("kestrel: pid %u killed by signal %d (%s at %p",
                (unsigned)self->pid, signal, name, (void *)frame->rip);
        if (vector == PAGE_FAULT_VECTOR) {
            kprintf(", address %p", (void *)read_cr2());
        }
        kprintf(")\n");
        self->exit_signal = signal;
        self->exit_code = 128 + signal;
        thread_exit();
    }

    kprintf("\nexception %u: %s (error=0x%x)\n", vector, name,
            (unsigned)frame->error_code);

    if (vector == PAGE_FAULT_VECTOR) {
        kprintf("  cr2=%p\n", (void *)read_cr2());
    }

    dump_registers(frame);
    backtrace(frame->rbp, frame->rip);

    if (vector == BREAKPOINT_VECTOR && g_test_running) {
        g_breakpoint_hits++;
        bkl_exit();
        return;
    }

    panic("unhandled exception %u (%s)", vector, name);
}
