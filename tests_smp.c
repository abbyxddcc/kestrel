/* M10b: several CPUs, one kernel lock (ADR 064, 065). */

#include <stddef.h>
#include <stdint.h>

#include "file.h"
#include "kmalloc.h"
#include "kprintf.h"
#include "lock.h"
#include "madt.h"
#include "paging.h"
#include "percpu.h"
#include "pipe.h"
#include "pmm.h"
#include "space.h"
#include "string.h"
#include "syscall.h"
#include "test.h"
#include "thread.h"
#include "timer.h"
#include "vfs.h"

#define SMP_CODE_BASE 0x400000ull
#define SMP_PROCESSES 4

TEST(smp_brings_up_every_cpu)
{
    unsigned expected = madt_info()->cpu_count;
    unsigned online = percpu_online();

    if (expected > KESTREL_MAX_CPUS) {
        expected = KESTREL_MAX_CPUS;
    }
    CHECK(online == expected);
    for (unsigned cpu = 0; cpu < online; cpu++) {
        const struct percpu *block = &g_percpu[cpu];

        CHECK(block->self == block);
        CHECK(block->cpu == cpu);
        CHECK(block->idle != NULL && block->idle->is_idle);
        for (unsigned other = 0; other < cpu; other++) {
            CHECK(g_percpu[other].lapic_id != block->lapic_id);
        }
    }
}

TEST(kernel_code_runs_under_the_big_lock)
{
    CHECK(bkl_held());
    CHECK(thread_current()->bkl_depth >= 1);
}

static void smp_entry(void *argument)
{
    (void)argument;
    user_enter(SMP_CODE_BASE, USER_STACK_TOP);
}

/* Starts `code` in ring 3 in a fresh space; NULL on a plumbing failure. */
static struct thread *start_process(const uint8_t *code, unsigned length)
{
    uint64_t space = space_create();

    if (space == 0) {
        return NULL;
    }
    uint64_t page = space_alloc_page(space, SMP_CODE_BASE, 0); /* R+X */

    if (page == 0) {
        return NULL;
    }
    memcpy((uint8_t *)(uintptr_t)(paging_hhdm_offset() + page), code, length);
    for (unsigned index = 0; index < USER_STACK_PAGES; index++) {
        if (space_alloc_page(space,
                             USER_STACK_TOP - (uint64_t)(index + 1) * 0x1000,
                             PAGING_WRITE | PAGING_NX) == 0) {
            return NULL;
        }
    }
    return thread_create_in("smp", smp_entry, NULL, space);
}

/* Runs SMP_PROCESSES copies of `code`, which must end in exit(0). Returns
   how many distinct CPUs they last ran on, 0 when one failed. */
static unsigned run_processes(const uint8_t *code, unsigned length)
{
    struct thread *threads[SMP_PROCESSES];
    unsigned seen = 0;
    unsigned distinct = 0;

    for (int index = 0; index < SMP_PROCESSES; index++) {
        threads[index] = start_process(code, length);
        if (threads[index] == NULL) {
            return 0;
        }
    }
    for (int index = 0; index < SMP_PROCESSES; index++) {
        struct thread *thread = threads[index];

        if (thread_join(thread) != 1 || thread->exit_signal != 0 ||
            thread->exit_code != 0) {
            return 0;
        }
        if ((seen & (1u << thread->last_cpu)) == 0) {
            seen |= 1u << thread->last_cpu;
            distinct++;
        }
    }
    return distinct;
}

TEST(user_processes_run_on_several_cpus)
{
    /* mov ecx, 3000000; 1: dec ecx; jnz 1b; mov eax, 60; xor edi, edi;
       syscall */
    static const uint8_t spin[] = {0xB9, 0xC0, 0xC6, 0x2D, 0x00,
                                   0xFF, 0xC9, 0x75, 0xFC,
                                   0xB8, 0x3C, 0x00, 0x00, 0x00,
                                   0x31, 0xFF, 0x0F, 0x05};
    unsigned distinct = run_processes(spin, sizeof(spin));

    kprintf("smp: %u processes ran on %u of %u cpu(s)\n",
            (unsigned)SMP_PROCESSES, distinct, percpu_online());
    CHECK(distinct >= 1);
    /* User code runs outside the kernel lock: with several CPUs online,
       the processes spread over them. */
    if (percpu_online() > 1) {
        CHECK(distinct > 1);
    }
}

TEST(concurrent_syscalls_hand_the_lock_around)
{
    /* mov ebx, 20000; 1: mov eax, 110 (getppid); syscall; dec ebx; jnz 1b;
       mov eax, 60; xor edi, edi; syscall. Four processes, often on four
       CPUs, queue at the kernel lock 80 000 times. */
    static const uint8_t storm[] = {0xBB, 0x20, 0x4E, 0x00, 0x00,
                                    0xB8, 0x6E, 0x00, 0x00, 0x00,
                                    0x0F, 0x05,
                                    0xFF, 0xCB, 0x75, 0xF5,
                                    0xB8, 0x3C, 0x00, 0x00, 0x00,
                                    0x31, 0xFF, 0x0F, 0x05};

    CHECK(run_processes(storm, sizeof(storm)) >= 1);
    /* Everybody gave the lock back. */
    CHECK(bkl_held() && thread_current()->bkl_depth >= 1);
}

/* ---------- kernel threads yielding across CPUs ---------- */

#define YIELDERS 32

static volatile int g_yield_stop;
static spinlock_t g_yield_lock = SPINLOCK_INIT;
static uint64_t g_yield_total;
static uint64_t g_yield_local[YIELDERS];

static void yielder(void *argument)
{
    unsigned index = (unsigned)(uintptr_t)argument;
    uint64_t local = 0;

    while (!g_yield_stop) {
        local++;
        uint64_t flags = spin_lock_irqsave(&g_yield_lock);

        g_yield_total++;
        spin_unlock_irqrestore(&g_yield_lock, flags);
        /* With IF set: schedule() used to read its CPU before turning
           interrupts off, so a thread migrated in between switched out
           another CPU's thread with its own registers. */
        thread_yield();
    }
    g_yield_local[index] = local;
}

TEST(kernel_threads_yield_across_cpus)
{
    struct thread *threads[YIELDERS];
    uint64_t sum = 0;
    unsigned joined = 0;

    g_yield_stop = 0;
    g_yield_total = 0;
    for (unsigned index = 0; index < YIELDERS; index++) {
        g_yield_local[index] = 0;
        threads[index] = thread_create("yielder", yielder,
                                       (void *)(uintptr_t)index);
        CHECK(threads[index] != NULL);
    }
    thread_sleep_ticks(2000);
    g_yield_stop = 1;
    for (unsigned index = 0; index < YIELDERS; index++) {
        if (threads[index] != NULL && thread_join(threads[index]) == 1) {
            joined++;
        }
        sum += g_yield_local[index];
    }
    CHECK(joined == YIELDERS);
    CHECK(sum == g_yield_total && sum > YIELDERS);
}

TEST(thread_local_syscalls_skip_the_big_lock)
{
    /* The same loop with getpid (39), which reads only the caller: 20 000
       calls must not take the kernel lock 20 000 times. The rest of the
       machine (timer callbacks, this test thread) takes a few tickets
       meanwhile. */
    static const uint8_t local[] = {0xBB, 0x20, 0x4E, 0x00, 0x00,
                                    0xB8, 0x27, 0x00, 0x00, 0x00,
                                    0x0F, 0x05,
                                    0xFF, 0xCB, 0x75, 0xF5,
                                    0xB8, 0x3C, 0x00, 0x00, 0x00,
                                    0x31, 0xFF, 0x0F, 0x05};
    uint32_t before = bkl_tickets();
    struct thread *thread = start_process(local, sizeof(local));

    CHECK(thread != NULL);
    CHECK(thread_join(thread) == 1 && thread->exit_code == 0 &&
          thread->exit_signal == 0);
    CHECK(bkl_tickets() - before < 5000u);
}

TEST(memory_syscalls_run_in_parallel_without_the_big_lock)
{
    /* 2000 x { p = mmap(0, 64 KiB, RW); p[0] = 1; p[0xF000] = 2;
       munmap(p, 64 KiB) }, then exit(0); exit(1) on any failure. Four
       processes, often on four CPUs, allocate and free through the PMM,
       kmalloc-free paths and their own page tables at once (ADR 069). */
    static const uint8_t storm[] = {
        0xBB, 0xD0, 0x07, 0x00, 0x00, 0xB8, 0x09, 0x00, 0x00, 0x00, 0x31, 0xFF,
        0xBE, 0x00, 0x00, 0x01, 0x00, 0xBA, 0x03, 0x00, 0x00, 0x00, 0x41, 0xBA,
        0x22, 0x00, 0x00, 0x00, 0x49, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, 0x45,
        0x31, 0xC9, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x78, 0x2B, 0xC6, 0x00, 0x01,
        0xC6, 0x80, 0x00, 0xF0, 0x00, 0x00, 0x02, 0x48, 0x89, 0xC7, 0xB8, 0x0B,
        0x00, 0x00, 0x00, 0xBE, 0x00, 0x00, 0x01, 0x00, 0x0F, 0x05, 0x48, 0x85,
        0xC0, 0x75, 0x0D, 0xFF, 0xCB, 0x75, 0xB6, 0xB8, 0x3C, 0x00, 0x00, 0x00,
        0x31, 0xFF, 0x0F, 0x05, 0xB8, 0x3C, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00,
        0x00, 0x00, 0x0F, 0x05};
    uint64_t free_before = pmm_frames_free();
    uint32_t tickets = bkl_tickets();

    CHECK(run_processes(storm, sizeof(storm)) >= 1);
    /* 16 000 memory calls take a handful of tickets (process start and
       exit, timer callbacks), not 16 000. */
    CHECK(bkl_tickets() - tickets < 8000u);
    /* Every frame came back with the spaces. */
    CHECK(pmm_frames_free() + 64u >= free_before);
}

/* Opens both ends of a new pipe. pipe_create hands out unreferenced
   nodes: the files take the only references. */
static int open_pipe(struct file **reader, struct file **writer)
{
    struct vfs_node *read_end = NULL;
    struct vfs_node *write_end = NULL;

    if (pipe_create(&read_end, &write_end) != 0) {
        return 0;
    }
    *reader = file_open(read_end, 0);
    *writer = file_open(write_end, O_WRONLY);
    return *reader != NULL && *writer != NULL;
}

TEST(pipe_io_runs_across_cpus_without_the_big_lock)
{
    /* mov ebx, 5000; 1: read(3, rsp-8, 1) == 1 or exit(1);
       write(4, rsp-8, 1); dec ebx; jnz 1b; exit(0). Two processes pass one
       byte back and forth through two pipes: 20 000 pipe calls, half of
       which sleep, must not take the kernel lock 20 000 times (ADR 071). */
    static const uint8_t relay[] = {
        0xBB, 0x88, 0x13, 0x00, 0x00,
        0xB8, 0x00, 0x00, 0x00, 0x00, 0xBF, 0x03, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0x74, 0x24, 0xF8, 0xBA, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05, 0x48, 0x83, 0xF8, 0x01, 0x75, 0x23,
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xBF, 0x04, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0x74, 0x24, 0xF8, 0xBA, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05, 0xFF, 0xCB, 0x75, 0xCA,
        0xB8, 0x3C, 0x00, 0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05,
        0xB8, 0x3C, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05};
    struct file *one_in = NULL;
    struct file *one_out = NULL;
    struct file *two_in = NULL;
    struct file *two_out = NULL;

    CHECK(open_pipe(&one_in, &one_out) && open_pipe(&two_in, &two_out));
    CHECK(file_write(one_out, "x", 1) == 1); /* the token */

    uint32_t tickets = bkl_tickets();
    uint64_t start = timer_ticks();
    /* New threads start at kernel-lock depth 1: no other CPU runs them
       while this one holds the lock, and with interrupts off this one is
       not preempted into them before their descriptors are in place. */
    uint64_t flags = irq_save();
    struct thread *first = start_process(relay, sizeof(relay));
    struct thread *second = start_process(relay, sizeof(relay));
    int installed = first != NULL && second != NULL &&
                    thread_fd_set(first, 3, one_in) == 3 &&
                    thread_fd_set(first, 4, two_out) == 4 &&
                    thread_fd_set(second, 3, two_in) == 3 &&
                    thread_fd_set(second, 4, one_out) == 4;

    irq_restore(flags);
    CHECK(installed);
    CHECK(thread_join(first) == 1 && first->exit_code == 0 &&
          first->exit_signal == 0);
    CHECK(thread_join(second) == 1 && second->exit_code == 0 &&
          second->exit_signal == 0);

    /* Background takers: CPU 0's timer callbacks once a tick, the yields
       of lock holders at interrupts, process start and exit. Counted with
       the elapsed ticks, the bound does not depend on the host's speed. */
    uint32_t taken = bkl_tickets() - tickets;
    uint64_t ticks = timer_ticks() - start;

    kprintf("smp: pipe relay took %u lock tickets in %u ticks\n",
            (unsigned)taken, (unsigned)ticks);
    CHECK(taken < ticks + 5000u);
}

static int64_t g_pipe_result;
/* A pipe's worth of bytes, taken from kmalloc by the tests that need it
   (test buffers stay out of .bss, ADR 053). */
static uint8_t *g_pipe_fill;

static void pipe_blocked_reader(void *argument)
{
    uint8_t byte;

    g_pipe_result = file_read(argument, &byte, 1);
}

static void pipe_blocked_writer(void *argument)
{
    g_pipe_result = file_write(argument, "x", 1);
}

static int wait_until_asleep(struct thread *thread)
{
    for (unsigned round = 0; round < 1000u; round++) {
        if (__atomic_load_n(&thread->state, __ATOMIC_ACQUIRE) ==
            THREAD_SLEEPING) {
            return 1;
        }
        thread_sleep_ticks(1);
    }
    return 0;
}

TEST(closing_a_pipe_end_wakes_the_other_side)
{
    struct file *reader = NULL;
    struct file *writer = NULL;
    struct thread *thread;

    /* A reader asleep on an empty pipe sees end of file. */
    CHECK(open_pipe(&reader, &writer));
    g_pipe_result = -1;
    thread = thread_create("pipe-reader", pipe_blocked_reader, reader);
    CHECK(thread != NULL && wait_until_asleep(thread));
    file_close(writer);
    CHECK(thread_join(thread) == 1 && g_pipe_result == 0);
    file_close(reader);

    /* A writer asleep on a full pipe gets EPIPE. */
    g_pipe_fill = kmalloc(PIPE_BUF);
    CHECK(g_pipe_fill != NULL);
    CHECK(open_pipe(&reader, &writer));
    CHECK(file_write(writer, g_pipe_fill, PIPE_BUF) == PIPE_BUF);
    kfree(g_pipe_fill);
    g_pipe_result = -1;
    thread = thread_create("pipe-writer", pipe_blocked_writer, writer);
    CHECK(thread != NULL && wait_until_asleep(thread));
    file_close(reader);
    CHECK(thread_join(thread) == 1 && g_pipe_result == -32);
    file_close(writer);
}

static int wait_until_dead(struct thread *thread, uint64_t ticks)
{
    for (uint64_t round = 0; round < ticks; round++) {
        if (__atomic_load_n(&thread->state, __ATOMIC_ACQUIRE) == THREAD_DEAD) {
            return 1;
        }
        thread_sleep_ticks(1);
    }
    return 0;
}

TEST(pipe_read_returns_what_it_has_without_waiting_for_more)
{
    /* read(3, rsp-1024, 512) == 256, else exit(1); exit(0). The pipe holds
       256 bytes, one piece of sys_read's copy loop: the second piece must
       not wait for bytes that may never come (the writer stays open). */
    static const uint8_t reader[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00, 0xBF, 0x03, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0xB4, 0x24, 0x00, 0xFC, 0xFF, 0xFF,
        0xBA, 0x00, 0x02, 0x00, 0x00, 0x0F, 0x05,
        0x48, 0x3D, 0x00, 0x01, 0x00, 0x00, 0x75, 0x09,
        0xB8, 0x3C, 0x00, 0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05,
        0xB8, 0x3C, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05};
    struct file *in = NULL;
    struct file *out = NULL;

    g_pipe_fill = kmalloc(256);
    CHECK(g_pipe_fill != NULL);
    CHECK(open_pipe(&in, &out));
    CHECK(file_write(out, g_pipe_fill, 256) == 256);
    kfree(g_pipe_fill);

    uint64_t flags = irq_save(); /* see pipe_io_runs_across_cpus... */
    struct thread *thread = start_process(reader, sizeof(reader));
    int installed = thread != NULL && thread_fd_set(thread, 3, in) == 3;

    irq_restore(flags);
    CHECK(installed);

    int returned = wait_until_dead(thread, 2000);

    file_close(out); /* a reader still waiting gets end of file */
    CHECK(thread_join(thread) == 1);
    CHECK(returned && thread->exit_code == 0);
}

struct pipe_waiter {
    struct file *file;
    int64_t result;
};

static void pipe_read_one(void *argument)
{
    struct pipe_waiter *waiter = argument;
    uint8_t byte;

    waiter->result = file_read(waiter->file, &byte, 1);
}

static void pipe_write_one(void *argument)
{
    struct pipe_waiter *waiter = argument;

    waiter->result = file_write(waiter->file, "w", 1);
}

/* Starts two threads running `entry` on `file`, waits until both sleep in
   the pipe, runs `release` (which makes room for both), then gives them
   1000 ticks. Closing `last` afterwards frees one left asleep. */
static int both_proceed(void (*entry)(void *), struct file *file,
                        struct file *other, int reading, struct file *last)
{
    struct pipe_waiter waiters[2] = {{file, -1}, {file, -1}};
    struct thread *threads[2];
    uint8_t two[2];
    int ok = 1;

    for (int index = 0; index < 2; index++) {
        threads[index] = thread_create("pipe-waiter", entry, &waiters[index]);
        if (threads[index] == NULL || !wait_until_asleep(threads[index])) {
            return 0;
        }
    }
    if (reading) {
        ok = file_write(other, "ab", 2) == 2;
    } else {
        ok = file_read(other, two, 2) == 2;
    }
    for (int index = 0; index < 2; index++) {
        ok = wait_until_dead(threads[index], 1000) && ok;
    }
    file_close(last);
    for (int index = 0; index < 2; index++) {
        ok = thread_join(threads[index]) == 1 && waiters[index].result == 1 &&
             ok;
    }
    return ok;
}

TEST(pipe_wakes_every_waiter_that_can_proceed)
{
    struct file *in = NULL;
    struct file *out = NULL;

    /* Two readers asleep on an empty pipe, two bytes written at once: each
       reader gets one, neither waits for the writer to close. */
    CHECK(open_pipe(&in, &out));
    CHECK(both_proceed(pipe_read_one, in, out, 1, out));
    file_close(in);

    /* Two writers asleep on a full pipe, two bytes read at once: each
       writer puts its byte in the room made. */
    g_pipe_fill = kmalloc(PIPE_BUF);
    CHECK(g_pipe_fill != NULL);
    CHECK(open_pipe(&in, &out));
    CHECK(file_write(out, g_pipe_fill, PIPE_BUF) == PIPE_BUF);
    kfree(g_pipe_fill);
    CHECK(both_proceed(pipe_write_one, out, in, 0, in));
    file_close(out);
}

static int is_dead(struct thread *thread)
{
    return __atomic_load_n(&thread->state, __ATOMIC_ACQUIRE) == THREAD_DEAD;
}

TEST(pipe_writes_up_to_pipe_buf_do_not_interleave)
{
    /* getpid; fill rsp-2048 with 1000 copies of its low byte; 200 x
       write(4, rsp-2048, 1000) == 1000, else exit(1); exit(0). Two such
       processes share one pipe: the reader must see whole 1000-byte
       records, each of one byte value (POSIX: writes of at most PIPE_BUF
       bytes are atomic). Without the kernel lock, sys_write's 256-byte
       pieces used to interleave. */
    static const uint8_t writer[] = {
        0xB8, 0x27, 0x00, 0x00, 0x00, 0x0F, 0x05,
        0x48, 0x8D, 0xBC, 0x24, 0x00, 0xF8, 0xFF, 0xFF,
        0xB9, 0xE8, 0x03, 0x00, 0x00, 0xF3, 0xAA,
        0xBB, 0xC8, 0x00, 0x00, 0x00,
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xBF, 0x04, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0xB4, 0x24, 0x00, 0xF8, 0xFF, 0xFF,
        0xBA, 0xE8, 0x03, 0x00, 0x00, 0x0F, 0x05,
        0x48, 0x3D, 0xE8, 0x03, 0x00, 0x00, 0x75, 0x0D,
        0xFF, 0xCB, 0x75, 0xDB,
        0xB8, 0x3C, 0x00, 0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05,
        0xB8, 0x3C, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05};
    struct file *in = NULL;
    struct file *out = NULL;
    uint8_t *drain = kmalloc(PIPE_BUF);

    CHECK(drain != NULL);
    CHECK(open_pipe(&in, &out));
    file_ref(out); /* one reference per process */

    uint64_t flags = irq_save(); /* see pipe_io_runs_across_cpus... */
    struct thread *first = start_process(writer, sizeof(writer));
    struct thread *second = start_process(writer, sizeof(writer));
    int installed = first != NULL && second != NULL &&
                    thread_fd_set(first, 4, out) == 4 &&
                    thread_fd_set(second, 4, out) == 4;

    irq_restore(flags);
    CHECK(installed);

    /* The write ends close only when the processes are reaped, so the
       reader stops at the expected size, or when both died early. */
    uint64_t total = 0;
    uint64_t torn = 0;
    uint8_t record = 0;

    while (total < 400000u) {
        if ((vfs_poll(in->node) & VFS_POLL_IN) == 0) {
            if (is_dead(first) && is_dead(second)) {
                break;
            }
            thread_sleep_ticks(1);
            continue;
        }

        int64_t got = file_read(in, drain, PIPE_BUF);

        if (got <= 0) {
            break;
        }
        for (int64_t index = 0; index < got; index++, total++) {
            if (total % 1000u == 0) {
                record = drain[index];
            } else if (drain[index] != record) {
                torn++;
            }
        }
    }
    kfree(drain);
    file_close(in);
    CHECK(thread_join(first) == 1 && first->exit_code == 0);
    CHECK(thread_join(second) == 1 && second->exit_code == 0);
    CHECK(total == 400000u && torn == 0);
}

static struct waitqueue g_tail_queue = WAITQUEUE_INIT;

static void wait_long(void *argument)
{
    (void)argument;
    waitqueue_wait_until(&g_tail_queue, timer_ticks() + 3000u);
}

static void wait_short(void *argument)
{
    (void)argument;
    waitqueue_wait_until(&g_tail_queue, timer_ticks() + 5u);
}

TEST(timed_out_tail_leaves_the_wait_queue_intact)
{
    /* Queue [A, B]; B times out and removes itself; C queues; one
       wake_all must wake A and C at once. With the tail left NULL, C's
       enqueue unlinked A, which slept on to its own deadline. */
    struct thread *a = thread_create("wait-a", wait_long, NULL);

    CHECK(a != NULL && wait_until_asleep(a));

    struct thread *b = thread_create("wait-b", wait_short, NULL);

    CHECK(b != NULL && wait_until_asleep(b) && wait_until_dead(b, 500));

    struct thread *c = thread_create("wait-c", wait_long, NULL);

    CHECK(c != NULL && wait_until_asleep(c));
    waitqueue_wake_all(&g_tail_queue);

    int a_woke = wait_until_dead(a, 500);
    int c_woke = wait_until_dead(c, 500);

    CHECK(thread_join(a) == 1 && thread_join(b) == 1 && thread_join(c) == 1);
    CHECK(a_woke && c_woke);
    CHECK(waitqueue_length(&g_tail_queue) == 0);
}
