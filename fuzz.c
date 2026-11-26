/* In-kernel system call fuzzer (M12).
 *
 * A thread that owns a user address space issues random system calls
 * through syscall_dispatch(), with interrupts off exactly as SYSCALL leaves
 * them, first as an unprivileged user (uid 1000) then as root. Arguments
 * are drawn to hit edges: small integers and descriptors, all-ones, huge
 * values, pointers into a writable page, into a read-only page, straddling
 * the end of the mapping, into the kernel, non-canonical, and real paths.
 *
 * The run is deterministic for a seed (except for addresses KASLR moves).
 * Calls that would legitimately block forever (exit, execve, fork, sleeps,
 * reads with nothing to read) are skipped: the fuzzer looks for crashes,
 * hangs that are bugs, and leaks, not for a process waiting on a pipe.
 * After both phases it checks that no frame and no kmalloc object leaked.
 *
 * A panic prints the last calls through panic_set_context_hook(). The
 * cmdline word "fuzzlog" prints every call, to replay a hang. */

#include "fuzz.h"

#include <stddef.h>
#include <stdint.h>

#include "devfs.h"
#include "ext2_vnode.h"
#include "file.h"
#include "kmalloc.h"
#include "kprintf.h"
#include "lock.h"
#include "paging.h"
#include "panic.h"
#include "pmm.h"
#include "space.h"
#include "string.h"
#include "syscall.h"
#include "thread.h"
#include "vfs.h"

#define FUZZ_DATA 0x400000ull     /* 4 RW pages: paths, buffers */
#define FUZZ_DATA_PAGES 4u
#define FUZZ_RO 0x404000ull       /* one read-only page */
#define FUZZ_HOLE 0x405000ull     /* unmapped */
#define FUZZ_PAGE 0x1000ull
#define FUZZ_PATH_SLOT 64u
#define FUZZ_HISTORY 16u
#define FUZZ_IO_MAX 65536u
#define FUZZ_MMAP_MAX 0x100000ull
#define FUZZ_LEAK_FRAMES 64u
#define FUZZ_LEAK_OBJECTS 128u

#define WNOHANG 1u
#define FUZZ_O_NONBLOCK 04000u

struct fuzz_call {
    uint64_t iteration;
    uint64_t number;
    uint64_t args[6];
    int64_t result;
};

struct fuzz_state {
    uint64_t rng;
    uint64_t space;
    uint32_t uid;
    uint64_t iterations;
    uint64_t done;
    uint64_t skipped;
    int log_every_call;
};

static struct fuzz_call g_history[FUZZ_HISTORY];
static unsigned g_history_next;

/* Every syscall number the kernel dispatches (src/syscall.h). */
static const uint16_t g_known[] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    20, 21, 22, 23, 24, 25, 28, 32, 33, 39, 41, 42, 43, 44, 45, 46, 47, 48,
    49, 50, 51, 52, 53, 54, 55, 61, 62, 63, 72, 74, 75, 77, 78, 79, 80, 81,
    82, 83, 84, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100,
    102, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116,
    117, 118, 119, 120, 131, 137, 138, 157, 158, 160, 162, 186, 200, 201,
    202, 217, 218, 219, 228, 229, 234, 257, 258, 262, 263, 264, 267, 269,
    318, 332,
};

/* Calls that end or replace the calling thread, or sleep by design. */
static int fuzz_denied(uint64_t number)
{
    switch (number) {
    case 34:  /* pause */
    case 35:  /* nanosleep */
    case 56:  /* clone */
    case 57:  /* fork */
    case 58:  /* vfork */
    case 59:  /* execve */
    case 60:  /* exit */
    case 130: /* rt_sigsuspend */
    case 231: /* exit_group */
    case 322: /* execveat */
        return 1;
    default:
        return 0;
    }
}

static const char *const g_paths[] = {
    "/tmp/f0", "/tmp/f1", "/tmp/f2", "/tmp/f3", "/dev/null", "/dev/zero",
    "/dev/console", "/", "/tmp", "/mnt", "/mnt/fz", "/init", "/etc",
    "/etc/ssl", ".", "..", "", "/tmp/../tmp/f0", "//tmp///f1", "/nonexistent",
};

#define FUZZ_PATH_COUNT (sizeof(g_paths) / sizeof(g_paths[0]))

static uint64_t fuzz_next(struct fuzz_state *state)
{
    /* xorshift64* */
    uint64_t x = state->rng;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state->rng = x;
    return x * 0x2545F4914F6CDD1Dull;
}

static void fuzz_put(struct fuzz_state *state, uint64_t address,
                     const void *data, uint64_t length)
{
    uint64_t physical = space_translate(state->space, address);

    if (physical != 0) {
        memcpy((uint8_t *)(uintptr_t)(paging_hhdm_offset() + physical), data,
               length);
    }
}

/* Puts the scratch pages back (the fuzzer may unmap or protect them) and
   rewrites the path table and a random buffer. */
static void fuzz_refresh(struct fuzz_state *state)
{
    for (unsigned page = 0; page < FUZZ_DATA_PAGES; page++) {
        uint64_t address = FUZZ_DATA + page * FUZZ_PAGE;

        if (space_translate(state->space, address) == 0) {
            (void)space_alloc_page(state->space, address,
                                   PAGING_WRITE | PAGING_NX);
        } else {
            (void)space_protect(state->space, address,
                                PAGING_WRITE | PAGING_NX | PAGING_USER);
        }
    }
    if (space_translate(state->space, FUZZ_RO) == 0) {
        (void)space_alloc_page(state->space, FUZZ_RO, PAGING_NX);
    } else {
        (void)space_protect(state->space, FUZZ_RO, PAGING_NX | PAGING_USER);
    }
    paging_flush_tlb();

    for (unsigned index = 0; index < FUZZ_PATH_COUNT; index++) {
        fuzz_put(state, FUZZ_DATA + index * FUZZ_PATH_SLOT, g_paths[index],
                 strlen(g_paths[index]) + 1);
    }

    /* Page 2: random bytes, read as structures (sockaddr, timespec, ...).
       Page 3 ends without a NUL: a string that runs into the hole. */
    uint8_t noise[256];

    for (unsigned chunk = 0; chunk < FUZZ_PAGE / sizeof(noise); chunk++) {
        for (unsigned index = 0; index < sizeof(noise); index++) {
            noise[index] = (uint8_t)fuzz_next(state);
        }
        fuzz_put(state, FUZZ_DATA + 2 * FUZZ_PAGE + chunk * sizeof(noise),
                 noise, sizeof(noise));
    }
    memset(noise, 'A', sizeof(noise));
    for (unsigned chunk = 0; chunk < FUZZ_PAGE / sizeof(noise); chunk++) {
        fuzz_put(state, FUZZ_DATA + 3 * FUZZ_PAGE + chunk * sizeof(noise),
                 noise, sizeof(noise));
    }
}

static uint64_t fuzz_arg(struct fuzz_state *state)
{
    uint64_t r = fuzz_next(state);

    switch ((r >> 8) % 17) {
    case 0:
        return 0;
    case 1:
        return r % 8;                        /* small, standard fds */
    case 2:
        return r % 64;                       /* fds, flags */
    case 3:
        return (uint64_t)-1;
    case 4:
        return 0xFFFFFFFFull;
    case 5:
        return fuzz_next(state);             /* anything */
    case 6:
        return FUZZ_DATA + (r % (FUZZ_DATA_PAGES * FUZZ_PAGE));
    case 7:                                  /* straddles the hole */
        return FUZZ_RO + FUZZ_PAGE - 1 - (r % 32);
    case 8:
        return FUZZ_RO + (r % FUZZ_PAGE);    /* read-only */
    case 9:                                  /* kernel memory */
        return (r & 1) ? (uint64_t)(uintptr_t)&g_history
                       : paging_hhdm_offset() + (r % 0x100000);
    case 10:
        return 0x0000800000000000ull + (r % 0x1000); /* non-canonical */
    case 11:
        return 1ull << (r % 64);
    case 12:                                 /* a real path */
        return FUZZ_DATA + (r % FUZZ_PATH_COUNT) * FUZZ_PATH_SLOT;
    case 13:
        return r % 4097;                     /* sizes */
    case 14:
        return 0x7FFFFFFFFFFFFFFFull;
    case 15:
        return FUZZ_DATA + 2 * FUZZ_PAGE + (r % 256); /* random structure */
    default:
        return FUZZ_HOLE + (r % FUZZ_PAGE);  /* unmapped */
    }
}

/* Prepares an I/O call on `fd`. Nodes that can block (pipes, console,
   sockets: they have a poll operation) are switched to O_NONBLOCK, so a
   call that would wait returns -EAGAIN -- which exercises the non-blocking
   paths too. Returns 1 when the call must be skipped: the console
   fallbacks of descriptors 0..2 (a read there waits for the keyboard) and
   writes to the console (random bytes on the serial line are noise). */
static int fuzz_prepare_io(struct thread *self, uint64_t fd, unsigned want)
{
    struct file *file = thread_fd_get(self, fd);

    if (file == NULL) {
        return fd <= 2;
    }
    if (file->node == NULL) {
        return 0;
    }
    if (want == VFS_POLL_OUT && file->node == devfs_console()) {
        return 1;
    }
    if (file->node->ops != NULL && file->node->ops->poll != NULL) {
        file->flags |= FUZZ_O_NONBLOCK;
    }
    return 0;
}

static void fuzz_print_history(void)
{
    kprintf("fuzz: last calls (oldest first):\n");
    for (unsigned offset = 0; offset < FUZZ_HISTORY; offset++) {
        const struct fuzz_call *call =
            &g_history[(g_history_next + offset) % FUZZ_HISTORY];

        if (call->number == 0 && call->iteration == 0) {
            continue;
        }
        kprintf("  #%llu nr=%llu (%llx, %llx, %llx, %llx, %llx, %llx) -> %lld\n",
                (unsigned long long)call->iteration,
                (unsigned long long)call->number,
                (unsigned long long)call->args[0],
                (unsigned long long)call->args[1],
                (unsigned long long)call->args[2],
                (unsigned long long)call->args[3],
                (unsigned long long)call->args[4],
                (unsigned long long)call->args[5],
                (long long)call->result);
    }
}

static void fuzz_body(void *argument)
{
    struct fuzz_state *state = argument;
    struct thread *self = thread_current();

    self->uid = self->euid = self->suid = state->uid;
    self->gid = self->egid = self->sgid = state->uid;

    for (state->done = 0; state->done < state->iterations; state->done++) {
        if (state->done % 64 == 0) {
            fuzz_refresh(state);
        }
        if (state->done != 0 && state->done % 10000 == 0) {
            kprintf("fuzz: uid %u, %llu calls\n", state->uid,
                    (unsigned long long)state->done);
        }

        uint64_t pick = fuzz_next(state);
        uint64_t number = (pick % 8 == 0)
                              ? fuzz_next(state) % 512
                              : g_known[fuzz_next(state) %
                                        (sizeof(g_known) / sizeof(g_known[0]))];
        struct syscall_frame frame;

        if (fuzz_denied(number)) {
            state->skipped++;
            continue;
        }
        memset(&frame, 0, sizeof(frame));
        frame.rax = number;
        frame.rdi = fuzz_arg(state);
        frame.rsi = fuzz_arg(state);
        frame.rdx = fuzz_arg(state);
        frame.r10 = fuzz_arg(state);
        frame.r8 = fuzz_arg(state);
        frame.r9 = fuzz_arg(state);

        /* Clamps that keep a call bounded without changing its kind. */
        switch (number) {
        case 0:  /* read */
        case 17: /* pread64 */
            if (fuzz_prepare_io(self, frame.rdi, VFS_POLL_IN)) {
                state->skipped++;
                continue;
            }
            frame.rdx %= FUZZ_IO_MAX;
            break;
        case 1:  /* write */
        case 18: /* pwrite64 */
            if (fuzz_prepare_io(self, frame.rdi, VFS_POLL_OUT)) {
                state->skipped++;
                continue;
            }
            frame.rdx %= FUZZ_IO_MAX;
            break;
        case 43: /* accept */
        case 45: /* recvfrom */
        case 288: /* accept4 */
            if (fuzz_prepare_io(self, frame.rdi, VFS_POLL_IN)) {
                state->skipped++;
                continue;
            }
            frame.rdx %= FUZZ_IO_MAX;
            break;
        case 44: /* sendto */
            if (fuzz_prepare_io(self, frame.rdi, VFS_POLL_OUT)) {
                state->skipped++;
                continue;
            }
            frame.rdx %= FUZZ_IO_MAX;
            break;
        case 7: /* poll: never wait */
            frame.rdx = 0;
            break;
        case 9: /* mmap */
            frame.rsi %= FUZZ_MMAP_MAX + 1;
            break;
        case 61: /* wait4 */
            frame.rdx |= WNOHANG;
            break;
        case 318: /* getrandom */
            frame.rsi %= 4097;
            break;
        default:
            break;
        }

        struct fuzz_call *call = &g_history[g_history_next];

        g_history_next = (g_history_next + 1) % FUZZ_HISTORY;
        call->iteration = state->done;
        call->number = number;
        call->args[0] = frame.rdi;
        call->args[1] = frame.rsi;
        call->args[2] = frame.rdx;
        call->args[3] = frame.r10;
        call->args[4] = frame.r8;
        call->args[5] = frame.r9;
        call->result = 0;
        if (state->log_every_call) {
            kprintf("fuzz: #%llu nr=%llu %llx %llx %llx %llx\n",
                    (unsigned long long)state->done,
                    (unsigned long long)number,
                    (unsigned long long)frame.rdi,
                    (unsigned long long)frame.rsi,
                    (unsigned long long)frame.rdx,
                    (unsigned long long)frame.r10);
        }

        /* SYSCALL enters the kernel with IF clear (SFMASK): so must the
           fuzzer, or it would test paths no real program can reach. */
        uint64_t flags = irq_save();

        syscall_dispatch(&frame);
        irq_restore(flags);
        call->result = (int64_t)frame.rax;
    }
}

static int fuzz_phase(uint64_t seed, uint32_t uid, uint64_t iterations,
                      int log_every_call)
{
    static struct fuzz_state state;
    uint64_t space = space_create();

    if (space == 0) {
        return 0;
    }
    memset(&state, 0, sizeof(state));
    state.rng = seed | 1u;
    state.space = space;
    state.uid = uid;
    state.iterations = iterations;
    state.log_every_call = log_every_call;

    struct thread *thread = thread_create_in("fuzz", fuzz_body, &state, space);

    if (thread == NULL || thread_join(thread) != 1) {
        kprintf("fuzz: phase uid %u did not complete\n", uid);
        return 0;
    }
    kprintf("fuzz: uid %u done, %llu calls, %llu skipped\n", uid,
            (unsigned long long)state.done,
            (unsigned long long)state.skipped);
    return state.done == iterations;
}

/* Files the fuzzer created in /tmp (under any name: it chdirs there and
   uses random bytes as relative paths) outlive the reap; they are state,
   not leaks, and are removed before counting. */
static void fuzz_cleanup(void)
{
    struct vfs_node *tmp = vfs_lookup("/tmp");
    uint8_t *entries = kmalloc(1024);

    if (tmp == NULL || entries == NULL) {
        kfree(entries);
        return;
    }
    for (unsigned pass = 0; pass < 64; pass++) {
        int64_t got = vfs_readdir(tmp, 0, entries, 1024);
        int removed = 0;

        if (got <= 0) {
            break;
        }
        for (int64_t cursor = 0; cursor < got;) {
            struct linux_dirent64 *entry =
                (struct linux_dirent64 *)(entries + cursor);

            if (entry->d_reclen == 0) {
                break;
            }
            if (vfs_unlink(tmp, entry->d_name) == 0) {
                removed = 1;
            }
            cursor += entry->d_reclen;
        }
        if (!removed) {
            break;
        }
    }
    kfree(entries);
}

int fuzz_run(uint64_t seed, uint64_t iterations, int log_every_call,
             int root_only)
{
    uint64_t frames_before = pmm_frames_free();
    uint64_t objects_before = kmalloc_live_objects();
    unsigned vnodes_before = ext2_vnode_cached();
    int ok;

    kprintf("fuzz: seed 0x%llx, %llu calls per phase\n",
            (unsigned long long)seed, (unsigned long long)iterations);
    panic_set_context_hook(fuzz_print_history);

    ok = root_only ? 1 : fuzz_phase(seed, 1000, iterations, log_every_call);
    ok = fuzz_phase(seed ^ 0x9e3779b97f4a7c15ull, 0, iterations / 2,
                    log_every_call) && ok;
    fuzz_cleanup();
    panic_set_context_hook(NULL);

    uint64_t frames_after = pmm_frames_free();
    uint64_t objects_after = kmalloc_live_objects();
    int64_t frames_lost = (int64_t)frames_before - (int64_t)frames_after;
    /* ext2 has no unlink yet: files the fuzzer created on /mnt stay, with
       their cached vnode (two objects each). That growth is accounted. */
    int64_t vnode_objects = 2 * ((int64_t)ext2_vnode_cached() -
                                 (int64_t)vnodes_before);
    int64_t objects_kept = (int64_t)objects_after - (int64_t)objects_before -
                           vnode_objects;

    kprintf("fuzz: frames lost %lld, kmalloc objects kept %lld "
            "(ext2 vnode objects %lld accounted)\n",
            (long long)frames_lost, (long long)objects_kept,
            (long long)vnode_objects);
    if (frames_lost > (int64_t)FUZZ_LEAK_FRAMES) {
        kprintf("fuzz: FAIL, frames leaked\n");
        ok = 0;
    }
    if (objects_kept > (int64_t)FUZZ_LEAK_OBJECTS) {
        kprintf("fuzz: FAIL, kmalloc objects leaked\n");
        ok = 0;
    }
    kprintf("fuzz: %s\n", ok ? "pass" : "fail");
    return ok;
}
