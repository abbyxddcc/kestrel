/* Regression tests for the security fixes of 2026-11-25.
 *
 * Each test names the hole it closes. They exercise the real code paths:
 * user copies against real page tables, syscalls dispatched from a thread
 * that owns a user address space, the TCP state machine fed crafted
 * segments, and ext2 mounted from a crafted in-memory disk. */

#include <stddef.h>
#include <stdint.h>

#include "block.h"
#include "elf.h"
#include "exec.h"
#include "ext2.h"
#include "ext2_vnode.h"
#include "file.h"
#include "net.h"
#include "paging.h"
#include "pci.h"
#include "pmm.h"
#include "socket.h"
#include "space.h"
#include "string.h"
#include "syscall.h"
#include "test.h"
#include "thread.h"
#include "timer.h"
#include "tmpfs.h"
#include "tls_buffer.h"
#include "vfs.h"

#define SEC_DATA 0x400000ull     /* RW scratch page */
#define SEC_RO 0x401000ull       /* read-only page */
#define SEC_PROT 0x402000ull     /* page whose rights mprotect changes */
#define SEC_STRING 0x403000ull   /* page for exec strings */
#define SEC_STRING2 0x404000ull  /* next page, left unmapped on purpose */

#define E2BIG_ 7
#define EBADF_ 9
#define ENOMEM_ 12
#define EACCES_ 13
#define EFAULT_ 14
#define EINVAL_ 22
#define EMFILE_ 24
#define ESRCH_ 3
#define ENOSYS_ 38

static void put_user(uint64_t space, uint64_t address, const void *data,
                     uint64_t length)
{
    uint64_t physical = space_translate(space, address);
    uint8_t *page = (uint8_t *)(uintptr_t)(paging_hhdm_offset() + physical);

    memcpy(page, data, length);
}

/* ---------- user copies ---------- */

TEST(space_copy_out_refuses_read_only_pages)
{
    uint64_t space = space_create();
    uint8_t byte = 0x77;
    uint8_t back = 0;

    CHECK(space != 0);
    /* Read-only, non-executable user page. */
    CHECK(space_alloc_page(space, SEC_RO, PAGING_NX) != 0);
    CHECK(space_alloc_page(space, SEC_DATA, PAGING_WRITE | PAGING_NX) != 0);

    CHECK(space_copy_in(space, &back, SEC_RO, 1) == 1);
    CHECK(space_copy_out(space, SEC_RO, &byte, 1) == 0);
    CHECK(space_copy_in(space, &back, SEC_RO, 1) == 1 && back == 0);

    CHECK(space_copy_out(space, SEC_DATA, &byte, 1) == 1);
    CHECK(space_copy_in(space, &back, SEC_DATA, 1) == 1 && back == 0x77);

    /* A range that starts writable and runs into the read-only page fails
       as a whole. */
    uint8_t two[2] = {1, 2};
    CHECK(space_copy_out(space, SEC_RO - 1, two, 2) == 0);

    /* Kernel addresses are never user memory. */
    CHECK(space_copy_in(space, &back, 0xffff800000000000ull, 1) == 0);
    CHECK(space_copy_in(space, &back, 0x0000800000000000ull, 1) == 0);

    space_destroy(space);
}

TEST(space_protect_keeps_wx_and_supports_prot_none)
{
    uint64_t space = space_create();
    uint8_t back;

    CHECK(space != 0);
    CHECK(space_alloc_page(space, SEC_PROT, PAGING_WRITE | PAGING_NX) != 0);

    CHECK(space_protect(space, SEC_PROT, PAGING_WRITE) == 0); /* W+X */
    CHECK(space_protect(space, SEC_PROT, PAGING_USER) == 1);  /* R+X */
    CHECK((space_flags(space, SEC_PROT) & PAGING_WRITE) == 0);
    CHECK((space_flags(space, SEC_PROT) & PAGING_NX) == 0);

    /* PROT_NONE: no USER bit, so even the kernel's user copies refuse it. */
    CHECK(space_protect(space, SEC_PROT, PAGING_NX) == 1);
    CHECK(space_copy_in(space, &back, SEC_PROT, 1) == 0);

    CHECK(space_protect(space, SEC_PROT + 0x1000, PAGING_USER) == 0);
    CHECK(space_protect(space, 0xffff800000000000ull, PAGING_USER) == 0);
    space_destroy(space);
}

TEST(space_unmap_range_skips_holes)
{
    uint64_t space = space_create();
    uint64_t far = 0x00007f0000000000ull;
    uint64_t start = timer_ticks();

    CHECK(space != 0);
    CHECK(space_alloc_page(space, SEC_DATA, PAGING_WRITE | PAGING_NX) != 0);
    CHECK(space_alloc_page(space, far, PAGING_WRITE | PAGING_NX) != 0);

    /* Almost the whole user half: 2^35 pages if walked one by one. */
    CHECK(space_unmap_range(space, 0x1000, far + 0x1000 - 0x1000) == 2);
    CHECK(space_translate(space, SEC_DATA) == 0);
    CHECK(space_translate(space, far) == 0);
    CHECK(timer_ticks() - start < 1000); /* well under a second */

    CHECK(space_unmap_range(space, 0x7ffffffff000ull, 0x2000) == 0);
    space_destroy(space);
}

/* ---------- execve argument copy ---------- */

TEST(exec_strings_never_overrun_the_pool)
{
    uint64_t space = space_create();
    char long_string[201];
    uint64_t vector[3];
    const char *out[8];
    uint64_t used;

    CHECK(space != 0);
    CHECK(space_alloc_page(space, SEC_DATA, PAGING_WRITE | PAGING_NX) != 0);
    CHECK(space_alloc_page(space, SEC_STRING, PAGING_WRITE | PAGING_NX) != 0);

    memset(long_string, 'A', 200);
    long_string[200] = '\0';
    put_user(space, SEC_STRING, long_string, sizeof(long_string));
    vector[0] = SEC_STRING;
    vector[1] = 0;
    put_user(space, SEC_DATA, vector, 2 * sizeof(uint64_t));

    /* A pool too small for the string: refused, and nothing written past
       its end (the old loop overran the pool without bound). */
    char pool[96];

    memset(pool, 0x5C, sizeof(pool));
    used = 0;
    CHECK(exec_read_user_strings(space, SEC_DATA, pool, 64, &used, out, 8) ==
          -E2BIG_);
    for (unsigned index = 64; index < sizeof(pool); index++) {
        CHECK(pool[index] == 0x5C);
    }

    /* Big enough: the copy is exact (no stray byte every 64 characters). */
    char big[512];

    used = 0;
    CHECK(exec_read_user_strings(space, SEC_DATA, big, sizeof(big), &used,
                                 out, 8) == 0);
    CHECK(out[0] != NULL && out[1] == NULL);
    CHECK(strlen(out[0]) == 200);
    for (unsigned index = 0; index < 200; index++) {
        CHECK(out[0][index] == 'A');
    }
    CHECK(used == 201);

    /* A second vector appends instead of overwriting the first (argv used
       to be clobbered by envp). */
    const char *env[8];

    put_user(space, SEC_STRING + 512, "PATH=/bin", 10);
    vector[0] = SEC_STRING + 512;
    vector[1] = 0;
    put_user(space, SEC_DATA + 64, vector, 2 * sizeof(uint64_t));
    CHECK(exec_read_user_strings(space, SEC_DATA + 64, big, sizeof(big),
                                 &used, env, 8) == 0);
    CHECK(strcmp(env[0], "PATH=/bin") == 0);
    CHECK(strlen(out[0]) == 200 && out[0][0] == 'A');

    /* A string that ends two bytes before an unmapped page is valid. */
    put_user(space, SEC_STRING + 0xFFD, "hi", 3);
    vector[0] = SEC_STRING + 0xFFD;
    vector[1] = 0;
    put_user(space, SEC_DATA + 128, vector, 2 * sizeof(uint64_t));
    used = 0;
    CHECK(exec_read_user_strings(space, SEC_DATA + 128, big, sizeof(big),
                                 &used, out, 8) == 0);
    CHECK(strcmp(out[0], "hi") == 0);

    space_destroy(space);
}

/* ---------- ELF loader ---------- */

static void build_tiny_elf(uint8_t *image, uint32_t flags, uint64_t memsz)
{
    memset(image, 0, 0x100);
    image[0] = 0x7F;
    image[1] = 'E';
    image[2] = 'L';
    image[3] = 'F';
    image[4] = 2; /* ELFCLASS64 */
    image[5] = 1; /* little endian */
    image[6] = 1; /* EV_CURRENT */
    *(uint16_t *)(image + 16) = 2;      /* ET_EXEC */
    *(uint16_t *)(image + 18) = 62;     /* EM_X86_64 */
    *(uint32_t *)(image + 20) = 1;
    *(uint64_t *)(image + 24) = 0x400078; /* entry */
    *(uint64_t *)(image + 32) = 64;       /* phoff */
    *(uint16_t *)(image + 54) = 56;       /* phentsize */
    *(uint16_t *)(image + 56) = 1;        /* phnum */

    uint8_t *ph = image + 64;

    *(uint32_t *)(ph + 0) = 1; /* PT_LOAD */
    *(uint32_t *)(ph + 4) = flags;
    *(uint64_t *)(ph + 8) = 0;
    *(uint64_t *)(ph + 16) = 0x400000;
    *(uint64_t *)(ph + 32) = 0x80;
    *(uint64_t *)(ph + 40) = memsz;
    image[0x78] = 0xF4; /* hlt */
}

TEST(elf_loader_refuses_wx_and_oversized_segments)
{
    uint64_t physical = pmm_alloc_frame();
    struct elf_image image;

    CHECK(physical != 0);
    uint8_t *elf = (uint8_t *)(uintptr_t)(paging_hhdm_offset() + physical);

    build_tiny_elf(elf, 0x5 /* R+X */, 0x80);
    uint64_t space = space_create();
    CHECK(space != 0);
    CHECK(elf_load(space, elf, 0x100, &image) == 1);
    space_destroy(space);

    build_tiny_elf(elf, 0x7 /* R+W+X */, 0x80);
    space = space_create();
    CHECK(elf_load(space, elf, 0x100, &image) == 0);
    space_destroy(space);

    /* 4 GiB of memsz from a 256-byte file: refused before a single frame
       is taken. */
    uint64_t free_before = pmm_frames_free();

    build_tiny_elf(elf, 0x5, 0x100000000ull);
    space = space_create();
    CHECK(elf_load(space, elf, 0x100, &image) == 0);
    space_destroy(space);
    CHECK(pmm_frames_free() == free_before);

    pmm_free_frame(physical);
}

/* ---------- syscalls from a thread that owns a user space ---------- */

struct syscall_probe {
    uint64_t space;
    long r[32];
};

static long probe_call(uint64_t number, uint64_t a, uint64_t b, uint64_t c,
                       uint64_t d)
{
    struct syscall_frame frame;

    memset(&frame, 0, sizeof(frame));
    frame.rax = number;
    frame.rdi = a;
    frame.rsi = b;
    frame.rdx = c;
    frame.r10 = d;
    /* As SYSCALL leaves it: interrupts off. A syscall run with IF set is
       preemptible anywhere, and with several CPUs another kernel path then
       runs in the middle of it (it corrupted a slab in the socket test). */
    uint64_t flags = irq_save();

    syscall_dispatch(&frame);
    irq_restore(flags);
    return (long)frame.rax;
}

static void probe_body(void *argument)
{
    struct syscall_probe *probe = argument;
    uint64_t space = probe->space;
    uint8_t byte = 0;

    long fd = probe_call(SYS_OPEN, SEC_DATA + 0, 0 /* O_RDONLY */, 0, 0);
    probe->r[0] = fd;
    probe->r[1] = probe_call(SYS_FCNTL, (uint64_t)fd, 4 /* F_SETFL */,
                             0x2 | 02000 /* O_RDWR|O_APPEND */, 0);
    probe->r[2] = probe_call(SYS_FCNTL, (uint64_t)fd, 3 /* F_GETFL */, 0, 0);
    probe->r[3] = probe_call(SYS_WRITE, (uint64_t)fd, SEC_DATA, 1, 0);
    probe->r[4] = probe_call(SYS_FTRUNCATE, (uint64_t)fd, 0, 0, 0);

    long zero = probe_call(SYS_OPEN, SEC_DATA + 16, 0, 0, 0);
    probe->r[5] = probe_call(SYS_READ, (uint64_t)zero, SEC_RO, 16, 0);
    (void)space_copy_in(space, &byte, SEC_RO, 1);
    probe->r[6] = byte;

    probe->r[7] = probe_call(SYS_MPROTECT, SEC_PROT, 0x1000, 0x1 /* R */, 0);
    probe->r[8] = (long)(space_flags(space, SEC_PROT) & PAGING_WRITE);
    probe->r[9] = probe_call(SYS_MPROTECT, SEC_PROT, 0x1000, 0x7, 0);
    probe->r[10] = probe_call(SYS_MPROTECT, 0x500000, 0x1000, 0x1, 0);

    uint64_t before = timer_ticks();
    probe->r[11] = probe_call(SYS_MUNMAP, 0x600000,
                              0x00007f0000000000ull - 0x600000, 0, 0);
    probe->r[12] = (long)(timer_ticks() - before);
    probe->r[13] = probe_call(SYS_MMAP, 0, 0x1000, 0x2 | 0x4,
                              0x02 | 0x20 /* PRIVATE|ANONYMOUS */);

    probe->r[14] = probe_call(SYS_PIPE, SEC_DATA + 64, 0, 0, 0);
    {
        uint8_t guard[8];

        (void)space_copy_in(space, guard, SEC_DATA + 72, sizeof(guard));
        probe->r[15] = 1;
        for (unsigned index = 0; index < sizeof(guard); index++) {
            if (guard[index] != 0xAA) {
                probe->r[15] = 0;
            }
        }
    }

    probe->r[16] = probe_call(SYS_BIND, 1000, SEC_DATA + 192, 16, 0);
    probe->r[17] = probe_call(SYS_BIND, (uint64_t)-3, SEC_DATA + 192, 16, 0);
    probe->r[18] = probe_call(SYS_POLL, SEC_DATA + 128, 1, 0, 0);
    {
        struct pollfd pfd;

        (void)space_copy_in(space, &pfd, SEC_DATA + 128, sizeof(pfd));
        probe->r[19] = pfd.revents;
    }
    probe->r[20] = probe_call(SYS_POLL, SEC_DATA + 128, 129, 0, 0);

    /* getdents64 advances: a directory listing terminates. */
    long dir = probe_call(SYS_OPEN, SEC_DATA + 32, 0200000 /* O_DIRECTORY */,
                          0, 0);
    probe->r[21] = dir;
    long calls = 0;
    long got;

    do {
        got = probe_call(217 /* getdents64 */, (uint64_t)dir, SEC_DATA + 1024,
                         1024, 0);
        calls++;
    } while (got > 0 && calls < 64);
    probe->r[22] = got;
    probe->r[23] = calls;

    /* Exhausting the table yields EMFILE, not a leaked reference. */
    long last = 0;

    for (int index = 0; index < 64; index++) {
        last = probe_call(SYS_DUP, (uint64_t)fd, 0, 0, 0);
        if (last < 0) {
            break;
        }
    }
    probe->r[24] = last;

    uint64_t pid = thread_current()->pid;

    probe->r[25] = probe_call(SYS_KILL, pid, 0, 0, 0);
    probe->r[26] = probe_call(SYS_KILL, 999999, 0, 0, 0);
    probe->r[27] = probe_call(SYS_KILL, pid, 9, 0, 0);

    /* Opening a directory for writing stays refused. */
    probe->r[28] = probe_call(SYS_OPEN, SEC_DATA + 32, 0x2, 0, 0);
}

TEST(syscalls_enforce_access_and_bounds)
{
    static struct syscall_probe probe;
    uint64_t space = space_create();

    CHECK(space != 0);
    CHECK(space_alloc_page(space, SEC_DATA, PAGING_WRITE | PAGING_NX) != 0);
    CHECK(space_alloc_page(space, SEC_RO, PAGING_NX) != 0);
    CHECK(space_alloc_page(space, SEC_PROT, PAGING_WRITE | PAGING_NX) != 0);

    uint8_t pattern[16];

    memset(pattern, 0x5A, sizeof(pattern));
    put_user(space, SEC_RO, pattern, sizeof(pattern));
    put_user(space, SEC_DATA + 0, "/dev/null", 10);
    put_user(space, SEC_DATA + 16, "/dev/zero", 10);
    put_user(space, SEC_DATA + 32, "/", 2);
    memset(pattern, 0xAA, sizeof(pattern));
    put_user(space, SEC_DATA + 64, pattern, 16); /* pipe fds + guard */

    struct pollfd pfd = {.fd = 1000, .events = POLLIN, .revents = 0};

    put_user(space, SEC_DATA + 128, &pfd, sizeof(pfd));

    memset(&probe, 0, sizeof(probe));
    probe.space = space;

    struct thread *thread = thread_create_in("sec-probe", probe_body, &probe,
                                             space);

    CHECK(thread != NULL);
    CHECK(thread_join(thread) == 1); /* reaping destroys the space */

    CHECK(probe.r[0] >= 3);
    CHECK(probe.r[1] == 0);
    CHECK((probe.r[2] & 0x3) == 0);       /* still O_RDONLY */
    CHECK((probe.r[2] & 02000) != 0);     /* O_APPEND did change */
    CHECK(probe.r[3] == -EBADF_);
    CHECK(probe.r[4] == -EINVAL_);
    CHECK(probe.r[5] == -EFAULT_);        /* read into a read-only page */
    CHECK(probe.r[6] == 0x5A);
    CHECK(probe.r[7] == 0);
    CHECK(probe.r[8] == 0);
    CHECK(probe.r[9] == -EACCES_);
    CHECK(probe.r[10] == -ENOMEM_);
    CHECK(probe.r[11] == 0);
    CHECK(probe.r[12] < 1000);
    CHECK(probe.r[13] == -EACCES_);
    CHECK(probe.r[14] == 0);
    CHECK(probe.r[15] == 1);              /* pipe wrote 8 bytes, not 16 */
    CHECK(probe.r[16] == -EBADF_);
    CHECK(probe.r[17] == -EBADF_);
    CHECK(probe.r[18] == 1);
    CHECK(probe.r[19] == POLLNVAL);
    CHECK(probe.r[20] == -EINVAL_);
    CHECK(probe.r[21] >= 3);
    CHECK(probe.r[22] == 0);
    CHECK(probe.r[23] >= 2 && probe.r[23] < 64);
    CHECK(probe.r[24] == -EMFILE_);
    CHECK(probe.r[25] == 0);
    CHECK(probe.r[26] == -ESRCH_);
    CHECK(probe.r[27] == -ENOSYS_);
    CHECK(probe.r[28] < 0);
}

/* ---------- TCP ---------- */

static void tcp_segment(struct tcp_cb *cb, uint8_t flags, uint32_t sequence,
                        uint32_t acknowledgement, const uint8_t *data,
                        uint16_t length)
{
    static uint8_t buffer[sizeof(struct tcp_hdr) + 64];
    struct ipv4_hdr ip;
    struct tcp_hdr *tcp = (struct tcp_hdr *)buffer;

    memset(&ip, 0, sizeof(ip));
    ip.ver_ihl = 0x45;
    ip.src = __builtin_bswap32(cb->remote_ip);
    ip.dst = __builtin_bswap32(cb->local_ip);
    memset(buffer, 0, sizeof(buffer));
    tcp->src_port = __builtin_bswap16(cb->remote_port);
    tcp->dst_port = __builtin_bswap16(cb->local_port);
    tcp->seq_num = __builtin_bswap32(sequence);
    tcp->ack_num = __builtin_bswap32(acknowledgement);
    tcp->data_offset = 5u << 4;
    tcp->flags = flags;
    tcp->window = __builtin_bswap16(4096);
    if (length > 64) {
        length = 64;
    }
    if (data != NULL) {
        memcpy(buffer + sizeof(*tcp), data, length);
    }
    tcp_process(cb, tcp, (uint16_t)(sizeof(*tcp) + length), &ip);
}

TEST(tcp_rejects_blind_resets_and_syns)
{
    struct tcp_cb *cb = tcp_alloc();

    CHECK(cb != NULL);
    cb->local_ip = 0x0A00020Fu;
    cb->local_port = 5555;
    cb->remote_ip = 0x0A000202u;
    cb->remote_port = 80;
    cb->rcv_nxt = 100000;
    cb->rcv_wnd = 1000;
    cb->snd_una = 500000;
    cb->snd_nxt = 500000;
    cb->state = TCP_ESTABLISHED;

    /* Far outside the window: ignored. */
    tcp_segment(cb, TCP_RST, 900000, 0, NULL, 0);
    CHECK(cb->state == TCP_ESTABLISHED);

    /* SYN on an established connection: challenge ACK, no teardown. */
    tcp_segment(cb, TCP_SYN, 100000, 0, NULL, 0);
    CHECK(cb->state == TCP_ESTABLISHED);

    /* Data beyond the advertised window is not queued: it used to fill the
       shared out-of-order queue. Inside the window it is. The window is set
       here rather than taken from the challenge ACK above, which the rate
       limiter (RFC 5961 section 7) may legitimately have suppressed. */
    cb->rcv_wnd = 65535u;
    tcp_segment(cb, TCP_ACK, 100000 + 70000, 500000, (const uint8_t *)"x", 1);
    CHECK(cb->ooo_count == 0);
    tcp_segment(cb, TCP_ACK, 100000 + 5000, 500000, (const uint8_t *)"y", 1);
    CHECK(cb->ooo_count == 1);

    /* An ACK for data never sent does not move the window. */
    uint32_t window = cb->snd_wnd;

    tcp_segment(cb, TCP_ACK, 100000, 900000, NULL, 0);
    CHECK(cb->snd_wnd == window && cb->snd_una == 500000);

    /* The exact sequence number resets. */
    tcp_segment(cb, TCP_RST, 100000, 0, NULL, 0);
    CHECK(cb->state == TCP_CLOSED);
    CHECK(cb->in_use == 1); /* still owned until tcp_free */
    tcp_free(cb);
    CHECK(cb->in_use == 0);

    /* A listener ignores RST entirely. */
    struct tcp_cb *listener = tcp_listen(6666);

    CHECK(listener != NULL);
    listener->remote_ip = 0x0A000202u;
    listener->remote_port = 1234;
    tcp_segment(listener, TCP_RST, 1, 0, NULL, 0);
    CHECK(listener->state == TCP_LISTEN);
    tcp_free(listener);
}

TEST(tcp_does_not_reuse_an_owned_closed_block)
{
    struct tcp_cb *first = tcp_alloc();
    struct tcp_cb *second = tcp_alloc();

    CHECK(first != NULL && second != NULL);
    CHECK(first != second); /* both are CLOSED, but the first is owned */
    tcp_free(first);
    tcp_free(second);
}

/* ---------- ext2 on a crafted disk ---------- */

#define FAKE_DISK_BYTES 8192u

#define FAKE_DISKS 5

/* Taken from the PMM on first use: 40 KiB of .bss in every boot for the
   test mode only. Never given back; the test run ends with the machine. */
static uint8_t *g_fake_disk_base;
static struct bdev g_fake_bdevs[FAKE_DISKS];

static uint8_t *fake_disk_bytes(unsigned index)
{
    if (g_fake_disk_base == NULL) {
        uint64_t physical = pmm_alloc_contiguous_frames(
            FAKE_DISKS * FAKE_DISK_BYTES / 4096u);

        if (physical == 0) {
            return NULL;
        }
        g_fake_disk_base =
            (uint8_t *)(uintptr_t)(paging_hhdm_offset() + physical);
    }
    return g_fake_disk_base + index * FAKE_DISK_BYTES;
}
static struct ext2_fs g_fake_fs[FAKE_DISKS];

static int fake_read(struct bdev *bdev, uint64_t sector, uint8_t *buffer,
                     uint64_t size)
{
    const uint8_t *disk = bdev->private;

    if (sector * 512u + size > FAKE_DISK_BYTES) {
        return -5;
    }
    memcpy(buffer, disk + sector * 512u, size);
    return 0;
}

static int fake_write(struct bdev *bdev, uint64_t sector,
                      const uint8_t *buffer, uint64_t size)
{
    uint8_t *disk = bdev->private;

    if (sector * 512u + size > FAKE_DISK_BYTES) {
        return -5;
    }
    memcpy(disk + sector * 512u, buffer, size);
    return 0;
}

static struct bdev *fake_disk(unsigned index, uint32_t log2_block,
                              uint32_t blocks_per_group, uint16_t inode_size)
{
    uint8_t *disk = fake_disk_bytes(index);

    if (disk == NULL) {
        return NULL;
    }
    uint8_t *super = disk + 1024;
    struct bdev *bdev = &g_fake_bdevs[index];

    memset(disk, 0, FAKE_DISK_BYTES);
    *(uint32_t *)(super + 0) = 16;        /* inodes_count */
    *(uint32_t *)(super + 4) = 8;         /* blocks_count */
    *(uint32_t *)(super + 20) = 1;        /* first_data_block (1 KiB) */
    *(uint32_t *)(super + 24) = log2_block;
    *(uint32_t *)(super + 32) = blocks_per_group;
    *(uint32_t *)(super + 40) = 16;       /* inodes_per_group */
    *(uint16_t *)(super + 56) = 0xEF53;
    *(uint16_t *)(super + 88) = inode_size;

    uint8_t *gdt = disk + 2048;

    *(uint32_t *)(gdt + 0) = 3;
    *(uint32_t *)(gdt + 4) = 4;
    *(uint32_t *)(gdt + 8) = 5;

    /* Root inode (2) at block 5, offset 128: a directory with one block. */
    uint8_t *root = disk + 5 * 1024 + 128;

    *(uint16_t *)(root + 0) = 0x41ED;
    *(uint32_t *)(root + 4) = 1024;
    *(uint32_t *)(root + 40) = 6;

    /* Block 6: one entry whose name (255 bytes) does not fit its 12-byte
       record. */
    uint8_t *dir = disk + 6 * 1024;

    *(uint32_t *)(dir + 0) = 2;
    *(uint16_t *)(dir + 4) = 12;
    dir[6] = 255;
    dir[7] = 2;
    dir[8] = '.';

    bdev->name = "fake";
    bdev->sectors = FAKE_DISK_BYTES / 512u;
    bdev->read = fake_read;
    bdev->write = fake_write;
    bdev->private = disk;
    bdev->next = NULL;
    return bdev;
}

TEST(ext2_refuses_crafted_superblocks_and_dirents)
{
    /* 4 KiB blocks would overflow every 1 KiB stack buffer. */
    CHECK(ext2_init(&g_fake_fs[0], fake_disk(0, 2, 8192, 128)) == 0);
    /* blocks_per_group == 0 used to divide by zero. */
    CHECK(ext2_init(&g_fake_fs[1], fake_disk(1, 0, 0, 128)) == 0);
    /* An inode size that is not a power of two straddles blocks. */
    CHECK(ext2_init(&g_fake_fs[2], fake_disk(2, 0, 8192, 200)) == 0);
    /* A group larger than one bitmap block (8192 bits) is not ext2: the
       allocators walked past their 1 KiB bitmap buffer with it. */
    CHECK(ext2_init(&g_fake_fs[2], fake_disk(2, 0, 65536, 128)) == 0);

    CHECK(ext2_init(&g_fake_fs[3], fake_disk(3, 0, 8192, 128)) == 1);

    struct vfs_node *root = ext2_vnode_root(&g_fake_fs[3]);
    static uint8_t buffer[512];

    CHECK(root != NULL && root->ops != NULL && root->ops->readdir != NULL);
    memset(buffer, 0xCC, sizeof(buffer));
    int64_t got = root->ops->readdir(root, 0, buffer, 64);

    CHECK(got >= 0 && got <= 64);
    for (unsigned index = 64; index < sizeof(buffer); index++) {
        CHECK(buffer[index] == 0xCC);
    }

    uint32_t ino = 0;

    CHECK(ext2_lookup_in_dir(&g_fake_fs[3], 2, "anything", &ino) <= 0);
}

static void put_dirent(uint8_t *at, uint32_t ino, uint16_t rec_len,
                       const char *name)
{
    uint8_t length = (uint8_t)strlen(name);

    *(uint32_t *)(at + 0) = ino;
    *(uint16_t *)(at + 4) = rec_len;
    at[6] = length;
    at[7] = 2; /* directory */
    memcpy(at + 8, name, length);
}

TEST(vfs_path_of_survives_a_directory_cycle)
{
    /* A root directory that lists itself as "loop": the tree walk behind
       fchdir used to recurse into it without end. */
    struct bdev *bdev = fake_disk(4, 0, 8192, 128);
    uint8_t *dir = fake_disk_bytes(4) + 6 * 1024;

    memset(dir, 0, 1024);
    put_dirent(dir, 2, 12, ".");
    put_dirent(dir + 12, 2, 12, "..");
    put_dirent(dir + 24, 2, 1000, "loop");
    CHECK(ext2_init(&g_fake_fs[4], bdev) == 1);

    struct vfs_node *root = ext2_vnode_root(&g_fake_fs[4]);

    CHECK(root != NULL);
    CHECK(vfs_mount("/mnt-cycle", root) == 0);

    struct vfs_node stray;
    char path[VFS_PATH_MAX];
    uint64_t start = timer_ticks();

    memset(&stray, 0, sizeof(stray));
    stray.type = VFS_FILE;
    CHECK(vfs_path_of(&stray, path, sizeof(path)) != 0);
    CHECK(timer_ticks() - start < 2000);
    CHECK(vfs_path_of(root, path, sizeof(path)) == 0);
    CHECK(strcmp(path, "/mnt-cycle") == 0);
}

/* ---------- PCI ---------- */

TEST(pci_enumeration_skips_absent_functions)
{
    unsigned count = 0;

    for (struct pci_device *dev = pci_devices; dev != NULL; dev = dev->next) {
        CHECK(dev->vendor_id != 0xFFFFu);
        count++;
    }
    CHECK(count > 0 && count < 64);
}

/* ---------- ARP cache poisoning ---------- */

static uint8_t g_arp_frame[sizeof(struct eth_hdr) + sizeof(struct arp_hdr)];

static void arp_feed(uint16_t oper, const uint8_t *sha, uint32_t spa,
                     uint32_t tpa, uint8_t hlen)
{
    struct eth_hdr *eth = (struct eth_hdr *)g_arp_frame;
    struct arp_hdr *arp = (struct arp_hdr *)(eth + 1);

    memset(g_arp_frame, 0, sizeof(g_arp_frame));
    for (int i = 0; i < 6; i++) {
        eth->dst[i] = g_net_iface.mac[i];
        eth->src[i] = sha[i];
        arp->sha[i] = sha[i];
        arp->tha[i] = g_net_iface.mac[i];
    }
    eth->type = __builtin_bswap16(ETH_TYPE_ARP);
    arp->htype = __builtin_bswap16(1);
    arp->ptype = __builtin_bswap16(ETH_TYPE_IPV4);
    arp->hlen = hlen;
    arp->plen = 4;
    arp->oper = __builtin_bswap16(oper);
    arp->spa = __builtin_bswap32(spa);
    arp->tpa = __builtin_bswap32(tpa);
    net_process_packet(g_arp_frame, sizeof(g_arp_frame));
}

static struct net_iface arp_test_iface(void)
{
    struct net_iface saved = g_net_iface;
    static const uint8_t self[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };

    g_net_iface.ip = 0x0A00020Fu;           /* 10.0.2.15/24 */
    g_net_iface.netmask = 0xFFFFFF00u;
    g_net_iface.gateway = 0x0A000202u;
    memcpy(g_net_iface.mac, self, 6);
    return saved;
}

TEST(arp_learns_only_answers_to_its_own_requests)
{
    static const uint8_t good[6] = { 0x02, 0, 0, 0, 0, 0x77 };
    static const uint8_t evil[6] = { 0x02, 0, 0, 0, 0, 0x66 };
    static const uint8_t bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    struct net_iface saved = arp_test_iface();
    const uint32_t self = g_net_iface.ip;
    const uint32_t host = 0x0A000277u;      /* 10.0.2.119 */
    uint8_t mac[6];

    /* Unsolicited reply, gratuitous ARP, and the sender of a request
       aimed at us: none may create a mapping. */
    arp_feed(ARP_OP_REPLY, evil, host, self, 6);
    arp_feed(ARP_OP_REPLY, evil, host, host, 6);
    arp_feed(ARP_OP_REQUEST, evil, host, self, 6);
    CHECK(arp_lookup(host, mac) == 0);

    /* We ask. Malformed and broadcast-sender answers do not count and do
       not use up the request. */
    (void)arp_request(host);
    arp_feed(ARP_OP_REPLY, evil, host, self, 8);
    arp_feed(ARP_OP_REPLY, bcast, host, self, 6);
    CHECK(arp_lookup(host, mac) == 0);
    arp_feed(ARP_OP_REPLY, good, host, self, 6);
    CHECK(arp_lookup(host, mac) == 1 && memcmp(mac, good, 6) == 0);

    /* The first answer wins: a later reply or gratuitous ARP does not
       redirect the traffic. */
    arp_feed(ARP_OP_REPLY, evil, host, self, 6);
    arp_feed(ARP_OP_REQUEST, evil, host, self, 6);
    CHECK(arp_lookup(host, mac) == 1 && memcmp(mac, good, 6) == 0);

    /* Off-subnet, broadcast and our own address are never cached. */
    (void)arp_request(0x08080808u);
    arp_feed(ARP_OP_REPLY, evil, 0x08080808u, self, 6);
    CHECK(arp_lookup(0x08080808u, mac) == 0);
    (void)arp_request(0x0A0002FFu);
    arp_feed(ARP_OP_REPLY, evil, 0x0A0002FFu, self, 6);
    CHECK(arp_lookup(0x0A0002FFu, mac) == 0);
    (void)arp_request(self);
    arp_feed(ARP_OP_REPLY, evil, self, self, 6);
    CHECK(arp_lookup(self, mac) == 0);

    g_net_iface = saved;
}

TEST(arp_cache_makes_room_by_evicting_the_oldest)
{
    struct net_iface saved = arp_test_iface();
    uint8_t mac[6];

    /* 17 neighbours through a 16-entry cache: the old code silently stopped
       learning once full; now the oldest entry goes. */
    for (uint32_t index = 0; index < 17; index++) {
        uint8_t sha[6] = { 0x02, 0, 0, 0, 1, (uint8_t)index };
        uint32_t host = 0x0A000210u + index;

        (void)arp_request(host);
        arp_feed(ARP_OP_REPLY, sha, host, g_net_iface.ip, 6);
        CHECK(arp_lookup(host, mac) == 1 && mac[5] == (uint8_t)index);
        thread_sleep_ticks(1);
    }
    CHECK(arp_lookup(0x0A000210u, mac) == 0);
    CHECK(arp_lookup(0x0A000220u, mac) == 1);

    g_net_iface = saved;
}

/* ---------- pools that root keeps a share of ---------- */

TEST(users_leave_root_a_share_of_file_descriptions)
{
    struct thread *self = thread_current();
    struct vfs_node *node = vfs_lookup("/dev/null");
    uint64_t page = pmm_alloc_frame();
    struct file **opened =
        (struct file **)(uintptr_t)(paging_hhdm_offset() + page);
    unsigned count = 0;
    uint32_t euid = self->euid;

    CHECK(node != NULL && page != 0);
    self->euid = 4000;
    while (count < 4096u / sizeof(*opened)) {
        struct file *file = file_open(node, 0);

        if (file == NULL) {
            break;
        }
        opened[count++] = file;
    }
    /* The user stopped short of the pool; root still gets one. */
    struct file *mine = file_open(node, 0);

    self->euid = euid;
    CHECK(mine == NULL);
    CHECK(count > 0 && count < FILE_POOL_SIZE);

    struct file *roots = file_open(node, 0);

    CHECK(roots != NULL);
    file_close(roots);
    while (count > 0) {
        file_close(opened[--count]);
    }
    pmm_free_frame(page);
}

TEST(users_leave_root_a_share_of_tcp_blocks)
{
    static struct tcp_cb *taken[MAX_TCP_CONNECTIONS];
    struct thread *self = thread_current();
    uint32_t euid = self->euid;
    unsigned count = 0;

    self->euid = 4000;
    while (count < MAX_TCP_CONNECTIONS) {
        struct tcp_cb *cb = tcp_alloc();

        if (cb == NULL) {
            break;
        }
        CHECK(cb->root_owned == 0);
        taken[count++] = cb;
    }
    self->euid = euid;
    CHECK(count > 0 && count < MAX_TCP_CONNECTIONS);

    struct tcp_cb *roots = tcp_alloc();

    CHECK(roots != NULL && roots->root_owned == 1);
    tcp_free(roots);
    while (count > 0) {
        tcp_free(taken[--count]);
    }
}

/* ---------- the last user page and SYSRET ---------- */

static void return_to_noncanonical(void *argument)
{
    struct syscall_frame frame;

    (void)argument;
    memset(&frame, 0, sizeof(frame));
    frame.rax = SYS_GETPID;
    frame.rip = 0x0000800000000000ull; /* syscall in the last two bytes */
    uint64_t flags = irq_save();

    syscall_dispatch(&frame);
    irq_restore(flags);
}

TEST(nothing_returns_through_sysret_to_a_noncanonical_address)
{
    uint64_t physical = pmm_alloc_frame();
    struct elf_image image;

    CHECK(physical != 0);
    uint8_t *elf = (uint8_t *)(uintptr_t)(paging_hhdm_offset() + physical);

    /* An executable segment ending exactly at 2^47: a SYSCALL in its last
       two bytes would return to 0x800000000000. */
    build_tiny_elf(elf, 0x5 /* R+X */, 0x1000);
    *(uint64_t *)(elf + 24) = 0x7ffffffff078ull;        /* entry */
    *(uint64_t *)(elf + 64 + 16) = 0x7ffffffff000ull;   /* vaddr */
    uint64_t space = space_create();

    CHECK(space != 0);
    CHECK(elf_load(space, elf, 0x100, &image) == 0);
    CHECK(space_alloc_page(space, 0x7ffffffff000ull, PAGING_NX) == 0);
    CHECK(space_alloc_page(space, 0x7fffffffe000ull, PAGING_NX) != 0);
    pmm_free_frame(physical);

    /* Belt and braces: a frame that would SYSRET there kills the process. */
    struct thread *thread = thread_create_in("sysret", return_to_noncanonical,
                                             NULL, space);

    CHECK(thread != NULL && thread_join(thread) == 1);
    CHECK(thread->exit_signal == 11);
}

TEST(users_leave_root_a_share_of_tcp_buffers)
{
    struct thread *self = thread_current();
    uint32_t euid = self->euid;
    unsigned spare = tls_buffer_pages_free() - TLS_ARENA_ROOT_PAGES;
    /* Bring the arena down to its reserve, as the kernel. */
    void *hog = spare != 0 ? tls_buffer_alloc((size_t)spare * 4096u) : NULL;

    CHECK(spare == 0 || hog != NULL);
    CHECK(tls_buffer_pages_free() == TLS_ARENA_ROOT_PAGES);

    self->euid = 4000;
    struct tcp_cb *mine = tcp_alloc();
    self->euid = euid;
    struct tcp_cb *roots = tcp_alloc();

    CHECK(mine != NULL && roots != NULL);
    struct tcp_cb *cbs[2] = {mine, roots};

    for (int index = 0; index < 2; index++) {
        struct tcp_cb *cb = cbs[index];

        cb->local_ip = 0x0A00020Fu;
        cb->local_port = (uint16_t)(5600 + index);
        cb->remote_ip = 0x0A000202u;
        cb->remote_port = 80;
        cb->rcv_nxt = 1000;
        cb->rcv_wnd = 65535u;
        cb->snd_una = 2000;
        cb->snd_nxt = 2000;
        cb->state = TCP_ESTABLISHED;
        tcp_segment(cb, TCP_ACK, 1000, 2000, (const uint8_t *)"abc", 3);
    }
    /* The user's connection may not dig into the reserve; root's may. */
    CHECK(mine->rcv_buf_len == 0);
    CHECK(roots->rcv_buf_len == 3);

    tcp_free(mine);
    tcp_free(roots);
    if (hog != NULL) {
        tls_buffer_free(hog, (size_t)spare * 4096u);
    }
}

TEST(users_leave_root_a_share_of_tmp_entries)
{
    static char names[32][8];
    struct vfs_node *tmp = vfs_lookup("/tmp");
    struct thread *self = thread_current();
    uint32_t euid = self->euid;
    unsigned baseline = tmpfs_live_files();
    unsigned made = 0;

    CHECK(tmp != NULL);
    self->euid = 4000;
    while (made < 32) {
        struct vfs_node *file = NULL;

        names[made][0] = 'u';
        names[made][1] = (char)('a' + made / 26);
        names[made][2] = (char)('a' + made % 26);
        names[made][3] = '\0';
        if (vfs_create(tmp, names[made], 0644, &file) != 0) {
            break;
        }
        made++;
    }
    struct vfs_node *rootfile = NULL;
    int user_mkdir = vfs_mkdir(tmp, "udir", 0755);

    self->euid = euid;
    /* The user stopped short of the table; root still creates a file. */
    CHECK(made > 0 && baseline + made < 32);
    CHECK(user_mkdir == -28); /* ENOSPC */
    CHECK(vfs_create(tmp, "rootfile2", 0600, &rootfile) == 0);
    CHECK(vfs_unlink(tmp, "rootfile2") == 0);
    while (made > 0) {
        CHECK(vfs_unlink(tmp, names[--made]) == 0);
    }
    CHECK(tmpfs_live_files() == baseline);
}

TEST(unanswered_arp_frames_give_their_slot_back)
{
    struct net_iface saved = arp_test_iface();
    static const uint8_t payload[8] = {0};
    uint32_t host;

    /* Frames to absent neighbours fill the 16 slots (earlier tests that
       talk to an unresolved gateway may already hold all of them). */
    for (host = 0; host < 32; host++) {
        int result = ipv4_send(0x0A000280u + host, 17, payload,
                               sizeof(payload));

        if (result == -1) {
            break;
        }
        CHECK(result == NET_EAGAIN);
    }
    CHECK(host <= 16);
    CHECK(ipv4_send(0x0A0002A0u, 17, payload, sizeof(payload)) == -1);

    /* Nobody answered within 3 s: the slots are free again, else the
       gateway could never be resolved once its entry aged out. */
    thread_sleep_ticks(3100);
    CHECK(ipv4_send(0x0A0002A0u, 17, payload, sizeof(payload)) ==
          NET_EAGAIN);

    g_net_iface = saved;
}
