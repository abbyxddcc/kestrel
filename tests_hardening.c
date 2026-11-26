/* M10a tests: stack canary, IST stacks, read-only symbol table, scrubbed
   frames, POSIX permissions and credentials, setuid exec, user ASLR. The
   permission tests dispatch real syscalls from a thread that owns a user
   address space and runs under uid 1000. */

#include <stddef.h>
#include <stdint.h>

#include "exec.h"
#include "gdt.h"
#include "idt.h"
#include "kmalloc.h"
#include "net.h"
#include "pipe.h"
#include "socket.h"
#include "tty.h"
#include "kallsyms.h"
#include "kaslr.h"
#include "stack.h"
#include "paging.h"
#include "percpu.h"
#include "pmm.h"
#include "space.h"
#include "stack_guard.h"
#include "string.h"
#include "syscall.h"
#include "test.h"
#include "thread.h"
#include "vfs.h"

#define EPERM_ 1
#define EACCES_ 13
#define ENOENT_ 2

#define DATA 0x400000ull /* RW scratch page of the probe */

extern char __kallsyms_start[];

TEST(stack_canary_is_drawn_at_boot)
{
    CHECK(__stack_chk_guard != 0);
    CHECK(__stack_chk_guard != 0x595e9fbd94fda766ull); /* the image value */
    CHECK((__stack_chk_guard & 0xFFu) == 0);           /* stops strcpy */
}

TEST(nmi_and_machine_check_run_on_their_own_stacks)
{
    CHECK(idt_gate_ist(8) == 1);
    CHECK(idt_gate_ist(2) == 2);
    CHECK(idt_gate_ist(18) == 3);
    CHECK(gdt_ist_top(0) != 0 && gdt_ist_top(1) != 0 && gdt_ist_top(2) != 0);
    CHECK(gdt_ist_top(0) != gdt_ist_top(1));
    CHECK(gdt_ist_top(1) != gdt_ist_top(2));
    CHECK(idt_gate_ist(14) == 0); /* #PF keeps the current stack */
}

TEST(kaslr_layout_is_consistent)
{
    extern char __text_start[];
    const char *name;
    uint64_t offset;

    /* The slide keeps the image in the top 2 GiB, page aligned. */
    CHECK((kaslr_slide() & 0xFFFu) == 0);
    CHECK((uint64_t)(uintptr_t)__text_start >= KERNEL_LINK_BASE);
    CHECK((uint64_t)(uintptr_t)__text_start == KERNEL_LINK_BASE +
                                                    kaslr_slide());
    /* Symbols resolve at their slid address. */
    CHECK(kallsyms_lookup((uint64_t)(uintptr_t)&kaslr_slide, &name,
                          &offset) == 1);
    CHECK(strcmp(name, "kaslr_slide") == 0 && offset == 0);
    /* The arenas live in their own randomised slot, outside the image. */
    uint64_t region = kaslr_region_base();

    CHECK(region >= 0xfffff00000000000ull && region < 0xfffff04000000000ull);
    CHECK((region & 0x1FFFFFu) == 0);
    CHECK(stack_contains((uint64_t)(uintptr_t)__builtin_frame_address(0)));
}

TEST(kernel_symbol_table_is_read_only)
{
    uint64_t flags = paging_flags((uint64_t)(uintptr_t)__kallsyms_start);

    CHECK(flags != 0);
    CHECK((flags & PAGING_WRITE) == 0);
    CHECK((flags & PAGING_NX) != 0);
}

TEST(freed_frames_are_scrubbed)
{
    uint64_t frame = pmm_alloc_frame();

    CHECK(frame != 0);
    uint8_t *page = (uint8_t *)(uintptr_t)(paging_hhdm_offset() + frame);

    memset(page, 0xAB, 4096);
    pmm_free_frame(frame);
    for (unsigned index = 0; index < 4096; index++) {
        CHECK(page[index] == 0);
    }
}

TEST(kfree_poisons_the_object)
{
    uint8_t *block = kmalloc(64);

    CHECK(block != NULL);
    memset(block, 0x11, 64);
    kfree(block);
    /* The first two bytes are the free-list link; the rest is poison. */
    for (unsigned index = 2; index < 64; index++) {
        CHECK(block[index] == 0x6B);
    }
}

TEST(vfs_permission_follows_one_class)
{
    struct vfs_node file;

    memset(&file, 0, sizeof(file));
    file.type = VFS_FILE;
    file.mode = 0640;
    file.uid = 10;
    file.gid = 20;

    CHECK(vfs_permission(&file, 10, 99, VFS_MAY_READ | VFS_MAY_WRITE) == 0);
    CHECK(vfs_permission(&file, 10, 99, VFS_MAY_EXEC) == -EACCES_);
    CHECK(vfs_permission(&file, 11, 20, VFS_MAY_READ) == 0);
    CHECK(vfs_permission(&file, 11, 20, VFS_MAY_WRITE) == -EACCES_);
    CHECK(vfs_permission(&file, 11, 21, VFS_MAY_READ) == -EACCES_);

    /* The owner class wins even when "other" would allow more. */
    file.mode = 0007;
    CHECK(vfs_permission(&file, 10, 20, VFS_MAY_READ) == -EACCES_);
    CHECK(vfs_permission(&file, 11, 21, VFS_MAY_READ) == 0);

    /* Root: read/write anything, execute only with some x bit. */
    file.mode = 0600;
    CHECK(vfs_permission(&file, 0, 0, VFS_MAY_READ | VFS_MAY_WRITE) == 0);
    CHECK(vfs_permission(&file, 0, 0, VFS_MAY_EXEC) == -EACCES_);
    file.mode = 0001;
    CHECK(vfs_permission(&file, 0, 0, VFS_MAY_EXEC) == 0);
    file.type = VFS_DIR;
    file.mode = 0;
    CHECK(vfs_permission(&file, 0, 0, VFS_MAY_EXEC) == 0);
}

/* ---------- syscalls under uid 1000 ---------- */

struct cred_probe {
    uint32_t uid;
    uint64_t root_pid;
    long r[40];
};

static long call(uint64_t number, uint64_t a, uint64_t b, uint64_t c,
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

static void put(uint64_t space, uint64_t address, const void *data,
                uint64_t length)
{
    uint64_t physical = space_translate(space, address);

    memcpy((uint8_t *)(uintptr_t)(paging_hhdm_offset() + physical), data,
           length);
}

/* Paths and scratch areas inside the probe's DATA page. */
#define P_TMP_SECRET (DATA + 0)
#define P_PEM (DATA + 32)
#define P_TMP_MINE (DATA + 96)
#define P_MNT_PUBLIC (DATA + 128)
#define P_TMP_ROOTFILE (DATA + 160)
#define P_TMP_NOEXEC (DATA + 192)
#define P_TMP_MINE2 (DATA + 224)
#define P_STAT (DATA + 512)
#define P_IDS (DATA + 1024)
#define P_SOCKADDR (DATA + 1100)

static void put_paths(uint64_t space)
{
    put(space, P_TMP_SECRET, "/tmp/secret", 12);
    put(space, P_PEM, "/etc/ssl/certs/aaa-certificate-services.pem", 44);
    put(space, P_TMP_MINE, "/tmp/mine", 10);
    put(space, P_MNT_PUBLIC, "/mnt/public", 12);
    put(space, P_TMP_ROOTFILE, "/tmp/rootfile", 14);
    put(space, P_TMP_NOEXEC, "/tmp/noexec", 12);
    put(space, P_TMP_MINE2, "/tmp/mine2", 11);
}

static long stat_field(uint64_t field_offset)
{
    uint32_t value = 0;

    (void)space_copy_in(thread_current()->cr3, &value, P_STAT + field_offset,
                        sizeof(value));
    return value;
}

static void user_probe(void *argument)
{
    struct cred_probe *probe = argument;
    struct thread *self = thread_current();

    self->uid = self->euid = self->suid = probe->uid;
    self->gid = self->egid = self->sgid = probe->uid;

    probe->r[0] = call(SYS_OPEN, P_TMP_SECRET, 0, 0, 0);       /* 0600 root */
    probe->r[1] = call(SYS_ACCESS, P_TMP_SECRET, 4, 0, 0);
    probe->r[2] = call(SYS_OPEN, P_PEM, 0, 0, 0);              /* 0644 root */

    long mine = call(SYS_OPEN, P_TMP_MINE, 0101 /* O_CREAT|O_WRONLY */, 0666,
                     0);
    probe->r[3] = mine;
    probe->r[4] = call(SYS_FSTAT, (uint64_t)mine, P_STAT, 0, 0);
    probe->r[5] = stat_field(offsetof(struct stat, st_uid));
    probe->r[6] = stat_field(offsetof(struct stat, st_mode)) & 07777;
    probe->r[7] = call(SYS_CHMOD, P_TMP_MINE, 0600, 0, 0);
    probe->r[8] = call(SYS_CHMOD, P_TMP_SECRET, 0666, 0, 0);
    probe->r[9] = call(SYS_CHOWN, P_TMP_MINE, 0, (uint64_t)-1, 0);

    probe->r[10] = call(SYS_SETUID, 0, 0, 0, 0);
    probe->r[11] = call(SYS_SETRESUID, (uint64_t)-1, 0, (uint64_t)-1, 0);
    probe->r[12] = call(SYS_GETRESUID, P_IDS, P_IDS + 4, P_IDS + 8, 0);
    {
        uint32_t ids[3] = {0, 0, 0};

        (void)space_copy_in(self->cr3, ids, P_IDS, sizeof(ids));
        probe->r[13] = ids[0] == probe->uid && ids[1] == probe->uid &&
                       ids[2] == probe->uid;
    }

    probe->r[14] = call(SYS_UNLINK, P_TMP_ROOTFILE, 0, 0, 0); /* sticky */
    probe->r[15] = call(SYS_UNLINK, P_TMP_MINE, 0, 0, 0);     /* own file */
    probe->r[16] = call(SYS_EXECVE, P_TMP_NOEXEC, 0, 0, 0);   /* no x bit */
    probe->r[17] = call(SYS_KILL, probe->root_pid, 0, 0, 0);
    probe->r[18] = call(SYS_STAT, P_MNT_PUBLIC, P_STAT, 0, 0); /* /mnt 0700 */

    long sock = call(SYS_SOCKET, 2, 1, 0, 0);
    uint8_t address[16] = {2, 0, 0, 80}; /* AF_INET, port 80 */

    (void)space_copy_out(self->cr3, P_SOCKADDR, address, sizeof(address));
    probe->r[19] = call(SYS_BIND, (uint64_t)sock, P_SOCKADDR, 16, 0);
    address[2] = 0x1F;
    address[3] = 0x90; /* 8080 */
    (void)space_copy_out(self->cr3, P_SOCKADDR, address, sizeof(address));
    probe->r[20] = call(SYS_BIND, (uint64_t)sock, P_SOCKADDR, 16, 0);

    probe->r[21] = call(SYS_UMASK, 077, 0, 0, 0);
    long mine2 = call(SYS_OPEN, P_TMP_MINE2, 0101, 0666, 0);
    (void)call(SYS_FSTAT, (uint64_t)mine2, P_STAT, 0, 0);
    probe->r[22] = stat_field(offsetof(struct stat, st_mode)) & 07777;
    (void)call(SYS_UNLINK, P_TMP_MINE2, 0, 0, 0);
    probe->r[23] = call(SYS_GETUID, 0, 0, 0, 0);
}

static void root_probe(void *argument)
{
    struct cred_probe *probe = argument;

    /* seteuid-style switch and back through the saved id. */
    probe->r[30] = call(SYS_SETRESUID, (uint64_t)-1, 1000, (uint64_t)-1, 0);
    probe->r[31] = call(SYS_OPEN, P_TMP_SECRET, 0, 0, 0);
    probe->r[32] = call(SYS_SETRESUID, (uint64_t)-1, 0, (uint64_t)-1, 0);
    probe->r[33] = call(SYS_OPEN, P_TMP_SECRET, 0, 0, 0);
    /* setuid as root drops all three ids: no way back. */
    probe->r[34] = call(SYS_SETUID, 1000, 0, 0, 0);
    probe->r[35] = call(SYS_SETUID, 0, 0, 0, 0);
    probe->r[36] = call(SYS_GETEUID, 0, 0, 0, 0);
}

/* Creates (or reuses) dir/name as root with `mode`. */
static struct vfs_node *make_file(const char *dir, const char *name,
                                  uint32_t mode)
{
    char path[VFS_PATH_MAX];
    size_t dir_length = strlen(dir);
    size_t name_length = strlen(name);
    struct vfs_node *node;

    if (dir_length + 1 + name_length + 1 > sizeof(path)) {
        return NULL;
    }
    memcpy(path, dir, dir_length);
    path[dir_length] = '/';
    memcpy(path + dir_length + 1, name, name_length + 1);

    node = vfs_lookup(path);
    if (node == NULL) {
        struct vfs_node *parent = vfs_lookup(dir);

        if (parent == NULL || vfs_create(parent, name, mode, &node) != 0 ||
            node == NULL) {
            return NULL;
        }
    }
    return vfs_setattr(node, mode, 0, 0) == 0 ? node : NULL;
}

static int run_probe(void (*body)(void *), struct cred_probe *probe)
{
    uint64_t space = space_create();

    if (space == 0 ||
        space_alloc_page(space, DATA, PAGING_WRITE | PAGING_NX) == 0) {
        return 0;
    }
    put_paths(space);

    struct thread *thread = thread_create_in("cred-probe", body, probe,
                                             space);

    return thread != NULL && thread_join(thread) == 1;
}

/* A root-owned process for kill() to aim at (the boot thread has pid 0,
   which kill reads as "my process group"). */
static volatile int g_sleeper_done;

static void sleeper(void *argument)
{
    (void)argument;
    while (!g_sleeper_done) {
        thread_sleep_ticks(1);
    }
}

TEST(permissions_hold_for_an_unprivileged_user)
{
    static struct cred_probe probe;
    struct vfs_node *mnt = vfs_lookup("/mnt");

    CHECK(make_file("/tmp", "secret", 0600) != NULL);
    CHECK(make_file("/tmp", "rootfile", 0666) != NULL);
    CHECK(make_file("/tmp", "noexec", 0644) != NULL);
    CHECK(make_file("/mnt", "public", 0644) != NULL);
    CHECK(mnt != NULL);
    uint32_t mnt_mode = mnt->mode;

    CHECK(vfs_setattr(mnt, 0700, 0, 0) == 0);

    g_sleeper_done = 0;
    struct thread *target = thread_create("sec-sleeper", sleeper, NULL);

    CHECK(target != NULL);
    memset(&probe, 0, sizeof(probe));
    probe.uid = 1000;
    probe.root_pid = target->pid;
    int ran = run_probe(user_probe, &probe);

    g_sleeper_done = 1;
    CHECK(thread_join(target) == 1);
    CHECK(vfs_setattr(mnt, mnt_mode, 0, 0) == 0);
    CHECK(ran);

    CHECK(probe.r[0] == -EACCES_);
    CHECK(probe.r[1] == -EACCES_);
    CHECK(probe.r[2] >= 3);
    CHECK(probe.r[3] >= 3);
    CHECK(probe.r[4] == 0);
    CHECK(probe.r[5] == 1000);           /* the creator owns it */
    CHECK(probe.r[6] == 0644);           /* 0666 & ~022 */
    CHECK(probe.r[7] == 0);
    CHECK(probe.r[8] == -EPERM_);        /* not the owner */
    CHECK(probe.r[9] == -EPERM_);        /* only root gives files away */
    CHECK(probe.r[10] == -EPERM_);
    CHECK(probe.r[11] == -EPERM_);
    CHECK(probe.r[12] == 0 && probe.r[13] == 1);
    CHECK(probe.r[14] == -EPERM_);       /* sticky /tmp */
    CHECK(probe.r[15] == 0);
    CHECK(probe.r[16] == -EACCES_);
    CHECK(probe.r[17] == -EPERM_);
    CHECK(probe.r[18] == -EACCES_);      /* search denied on /mnt */
    CHECK(probe.r[19] == -EACCES_);      /* port 80 */
    CHECK(probe.r[20] == 0);             /* port 8080 */
    CHECK(probe.r[21] == 022);
    CHECK(probe.r[22] == 0600);          /* 0666 & ~077 */
    CHECK(probe.r[23] == 1000);

    /* What the probe did not delete is still owned by root. */
    struct vfs_node *rootfile = vfs_lookup("/tmp/rootfile");

    CHECK(rootfile != NULL && rootfile->uid == 0);
}

TEST(root_drops_privileges_for_good)
{
    static struct cred_probe probe;

    CHECK(make_file("/tmp", "secret", 0600) != NULL);
    memset(&probe, 0, sizeof(probe));
    CHECK(run_probe(root_probe, &probe));

    CHECK(probe.r[30] == 0);
    CHECK(probe.r[31] == -EACCES_);  /* effective 1000 */
    CHECK(probe.r[32] == 0);         /* back through the saved id */
    CHECK(probe.r[33] >= 3);
    CHECK(probe.r[34] == 0);
    CHECK(probe.r[35] == -EPERM_);
    CHECK(probe.r[36] == 1000);
}

/* ---------- exec: setuid and ASLR ---------- */

static int copy_file(const char *from, struct vfs_node *to)
{
    struct vfs_node *source = vfs_lookup(from);
    static uint8_t chunk[2048];
    uint64_t offset = 0;
    int64_t got;

    if (source == NULL || vfs_truncate(to, 0) < 0) {
        return 0;
    }
    while ((got = vfs_read(source, offset, chunk, sizeof(chunk))) > 0) {
        if (vfs_write(to, offset, chunk, (uint64_t)got) != got) {
            return 0;
        }
        offset += (uint64_t)got;
    }
    return got == 0 && offset > 0;
}

static int prepare(const char *path, uint32_t uid, struct exec_result *out)
{
    struct exec_args args;

    memset(&args, 0, sizeof(args));
    args.path = path;
    args.uid = args.gid = args.euid = args.egid = uid;
    memset(out, 0, sizeof(*out));
    return exec_prepare(&args, out);
}

TEST(exec_honours_setuid_and_the_x_bit)
{
    struct vfs_node *file = make_file("/tmp", "suid", 0755);
    struct exec_result result;

    CHECK(file != NULL);
    CHECK(copy_file("/hello", file));

    CHECK(prepare("/tmp/suid", 1000, &result) == 0);
    CHECK(result.euid == 1000 && result.secure == 0);
    space_destroy(result.space);

    CHECK(vfs_setattr(file, 04755, 0, 0) == 0);
    CHECK(prepare("/tmp/suid", 1000, &result) == 0);
    CHECK(result.euid == 0 && result.secure == 1);
    space_destroy(result.space);

    CHECK(vfs_setattr(file, 0644, 0, 0) == 0);
    CHECK(prepare("/tmp/suid", 1000, &result) == -EACCES_);
    CHECK(prepare("/tmp/suid", 0, &result) == -EACCES_); /* root needs x */
    CHECK(prepare("/tmp/absent", 0, &result) == -ENOENT_);
}

TEST(exec_randomises_stack_mmap_and_heap)
{
    struct exec_result first;
    struct exec_result second;

    CHECK(prepare("/hello", 0, &first) == 0);
    CHECK(prepare("/hello", 0, &second) == 0);

    CHECK(first.stack_top != second.stack_top);
    CHECK(first.mmap_base != second.mmap_base);
    for (unsigned index = 0; index < 2; index++) {
        const struct exec_result *r = index == 0 ? &first : &second;

        CHECK((r->stack_top & 0xFFFu) == 0 && (r->mmap_base & 0xFFFu) == 0);
        CHECK(r->stack_top <= USER_STACK_TOP);
        CHECK(r->stack_top > USER_STACK_TOP - USER_STACK_RANDOM);
        CHECK(r->rsp < r->stack_top &&
              r->rsp >= r->stack_top - USER_STACK_PAGES * 0x1000ull);
        CHECK(r->mmap_base >= USER_MMAP_BASE &&
              r->mmap_base < USER_MMAP_BASE + USER_MMAP_RANDOM);
        CHECK(r->stack_top - USER_STACK_PAGES * 0x1000ull > USER_MMAP_LIMIT);
    }
    space_destroy(first.space);
    space_destroy(second.space);
}

/* ---------- readiness, O_NONBLOCK, challenge ACK budget ---------- */

TEST(pipes_and_console_report_readiness)
{
    struct vfs_node *reader = NULL;
    struct vfs_node *writer = NULL;
    uint8_t byte = 'x';
    char line[8];

    CHECK(pipe_create(&reader, &writer) == 0);
    /* Hold a reference like an open description would, so the unrefs
       below release both ends. */
    vfs_node_ref(reader);
    vfs_node_ref(writer);
    CHECK((vfs_poll(reader) & VFS_POLL_IN) == 0);
    CHECK((vfs_poll(writer) & VFS_POLL_OUT) != 0);
    CHECK(vfs_write(writer, 0, &byte, 1) == 1);
    CHECK((vfs_poll(reader) & VFS_POLL_IN) != 0);
    CHECK(vfs_read(reader, 0, &byte, 1) == 1);
    CHECK((vfs_poll(reader) & VFS_POLL_IN) == 0);
    vfs_node_unref(reader);
    vfs_node_unref(writer);

    /* Canonical console: readable only once a whole line is typed. */
    tty_reset();
    CHECK((tty_poll() & VFS_POLL_IN) == 0);
    tty_input_byte('o');
    tty_input_byte('k');
    CHECK((tty_poll() & VFS_POLL_IN) == 0);
    tty_input_byte('\n');
    CHECK((tty_poll() & VFS_POLL_IN) != 0);
    CHECK(tty_read(0, line, sizeof(line)) == 3);
    tty_reset();
}

struct nonblock_probe {
    long r[12];
};

static void nonblock_body(void *argument)
{
    struct nonblock_probe *probe = argument;
    uint64_t cr3 = thread_current()->cr3;
    int32_t fds[2] = {-1, -1};

    probe->r[0] = call(SYS_PIPE, DATA, 0, 0, 0);
    (void)space_copy_in(cr3, fds, DATA, sizeof(fds));
    probe->r[1] = call(SYS_FCNTL, (uint64_t)fds[0], 4 /* F_SETFL */,
                       04000 /* O_NONBLOCK */, 0);
    probe->r[2] = call(SYS_READ, (uint64_t)fds[0], DATA + 64, 1, 0);

    /* poll(2) on the empty read end, timeout 0: nothing ready. */
    struct pollfd pfd = {.fd = fds[0], .events = POLLIN, .revents = 0};

    (void)space_copy_out(cr3, DATA + 128, &pfd, sizeof(pfd));
    probe->r[3] = call(SYS_POLL, DATA + 128, 1, 0, 0);
    probe->r[4] = call(SYS_WRITE, (uint64_t)fds[1], DATA + 64, 1, 0);
    probe->r[5] = call(SYS_POLL, DATA + 128, 1, 0, 0);
    (void)space_copy_in(cr3, &pfd, DATA + 128, sizeof(pfd));
    probe->r[6] = pfd.revents;
    probe->r[7] = call(SYS_READ, (uint64_t)fds[0], DATA + 64, 1, 0);

    /* Non-blocking write end: 100 bytes, then a whole page into the 4 KiB
       pipe. A write of at most PIPE_BUF bytes is atomic (POSIX): without
       room for all of it, it writes nothing and fails with EAGAIN (it used
       to sleep forever waiting for a reader). What fits exactly goes in,
       then a full pipe fails with EAGAIN. */
    (void)call(SYS_FCNTL, (uint64_t)fds[1], 4, 04000, 0);
    probe->r[8] = call(SYS_WRITE, (uint64_t)fds[1], DATA, 100, 0);
    probe->r[9] = call(SYS_WRITE, (uint64_t)fds[1], DATA, 4096, 0);
    probe->r[10] = call(SYS_WRITE, (uint64_t)fds[1], DATA, 4096 - 100, 0);
    probe->r[11] = call(SYS_WRITE, (uint64_t)fds[1], DATA, 1, 0);
}

TEST(nonblocking_reads_and_poll_follow_the_pipe)
{
    static struct nonblock_probe probe;
    uint64_t space = space_create();

    CHECK(space != 0);
    CHECK(space_alloc_page(space, DATA, PAGING_WRITE | PAGING_NX) != 0);
    memset(&probe, 0, sizeof(probe));

    struct thread *thread = thread_create_in("nb-probe", nonblock_body,
                                             &probe, space);

    CHECK(thread != NULL && thread_join(thread) == 1);
    CHECK(probe.r[0] == 0);
    CHECK(probe.r[1] == 0);
    CHECK(probe.r[2] == -11);    /* EAGAIN, not a sleep forever */
    CHECK(probe.r[3] == 0);      /* poll: not readable yet */
    CHECK(probe.r[4] == 1);
    CHECK(probe.r[5] == 1);      /* poll: now readable */
    CHECK((probe.r[6] & POLLIN) != 0);
    CHECK(probe.r[7] == 1);
    CHECK(probe.r[8] == 100);
    CHECK(probe.r[9] == -11);         /* no room for all: EAGAIN */
    CHECK(probe.r[10] == 4096 - 100); /* exactly what fits */
    CHECK(probe.r[11] == -11);        /* full: EAGAIN */
}

TEST(tcp_challenge_acks_are_rate_limited)
{
    struct tcp_cb *cb = tcp_alloc();
    static uint8_t segment[sizeof(struct tcp_hdr)];
    struct tcp_hdr *tcp = (struct tcp_hdr *)segment;
    struct ipv4_hdr ip;

    CHECK(cb != NULL);
    cb->local_ip = 0x0A00020Fu;
    cb->local_port = 7777;
    cb->remote_ip = 0x0A000202u;
    cb->remote_port = 80;
    cb->rcv_nxt = 1000;
    cb->rcv_wnd = 65535;
    cb->snd_una = cb->snd_nxt = 5000;
    cb->state = TCP_ESTABLISHED;

    memset(&ip, 0, sizeof(ip));
    memset(segment, 0, sizeof(segment));
    tcp->seq_num = __builtin_bswap32(1000);
    tcp->data_offset = 5u << 4;
    tcp->flags = TCP_SYN;

    /* 300 blind SYNs: each would earn a challenge ACK, at most 100 go out
       per window, and the connection survives. */
    for (int index = 0; index < 300; index++) {
        tcp_process(cb, tcp, sizeof(segment), &ip);
    }
    CHECK(tcp_challenge_acks_in_window() <= 100);
    CHECK(cb->state == TCP_ESTABLISHED);
    tcp_free(cb);
}

/* ---------- faults in ring 3 kill the process, not the kernel ---------- */

#define FAULT_CODE_BASE 0x400000ull

static void fault_entry(void *argument)
{
    (void)argument;
    user_enter(FAULT_CODE_BASE, USER_STACK_TOP);
}

/* Runs `code` in ring 3 and returns the signal that ended it (-1 when the
   test plumbing itself failed). */
static int run_faulting_payload(const uint8_t *code, unsigned length)
{
    uint64_t space = space_create();

    if (space == 0) {
        return -1;
    }
    uint64_t page = space_alloc_page(space, FAULT_CODE_BASE, 0); /* R+X */

    if (page == 0) {
        return -1;
    }
    memcpy((uint8_t *)(uintptr_t)(paging_hhdm_offset() + page), code, length);
    for (unsigned index = 0; index < USER_STACK_PAGES; index++) {
        if (space_alloc_page(space,
                             USER_STACK_TOP - (uint64_t)(index + 1) * 0x1000,
                             PAGING_WRITE | PAGING_NX) == 0) {
            return -1;
        }
    }

    struct thread *thread = thread_create_in("faulty", fault_entry, NULL,
                                             space);

    if (thread == NULL || thread_join(thread) != 1) {
        return -1;
    }
    return thread->exit_signal; /* the slot keeps it after the reap */
}

TEST(user_faults_kill_the_process_not_the_kernel)
{
    static const uint8_t ud2[] = {0x0F, 0x0B};
    /* mov byte [0], 0 */
    static const uint8_t null_store[] = {0xC6, 0x04, 0x25, 0, 0, 0, 0, 0};
    /* xor ecx, ecx; div ecx */
    static const uint8_t divide_by_zero[] = {0x31, 0xC9, 0xF7, 0xF1};
    /* mov rax, [kernel address]: a supervisor page from ring 3 */
    static const uint8_t kernel_read[] = {0x48, 0xA1, 0x00, 0x00, 0x00, 0x80,
                                          0xFF, 0xFF, 0xFF, 0xFF};

    CHECK(run_faulting_payload(ud2, sizeof(ud2)) == 4);              /* SIGILL */
    CHECK(run_faulting_payload(null_store, sizeof(null_store)) == 11); /* SEGV */
    CHECK(run_faulting_payload(divide_by_zero, sizeof(divide_by_zero)) ==
          8);                                                         /* FPE */
    CHECK(run_faulting_payload(kernel_read, sizeof(kernel_read)) == 11);
}

/* ---------- descriptor tables out of sight of ring 3 ---------- */

struct table_register {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

TEST(descriptor_tables_do_not_reveal_the_slide)
{
    struct table_register idtr;
    struct table_register gdtr;
    /* sidt [rsp-16]; ud2: SIGILL if sidt ran, SIGSEGV if UMIP stopped it. */
    static const uint8_t user_sidt[] = {0x0F, 0x01, 0x4C, 0x24, 0xF0,
                                        0x0F, 0x0B};
    /* sgdt [rsp-16]; ud2 */
    static const uint8_t user_sgdt[] = {0x0F, 0x01, 0x44, 0x24, 0xF0,
                                        0x0F, 0x0B};
    int expected = (paging_features() & PAGING_FEATURE_UMIP) != 0 ? 11 : 4;

    /* No migration between sgdt and reading which CPU this is. */
    uint64_t flags = irq_save();
    unsigned cpu = percpu_cpu();

    __asm__ volatile("sidt %0" : "=m"(idtr));
    __asm__ volatile("sgdt %0" : "=m"(gdtr));
    irq_restore(flags);
    /* Fixed aliases, below any slide, whatever the boot drew. Each CPU's
       GDT is its own 256-byte slot of the GDT alias page. */
    CHECK(idtr.base == IDT_ALIAS);
    CHECK(gdtr.base == GDT_ALIAS + (uint64_t)cpu * 256u);
    CHECK(idtr.base < KERNEL_LINK_BASE && gdtr.base < KERNEL_LINK_BASE);
    CHECK(paging_translate(IDT_ALIAS) != 0);
    CHECK(paging_translate(GDT_ALIAS) != 0);
    /* The scripts run QEMU with +umip, so ring 3 faults there; a CPU without
       UMIP lets the instruction run, and it then only sees the aliases. */
    CHECK(run_faulting_payload(user_sidt, sizeof(user_sidt)) == expected);
    CHECK(run_faulting_payload(user_sgdt, sizeof(user_sgdt)) == expected);
}

/* ---------- per-user process limit ---------- */

struct fork_probe {
    long forks;
    long last;
};

static void fork_bomb(void *argument)
{
    struct fork_probe *probe = argument;
    struct thread *self = thread_current();

    self->uid = self->euid = self->suid = 2000;
    self->gid = self->egid = self->sgid = 2000;
    for (int index = 0; index < 64; index++) {
        struct syscall_frame frame;

        memset(&frame, 0, sizeof(frame));
        frame.rax = SYS_FORK;
        uint64_t flags = irq_save();

        syscall_dispatch(&frame);
        irq_restore(flags);
        probe->last = (long)frame.rax;
        if ((long)frame.rax < 0) {
            break;
        }
        probe->forks++;
    }
}

TEST(a_user_cannot_fork_bomb_the_thread_pool)
{
    static struct fork_probe probe;
    uint64_t space = space_create();

    CHECK(space != 0);
    memset(&probe, 0, sizeof(probe));

    struct thread *thread = thread_create_in("bomb", fork_bomb, &probe, space);

    CHECK(thread != NULL && thread_join(thread) == 1);
    /* The probe itself counts: 31 children, then EAGAIN. The children
       sysret to address 0 and die of SIGSEGV; the bomber is gone, so they
       are reaped as orphans. */
    CHECK(probe.forks == 31);
    CHECK(probe.last == -11);
    for (int spin = 0; spin < 2000 && thread_count_for_uid(2000) != 0;
         spin++) {
        thread_sleep_ticks(1);
        thread_reap_orphans();
    }
    CHECK(thread_count_for_uid(2000) == 0);
}

/* ---------- memory reserve ---------- */

struct hog_probe {
    long maps;
    long last;
    uint64_t free_at_end;
};

static void memory_hog(void *argument)
{
    struct hog_probe *probe = argument;
    struct thread *self = thread_current();

    self->uid = self->euid = self->suid = 3000;
    self->gid = self->egid = self->sgid = 3000;
    for (int index = 0; index < 64; index++) {
        struct syscall_frame frame;

        memset(&frame, 0, sizeof(frame));
        frame.rax = SYS_MMAP;
        frame.rsi = 0x4000000ull;           /* 64 MiB */
        frame.rdx = 3;                      /* PROT_READ | PROT_WRITE */
        frame.r10 = 0x22;                   /* MAP_PRIVATE | MAP_ANONYMOUS */
        frame.r8 = (uint64_t)-1;
        uint64_t flags = irq_save();

        syscall_dispatch(&frame);
        irq_restore(flags);
        probe->last = (long)frame.rax;
        if ((long)frame.rax < 0) {
            break;
        }
        probe->maps++;
    }
    probe->free_at_end = pmm_frames_free();
}

TEST(a_user_cannot_exhaust_physical_memory)
{
    static struct hog_probe probe;
    uint64_t space = space_create();
    uint64_t reserve = pmm_frames_total() / 16u;
    uint64_t before = pmm_frames_free();

    CHECK(space != 0);
    memset(&probe, 0, sizeof(probe));

    struct thread *thread = thread_create_in("hog", memory_hog, &probe, space);

    CHECK(thread != NULL && thread_join(thread) == 1);
    /* mmap stopped with ENOMEM before the kernel's share was touched; the
       last refused call wanted a whole 64 MiB, hence the slack. */
    CHECK(probe.maps >= 1);
    CHECK(probe.last == -12);
    CHECK(probe.free_at_end >= reserve);
    CHECK(probe.free_at_end < reserve + 0x4000u + 64u);
    /* Everything came back with the space. */
    CHECK(pmm_frames_free() + 64u >= before);
}

/* ---------- getdents64 and kernel stack bytes ---------- */

struct dirent_probe {
    long opened;
    long got;
    uint8_t out[1024];
};

/* Leaves a recognisable pattern where the next syscall's frames will be. */
static __attribute__((noinline)) void dirty_stack(void)
{
    volatile uint8_t junk[3072];

    for (unsigned index = 0; index < sizeof(junk); index++) {
        junk[index] = 0xA5;
    }
}

static void dirent_body(void *argument)
{
    struct dirent_probe *probe = argument;
    uint64_t cr3 = thread_current()->cr3;

    (void)space_copy_out(cr3, DATA, "/dev", 5);
    probe->opened = call(SYS_OPEN, DATA, 0, 0, 0);
    if (probe->opened < 0) {
        return;
    }
    dirty_stack();
    probe->got = call(SYS_GETDENTS64, (uint64_t)probe->opened, DATA + 1024,
                      sizeof(probe->out), 0);
    if (probe->got > 0 && probe->got <= (long)sizeof(probe->out)) {
        (void)space_copy_in(cr3, probe->out, DATA + 1024,
                            (uint64_t)probe->got);
    }
    (void)call(SYS_CLOSE, (uint64_t)probe->opened, 0, 0, 0);
}

TEST(getdents_pads_records_with_zeroes)
{
    static struct dirent_probe probe;
    uint64_t space = space_create();
    unsigned padded = 0;

    CHECK(space != 0);
    CHECK(space_alloc_page(space, DATA, PAGING_WRITE | PAGING_NX) != 0);
    memset(&probe, 0, sizeof(probe));

    struct thread *thread = thread_create_in("dirents", dirent_body, &probe,
                                             space);

    CHECK(thread != NULL && thread_join(thread) == 1);
    CHECK(probe.opened >= 0);
    CHECK(probe.got > 0);
    /* Every byte after a name's NUL up to d_reclen is zero: those bytes came
       from an uninitialised kernel stack buffer, return addresses included. */
    for (long cursor = 0; cursor + 19 < probe.got;) {
        uint16_t reclen = (uint16_t)(probe.out[cursor + 16] |
                                     (probe.out[cursor + 17] << 8));
        long name = cursor + 19;
        long end = name;

        CHECK(reclen >= 24 && cursor + reclen <= probe.got);
        while (end < cursor + reclen && probe.out[end] != 0) {
            end++;
        }
        for (long byte = end; byte < cursor + reclen; byte++) {
            CHECK(probe.out[byte] == 0);
        }
        padded += (unsigned)(cursor + reclen - end - 1);
        cursor += reclen;
    }
    CHECK(padded > 0);              /* "console" leaves 5 padding bytes */
}

/* ---------- socket pool share ---------- */

#define SOCKET_HOARDERS 9

struct socket_hoard {
    volatile int count;
    volatile int done;
    long last;
};

static struct socket_hoard g_hoards[SOCKET_HOARDERS];
static volatile int g_hoard_release;

static void socket_hoarder(void *argument)
{
    struct socket_hoard *hoard = argument;
    struct thread *self = thread_current();

    self->euid = self->uid = 4000;
    for (int fd = 0; fd < (int)THREAD_MAX_FDS; fd++) {
        long result = call(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0, 0);

        hoard->last = result;
        if (result < 0) {
            break;
        }
        hoard->count++;
    }
    hoard->done = 1;
    while (!g_hoard_release) {
        thread_sleep_ticks(1);
    }
    for (int fd = 0; fd < (int)THREAD_MAX_FDS; fd++) {
        (void)call(SYS_CLOSE, (uint64_t)fd, 0, 0, 0);
    }
}

TEST(users_leave_root_a_share_of_sockets)
{
    struct thread *threads[SOCKET_HOARDERS];
    int total = 0;
    int stopped_early = 0;

    memset(g_hoards, 0, sizeof(g_hoards));
    g_hoard_release = 0;
    for (int index = 0; index < SOCKET_HOARDERS; index++) {
        uint64_t space = space_create();

        CHECK(space != 0);
        threads[index] = thread_create_in("hoard", socket_hoarder,
                                          &g_hoards[index], space);
        CHECK(threads[index] != NULL);
    }
    for (int index = 0; index < SOCKET_HOARDERS; index++) {
        while (!g_hoards[index].done) {
            thread_sleep_ticks(1);
        }
        total += g_hoards[index].count;
        /* A thread that stopped with descriptors to spare hit the pool. */
        stopped_early |= g_hoards[index].count < (int)THREAD_MAX_FDS;
    }
    /* 9 x 32 descriptors outnumber the 256 sockets: the users stopped at
       the reserve, and root still gets one. */
    CHECK(stopped_early);
    CHECK(total <= 256 - 16);

    long mine = call(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0, 0);

    CHECK(mine >= 0);
    if (mine >= 0) {
        (void)call(SYS_CLOSE, (uint64_t)mine, 0, 0, 0);
    }
    g_hoard_release = 1;
    for (int index = 0; index < SOCKET_HOARDERS; index++) {
        CHECK(thread_join(threads[index]) == 1);
    }
}
