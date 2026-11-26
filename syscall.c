#include "syscall.h"

#include <stddef.h>

#include "elf.h"
#include "exec.h"
#include "block.h"
#include "page_cache.h"
#include "file.h"
#include "gdt.h"
#include "kmalloc.h"
#include "percpu.h"
#include "paging.h"
#include "pmm.h"
#include "random.h"
#include "rtc.h"
#include "serial.h"
#include "space.h"
#include "string.h"
#include "thread.h"
#include "timer.h"
#include "tty.h"
#include "devfs.h"
#include "kprintf.h"
#include "lock.h"
#include "pipe.h"
#include "vfs.h"
#include "socket.h"

#define MSR_EFER 0xC0000080u
#define MSR_STAR 0xC0000081u
#define MSR_LSTAR 0xC0000082u
#define MSR_SFMASK 0xC0000084u

#define EFER_SCE (1ull << 0)

/* SYSRET derives user SS from STAR[63:48] + 8 and user CS from + 16, both
   with RPL 3. 0x20 is the upper half of the TSS descriptor, which is fine:
   only the arithmetic is used, never the descriptor. Result: SS 0x28, CS
   0x30. */
#define STAR_USER_BASE 0x20ull

/* TF, IF, DF and AC are cleared on entry: syscalls run with interrupts off
   and no direction flag, so a user value cannot leak into the kernel. */
#define SFMASK_BITS 0x40700ull

#define ENOENT 2
#define ENOEXEC 8
#define EBADF 9
#define ECHILD 10
#define ENOMEM 12
#define EFAULT 14
#define EMFILE 24
#define EISDIR 21
#define ENOTDIR 20
#define EINVAL 22
#define EFBIG 27
#define EROFS 30
#define ENAMETOOLONG 36
#define ERANGE 34
#define ENOSYS 38
#define ESRCH 3
#define EACCES 13
#define EPERM 1
#define EAGAIN 11

/* mmap prot/flags, Linux values. */
#define PROT_WRITE 0x2
#define PROT_EXEC 0x4
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define O_NONBLOCK 04000u
#define O_EXCL 0200u
#define O_NOCTTY 0400u
#define O_LARGEFILE 0100000u
#define O_DIRECTORY 0200000u
#define O_NOFOLLOW 0400000u
#define O_CLOEXEC 02000000u
#define OPEN_KNOWN_FLAGS (O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | \
                          O_APPEND | O_NONBLOCK | O_LARGEFILE | O_DIRECTORY | \
                          O_NOFOLLOW | O_CLOEXEC)
#define FD_CLOEXEC 1u
#define EEXIST 17
/* F_SETFL may only change these; the access mode is fixed at open(). */
#define SETFL_MASK (O_APPEND | O_NONBLOCK)
#define WNOHANG 1u
/* Processes one non-root uid may hold, out of THREAD_MAX slots. */
#define USER_PROCESS_LIMIT 32u
#define USER_SPACE_LIMIT 0x0000800000000000ull
#define MMAP_MAX_LENGTH 0x4000000ull /* 64 MiB per call */


/* Ceiling the heap may reach, 64 MiB above the image. A process that asks for
   more than this is refused outright instead of eating the frame pool. */
#define BRK_GROWTH_LIMIT 0x4000000ull

extern void syscall_entry(void);

static uint64_t read_msr(uint32_t msr)
{
    uint32_t low;
    uint32_t high;

    __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
    return ((uint64_t)high << 32) | low;
}

static void write_msr(uint32_t msr, uint64_t value)
{
    __asm__ volatile("wrmsr" : : "c"(msr), "a"((uint32_t)value),
                     "d"((uint32_t)(value >> 32)));
}

void syscall_init_cpu(void)
{
    write_msr(MSR_EFER, read_msr(MSR_EFER) | EFER_SCE);
    write_msr(MSR_STAR,
              (STAR_USER_BASE << 48) | ((uint64_t)GDT_KERNEL_CODE << 32));
    write_msr(MSR_LSTAR, (uint64_t)(uintptr_t)syscall_entry);
    write_msr(MSR_SFMASK, SFMASK_BITS);
}

void syscall_init(void)
{
    syscall_init_cpu();
}

/* System calls that touch only the calling thread and its own address
   space run without the kernel lock. The thread fields they read are
   written by the thread itself (set*id, execve), never by another CPU
   (ADR 068); sched_yield has the scheduler's lock; the memory calls work on
   a space no other CPU modifies (a process has one thread) through the
   allocators' own locks (ADR 069). */
static int syscall_is_local(uint64_t number)
{
    switch (number) {
    case SYS_GETPID:
    case SYS_GETTID:
    case SYS_GETUID:
    case SYS_GETEUID:
    case SYS_GETGID:
    case SYS_GETEGID:
    case SYS_YIELD:
    case SYS_MMAP:
    case SYS_MUNMAP:
    case SYS_MPROTECT:
    case SYS_BRK:
        return 1;
    default:
        return 0;
    }
}

/* read and write on a pipe run without the kernel lock too (ADR 071): the
   descriptor table and the space belong to the calling thread, the file
   cannot be freed while its descriptor holds it, a pipe has no offset, and
   the buffer has its own lock. */
static int syscall_is_pipe_io(const struct syscall_frame *frame)
{
    if (frame->rax != SYS_READ && frame->rax != SYS_WRITE) {
        return 0;
    }

    struct file *file = thread_fd_get(thread_current(), frame->rdi);

    return file != NULL && pipe_is(file->node);
}

/* Called by syscall_entry. The call runs under the kernel lock (ADR 064)
   unless it is local to the thread or pipe I/O; kernel callers of
   syscall_dispatch (tests, fuzzer) already hold it. A return address past
   USER_LIMIT takes the locked path, where syscall_dispatch kills the
   process. */
void syscall_from_user(struct syscall_frame *frame)
{
    if ((syscall_is_local(frame->rax) || syscall_is_pipe_io(frame)) &&
        frame->rip < USER_LIMIT) {
        syscall_dispatch(frame);
        return;
    }
    bkl_enter();
    syscall_dispatch(frame);
    bkl_exit();
}

void user_enter(uint64_t entry, uint64_t stack_top)
{
    /* The kernel stack is abandoned with every lock level on it. */
    bkl_release_all();
    user_enter_raw(entry, stack_top);
}

/* Per-call ceiling for read and write: the kernel copies through a small
   stack buffer, so the limit only bounds how long a syscall can spin. */
#define IO_CHUNK 256ull
#define IO_MAX 0x100000ull

static int read_user_string(uint64_t cr3, uint64_t address, char *out,
                            uint64_t capacity);

/* Reads a user path and resolves it against the caller's cwd. Returns 0 on
   success or a negative errno, so callers can return it directly. */
static int read_user_path(struct thread *self, uint64_t address, char *out,
                          uint64_t size);

/* Parent of `path`, resolved with search permission, which must also grant
   write + search: creating or removing an entry changes the directory.
   Fills `name` with the last component. */
static int parent_for_change(struct thread *self, const char *path,
                             char *name, struct vfs_node **parent)
{
    char parent_path[VFS_PATH_MAX];

    if (!vfs_split_path(path, parent_path, name)) {
        return -EINVAL;
    }

    int error = vfs_lookup_as(parent_path, self->euid, self->egid, parent);

    if (error != 0) {
        return error;
    }
    if ((*parent)->type != VFS_DIR) {
        return -ENOTDIR;
    }
    return vfs_permission(*parent, self->euid, self->egid,
                          VFS_MAY_WRITE | VFS_MAY_EXEC);
}

/* Sticky directory (/tmp): an entry is removed only by its owner, the
   directory's owner or root. */
static int sticky_allows(const struct thread *self,
                         const struct vfs_node *parent,
                         const struct vfs_node *child)
{
    if ((parent->mode & VFS_MODE_STICKY) == 0 || self->euid == 0 ||
        child == NULL) {
        return 1;
    }
    return self->euid == child->uid || self->euid == parent->uid;
}

static long sys_write(struct syscall_frame *frame)
{
    uint64_t descriptor = frame->rdi;
    uint64_t buffer = frame->rsi;
    uint64_t count = frame->rdx;
    struct thread *self = thread_current();
    char chunk[IO_CHUNK];

    if (count > IO_MAX) {
        count = IO_MAX;
    }

    struct file *file = thread_fd_get(self, descriptor);

    /* Un descripteur installé passe avant tout : c'est ainsi qu'une
       redirection de la sortie (dup2 vers un fichier) prend effet. Sans
       descripteur, les sorties standards écrivent par la description ouverte
       de /dev/console quand elle existe, sinon directement sur le port
       série. La console applique l'écho, le CRLF et la discipline TTY. */
    if (file == NULL && (descriptor == 1 || descriptor == 2)) {
        struct vfs_node *console = devfs_console();

        if (console != NULL) {
            uint64_t done = 0;

            while (done < count) {
                uint64_t piece = count - done;

                if (piece > sizeof(chunk)) {
                    piece = sizeof(chunk);
                }
                if (!space_copy_in(self->cr3, chunk, buffer + done, piece)) {
                    return done > 0 ? (long)done : -EFAULT;
                }

                int64_t put = vfs_write(console, 0, chunk, piece);

                if (put <= 0) {
                    return done > 0 ? (long)done : (long)put;
                }
                done += (uint64_t)put;
                if ((uint64_t)put < piece) {
                    break;
                }
            }
            return (long)done;
        }

        uint64_t done = 0;

        while (done < count) {
            uint64_t piece = count - done;

            if (piece > sizeof(chunk)) {
                piece = sizeof(chunk);
            }
            if (!space_copy_in(self->cr3, chunk, buffer + done, piece)) {
                return done > 0 ? (long)done : -EFAULT;
            }
            for (uint64_t index = 0; index < piece; index++) {
                serial_putc(chunk[index]);
            }
            done += piece;
        }
        return (long)done;
    }

    if (file == NULL) {
        return -EBADF;
    }
    /* O_NONBLOCK: a write that would block fails with EAGAIN instead. */
    if ((file->flags & O_NONBLOCK) != 0 &&
        (vfs_poll(file->node) & VFS_POLL_OUT) == 0) {
        return -EAGAIN;
    }

    /* A pipe write of at most PIPE_BUF bytes must reach the pipe in one
       call to stay atomic (POSIX); past the stack chunk it goes through a
       kernel buffer (ADR 071). */
    if (count > sizeof(chunk) && count <= PIPE_BUF && pipe_is(file->node)) {
        uint8_t *whole = kmalloc(count);

        if (whole == NULL) {
            return -ENOMEM;
        }
        if (!space_copy_in(self->cr3, whole, buffer, count)) {
            kfree(whole);
            return -EFAULT;
        }
        self->io_nonblock = (file->flags & O_NONBLOCK) != 0;
        int64_t put = file_write(file, whole, count);
        self->io_nonblock = 0;
        kfree(whole);
        return (long)put;
    }

    uint64_t done = 0;

    while (done < count) {
        uint64_t piece = count - done;

        if (piece > sizeof(chunk)) {
            piece = sizeof(chunk);
        }
        if (!space_copy_in(self->cr3, chunk, buffer + done, piece)) {
            return done > 0 ? (long)done : -EFAULT;
        }

        self->io_nonblock = (file->flags & O_NONBLOCK) != 0;
        int64_t put = file_write(file, chunk, piece);
        self->io_nonblock = 0;

        if (put <= 0) {
            return done > 0 ? (long)done : (long)put;
        }
        done += (uint64_t)put;
        if ((uint64_t)put < piece) {
            break;
        }
    }
    return (long)done;
}

static long sys_read(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t descriptor = frame->rdi;
    uint64_t buffer = frame->rsi;
    uint64_t count = frame->rdx;
    uint8_t chunk[IO_CHUNK];

    struct file *file = thread_fd_get(self, descriptor);

    /* Un descripteur installé passe avant tout : c'est ainsi qu'une
       redirection de l'entrée (dup2 depuis un fichier) prend effet. Sans
       descripteur, l'entrée standard lit sur /dev/console quand il existe,
       via la discipline TTY (lecture bloquante jusqu'à une ligne
       complète). */
    if (file == NULL && descriptor == 0) {
        struct vfs_node *console = devfs_console();

        if (console == NULL) {
            return -EBADF;
        }
        if (count > IO_MAX) {
            count = IO_MAX;
        }

        uint64_t done = 0;

        while (done < count) {
            uint64_t piece = count - done;

            if (piece > sizeof(chunk)) {
                piece = sizeof(chunk);
            }

            int64_t got = vfs_read(console, 0, chunk, piece);

            if (got < 0) {
                return done > 0 ? (long)done : (long)got;
            }
            if (got == 0) {
                break;
            }
            if (!space_copy_out(self->cr3, buffer + done, chunk,
                                (uint64_t)got)) {
                return done > 0 ? (long)done : -EFAULT;
            }
            done += (uint64_t)got;
            if ((uint64_t)got < piece) {
                break;
            }
        }
        return (long)done;
    }

    if (file == NULL) {
        return -EBADF;
    }
    if (count > IO_MAX) {
        count = IO_MAX;
    }
    /* O_NONBLOCK: a read that would block fails with EAGAIN instead. */
    if ((file->flags & O_NONBLOCK) != 0 &&
        (vfs_poll(file->node) & VFS_POLL_IN) == 0) {
        return -EAGAIN;
    }

    uint64_t done = 0;

    while (done < count) {
        uint64_t piece = count - done;

        if (piece > sizeof(chunk)) {
            piece = sizeof(chunk);
        }

        /* Once bytes are in hand, read returns instead of waiting for
           more (POSIX): later pieces do not block. */
        self->io_nonblock = (file->flags & O_NONBLOCK) != 0 || done > 0;
        int64_t got = file_read(file, chunk, piece);
        self->io_nonblock = 0;

        if (got < 0) {
            return done > 0 ? (long)done : (long)got;
        }
        if (got == 0) {
            break;
        }
        if (!space_copy_out(self->cr3, buffer + done, chunk, (uint64_t)got)) {
            return done > 0 ? (long)done : -EFAULT;
        }
        done += (uint64_t)got;
        if ((uint64_t)got < piece) {
            break;
        }
    }
    return (long)done;
}

static long sys_open(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t flags = frame->rsi;
    char path[VFS_PATH_MAX];
    int path_error;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    /* The flags musl and busybox pass (opendir uses O_DIRECTORY|O_CLOEXEC)
       are accepted; anything unknown is still refused. */
    if ((flags & ~(uint64_t)OPEN_KNOWN_FLAGS) != 0 ||
        (flags & O_ACCMODE) == O_ACCMODE) {
        return -EINVAL;
    }
    if ((flags & O_TRUNC) != 0 && (flags & O_ACCMODE) == 0) {
        return -EINVAL;
    }
    path_error = read_user_path(self, frame->rdi, path, sizeof(path));
    if (path_error != 0) {
        return path_error;
    }

    struct vfs_node *node = NULL;
    int created_now = 0;
    int found = vfs_lookup_as(path, self->euid, self->egid, &node);

    if (found != 0 && found != -ENOENT) {
        return found; /* EACCES on a directory crossed, ENOTDIR, ... */
    }
    if (found == -ENOENT) {
        if ((flags & O_CREAT) == 0) {
            return -ENOENT;
        }

        char name[VFS_PATH_MAX];
        struct vfs_node *parent;
        int error = parent_for_change(self, path, name, &parent);

        if (error != 0) {
            return error;
        }

        /* The mode comes from open(2), filtered by the process umask, and
           the creator owns the file. */
        uint32_t mode = (uint32_t)frame->rdx & 07777u & ~self->umask;
        int created = vfs_create(parent, name, mode, &node);

        if (created != 0) {
            return created;
        }
        if (node == NULL) {
            return -EEXIST;
        }
        error = vfs_setattr(node, mode, self->euid, self->egid);
        if (error != 0 && error != -EROFS) {
            return error;
        }
        created_now = 1;
    } else if ((flags & O_CREAT) != 0 && (flags & O_EXCL) != 0) {
        return -EEXIST;
    }
    /* A directory may be opened read-only (for getdents64); writing,
       creating or truncating one is refused. */
    if (node->type == VFS_DIR) {
        if ((flags & O_ACCMODE) != O_RDONLY ||
            (flags & (O_CREAT | O_TRUNC)) != 0) {
            return -EISDIR;
        }
    } else if ((flags & O_DIRECTORY) != 0) {
        return -ENOTDIR;
    }
    /* A file just created is opened with the access asked for, whatever
       its mode (POSIX); an existing one must grant it. */
    if (!created_now) {
        unsigned want = 0;
        uint64_t access = flags & O_ACCMODE;

        if (access == O_RDONLY || access == O_RDWR) {
            want |= VFS_MAY_READ;
        }
        if (access == O_WRONLY || access == O_RDWR || (flags & O_TRUNC) != 0) {
            want |= VFS_MAY_WRITE;
        }
        int denied = vfs_permission(node, self->euid, self->egid, want);

        if (denied != 0) {
            return denied;
        }
    }
    if ((flags & O_TRUNC) != 0) {
        int64_t truncated = vfs_truncate(node, 0);

        if (truncated < 0) {
            return (long)truncated;
        }
    }

    struct file *file = file_open(node, (uint32_t)flags & ~O_CLOEXEC);

    if (file == NULL) {
        return -ENOMEM;
    }

    int descriptor = thread_fd_install(self, file);

    if (descriptor < 0) {
        file_close(file);
        return -EMFILE;
    }
    thread_fd_set_cloexec(self, (uint64_t)descriptor,
                          (flags & O_CLOEXEC) != 0);
    return descriptor;
}

static long sys_unlink(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];
    int path_error;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    path_error = read_user_path(self, frame->rdi, path, sizeof(path));
    if (path_error != 0) {
        return path_error;
    }

    char name[VFS_PATH_MAX];
    struct vfs_node *parent;
    struct vfs_node *child = NULL;
    int error = parent_for_change(self, path, name, &parent);

    if (error != 0) {
        return error;
    }
    if (vfs_lookup_as(path, self->euid, self->egid, &child) != 0) {
        return -ENOENT;
    }
    if (child->type == VFS_DIR) {
        return -EISDIR;
    }
    if (!sticky_allows(self, parent, child)) {
        return -EPERM;
    }
    return vfs_unlink(parent, name);
}

static long sys_dup(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct file *file;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    file = thread_fd_get(self, frame->rdi);
    if (file == NULL) {
        return -EBADF;
    }
    file_ref(file);

    int descriptor = thread_fd_install(self, file);

    if (descriptor < 0) {
        file_close(file); /* full table: give the reference back */
        return -EMFILE;
    }
    return descriptor;
}

static long sys_dup2(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (thread_fd_get(self, frame->rdi) == NULL) {
        return -EBADF;
    }
    if (frame->rsi >= THREAD_MAX_FDS) {
        return -EBADF;
    }
    return (long)thread_fd_dup(self, frame->rdi, frame->rsi);
}

static long sys_fstat(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct file *file = thread_fd_get(self, frame->rdi);
    struct stat statbuf;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (file == NULL) {
        return -EBADF;
    }

    if (vfs_stat(file->node, &statbuf) != 0) {
        return -EINVAL;
    }

    if (!space_copy_out(self->cr3, frame->rsi, &statbuf, sizeof(statbuf))) {
        return -EFAULT;
    }
    return 0;
}

static long sys_chdir(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];
    int path_error;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    path_error = read_user_path(self, frame->rdi, path, sizeof(path));
    if (path_error != 0) {
        return path_error;
    }

    struct vfs_node *node = NULL;
    int error = vfs_lookup_as(path, self->euid, self->egid, &node);

    if (error != 0) {
        return error;
    }
    if (node->type != VFS_DIR) {
        return -ENOTDIR;
    }
    error = vfs_permission(node, self->euid, self->egid, VFS_MAY_EXEC);
    if (error != 0) {
        return error;
    }

    uint64_t len = 0;
    while (path[len] != '\0') {
        len++;
    }
    if (len >= VFS_PATH_MAX) {
        return -ENAMETOOLONG;
    }
    for (uint64_t i = 0; i < len; i++) {
        self->cwd[i] = path[i];
    }
    self->cwd[len] = '\0';
    return 0;
}

static long sys_getcwd(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t buffer = frame->rdi;
    uint64_t size = frame->rsi;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (buffer == 0 || size == 0) {
        return -EINVAL;
    }

    uint64_t len = 0;
    while (self->cwd[len] != '\0') {
        len++;
    }

    if (len + 1 > size) {
        return -ERANGE;
    }

    if (!space_copy_out(self->cr3, buffer, self->cwd, len + 1)) {
        return -EFAULT;
    }
    return (long)len;
}

static long sys_mkdir(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];
    int path_error;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    path_error = read_user_path(self, frame->rdi, path, sizeof(path));
    if (path_error != 0) {
        return path_error;
    }
    uint32_t mode = (uint32_t)frame->rsi & 07777u & ~self->umask;
    char name[VFS_PATH_MAX];
    struct vfs_node *parent;
    int error = parent_for_change(self, path, name, &parent);

    if (error != 0) {
        return error;
    }
    error = vfs_mkdir(parent, name, mode);
    if (error == 0) {
        struct vfs_node *made = NULL;

        if (vfs_lookup_as(path, self->euid, self->egid, &made) == 0) {
            (void)vfs_setattr(made, mode, self->euid, self->egid);
        }
    }
    return error;
}

static long sys_rmdir(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];
    int path_error;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    path_error = read_user_path(self, frame->rdi, path, sizeof(path));
    if (path_error != 0) {
        return path_error;
    }

    char name[VFS_PATH_MAX];
    struct vfs_node *parent;
    struct vfs_node *child = NULL;
    int error = parent_for_change(self, path, name, &parent);

    if (error != 0) {
        return error;
    }
    if (vfs_lookup_as(path, self->euid, self->egid, &child) != 0) {
        return -ENOENT;
    }
    if (!sticky_allows(self, parent, child)) {
        return -EPERM;
    }
    return vfs_rmdir(parent, name);
}


/* Signals arrive with M14. Until then kill() answers the one question it
   can answer truthfully -- does this pid exist (signal 0) -- and refuses the
   rest with ENOSYS instead of pretending a signal was delivered. */
static long sys_kill(struct syscall_frame *frame)
{
    int64_t pid = (int64_t)frame->rdi;
    int signal = (int)frame->rsi;

    if (signal < 0 || signal > 64) {
        return -EINVAL;
    }
    if (pid <= 0) {
        return -ENOSYS; /* process groups and broadcast need M14 */
    }
    struct thread *self = thread_current();
    struct thread *target = thread_find_pid((uint64_t)pid);

    if (target == NULL) {
        return -ESRCH;
    }
    /* POSIX: the sender's real or effective uid must match the target's
       real or saved uid, unless the sender is root. */
    if (self->euid != 0 && self->uid != target->uid &&
        self->uid != target->suid && self->euid != target->uid &&
        self->euid != target->suid) {
        return -EPERM;
    }
    return signal == 0 ? 0 : -ENOSYS;
}

static long sys_getppid(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    (void)frame;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (self->parent == NULL) {
        return 0;
    }
    return (long)self->parent->pid;
}

static long sys_umask(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    uint64_t old = self->umask;

    self->umask = (uint32_t)(frame->rdi & 0777u);
    return (long)old;
}

static long sys_time(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    uint64_t now = timer_ticks() / timer_hz();
    if (frame->rdi != 0) {
        if (!space_copy_out(self->cr3, frame->rdi, &now, sizeof(now))) {
            return -EFAULT;
        }
    }
    return (long)now;
}

static long sys_access(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    int path_error = read_user_path(self, frame->rdi, path, sizeof(path));

    if (path_error != 0) {
        return path_error;
    }

    /* access(2) answers for the real ids: that is what lets a setuid
       program ask whether its caller may touch a file. */
    struct vfs_node *node = NULL;
    int error = vfs_lookup_as(path, self->uid, self->gid, &node);

    if (error != 0) {
        return error;
    }

    uint32_t mode = (uint32_t)frame->rsi;

    if ((mode & ~7u) != 0) {
        return -EINVAL;
    }
    if (mode == 0) {
        return 0; /* F_OK */
    }
    /* R_OK 4, W_OK 2, X_OK 1 are the VFS_MAY_* values. */
    return vfs_permission(node, self->uid, self->gid, mode);
}

static long sys_fchdir(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct file *file = thread_fd_get(self, frame->rdi);
    char path[VFS_PATH_MAX];

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (file == NULL) {
        return -EBADF;
    }
    if (file->node == NULL || file->node->type != VFS_DIR) {
        return -ENOTDIR;
    }
    if (vfs_permission(file->node, self->euid, self->egid, VFS_MAY_EXEC) !=
        0) {
        return -EACCES;
    }

    /* Nodes carry no parent link, so walk the tree to recover the path. */
    if (vfs_path_of(file->node, path, sizeof(path)) != 0) {
        return -ENOENT;
    }

    uint64_t len = 0;
    while (path[len] != '\0') {
        len++;
    }
    if (len >= VFS_PATH_MAX) {
        return -ENAMETOOLONG;
    }
    for (uint64_t i = 0; i < len; i++) {
        self->cwd[i] = path[i];
    }
    self->cwd[len] = '\0';
    return 0;
}

static long sys_sync(struct syscall_frame *frame)
{
    int first_error = 0;

    (void)frame;
    /* Writes go through the page cache, so flushing every dirty sector of
       every registered device is what makes sync durable. */
    for (struct bdev *bdev = bdevs; bdev != NULL; bdev = bdev->next) {
        int error = flush_page_cache(bdev);

        if (error != 0 && first_error == 0) {
            first_error = error;
        }
    }
    return first_error;
}

static long sys_stat(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    int path_error = read_user_path(self, frame->rdi, path, sizeof(path));

    if (path_error != 0) {
        return path_error;
    }

    struct vfs_node *node = NULL;
    int error = vfs_lookup_as(path, self->euid, self->egid, &node);

    if (error != 0) {
        return error;
    }

    struct stat statbuf;

    if (vfs_stat(node, &statbuf) != 0) {
        return -EINVAL;
    }

    if (!space_copy_out(self->cr3, frame->rsi, &statbuf, sizeof(statbuf))) {
        return -EFAULT;
    }
    return 0;
}

static long sys_fcntl(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct file *file = thread_fd_get(self, frame->rdi);
    uint64_t cmd = frame->rsi;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (file == NULL) {
        return -EBADF;
    }

    switch (cmd) {
    case 0: { /* F_DUPFD */
        int descriptor = thread_fd_dup(self, frame->rdi, (uint64_t)-1);

        return descriptor < 0 ? -EMFILE : descriptor;
    }
    case 1: /* F_GETFD */
        return thread_fd_get_cloexec(self, frame->rdi) ? FD_CLOEXEC : 0;
    case 2: /* F_SETFD */
        thread_fd_set_cloexec(self, frame->rdi,
                              (frame->rdx & FD_CLOEXEC) != 0);
        return 0;
    case 3: /* F_GETFL */
        return (long)file->flags;
    case 4: /* F_SETFL */
        /* Only the status flags move. Copying rdx wholesale let a process
           turn a read-only descriptor into a writable one. */
        file->flags = (file->flags & ~SETFL_MASK) |
                      ((uint32_t)frame->rdx & SETFL_MASK);
        return 0;
    default:
        return -ENOSYS;
    }
}

static long sys_pipe(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t fds_user = frame->rdi;
    int32_t fds[2]; /* int pipefd[2]: two 4-byte descriptors, not 16 bytes */
    struct vfs_node *read_end = NULL;
    struct vfs_node *write_end = NULL;
    int error;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    error = pipe_create(&read_end, &write_end);
    if (error != 0) {
        return error;
    }

    /* Every failure path below must hand back both ends: a pipe end that
       is neither installed nor closed kept its node, the pipe buffer and a
       slot of the global file pool forever -- a full descriptor table plus
       a loop of pipe() exhausted the pool for the whole system. */
    struct file *read_file = file_open(read_end, 0);
    struct file *write_file = file_open(write_end, O_WRONLY);
    if (read_file == NULL || write_file == NULL) {
        if (read_file != NULL) {
            file_close(read_file);
        } else {
            vfs_node_ref(read_end);   /* never opened: release it now */
            vfs_node_unref(read_end);
        }
        if (write_file != NULL) {
            file_close(write_file);
        } else {
            vfs_node_ref(write_end);
            vfs_node_unref(write_end);
        }
        return -ENOMEM;
    }

    int fd_read = thread_fd_install(self, read_file);
    int fd_write = fd_read < 0 ? -1 : thread_fd_install(self, write_file);
    if (fd_read < 0 || fd_write < 0) {
        if (fd_read >= 0) {
            thread_fd_close(self, (uint64_t)fd_read);
        } else {
            file_close(read_file);
        }
        file_close(write_file); /* never installed when we get here */
        return -24; /* EMFILE */
    }

    fds[0] = fd_read;
    fds[1] = fd_write;
    if (!space_copy_out(self->cr3, fds_user, fds, sizeof(fds))) {
        thread_fd_close(self, (uint64_t)fd_read);
        thread_fd_close(self, (uint64_t)fd_write);
        return -14; /* EFAULT */
    }
    return 0;
}

static long sys_getdents64(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t fd = frame->rdi;
    uint64_t buffer = frame->rsi;
    uint64_t count = frame->rdx;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }

    struct file *file = thread_fd_get(self, fd);
    if (file == NULL) {
        return -EBADF;
    }

    struct vfs_node *node = file->node;
    if (node == NULL || node->type != VFS_DIR) {
        return -ENOTDIR;
    }

    /* The directory position lives in the open file description, so a second
       getdents64 continues where the first stopped instead of returning the
       same entries forever. Every readdir counts the offset in bytes of
       linux_dirent64 output already produced. */
    uint64_t offset = file->offset;
    uint8_t local_buf[512];
    uint64_t total = 0;

    while (total < count) {
        uint64_t to_read = count - total;
        if (to_read > sizeof(local_buf)) {
            to_read = sizeof(local_buf);
        }

        /* Filesystems write each record's name and NUL, not the padding up
           to d_reclen: without this, those bytes were old kernel stack,
           return addresses included, readable by any user (KASLR). */
        memset(local_buf, 0, sizeof(local_buf));
        int64_t got = vfs_readdir(node, offset, local_buf, to_read);
        if (got < 0) {
            return (long)got;
        }
        if (got == 0) {
            break;
        }

        if ((uint64_t)got > to_read) {
            return -EINVAL; /* a filesystem overran its buffer */
        }
        if (!space_copy_out(self->cr3, buffer + total, local_buf,
                            (uint64_t)got)) {
            return total != 0 ? (long)total : -EFAULT;
        }

        offset += (uint64_t)got;
        total += (uint64_t)got;
        file->offset = offset;
    }

    if (total == 0 && count != 0 && count < sizeof(local_buf)) {
        /* Probe whether an entry exists that did not fit. */
        int64_t probe = vfs_readdir(node, offset, local_buf,
                                    sizeof(local_buf));

        if (probe > 0) {
            return -EINVAL;
        }
    }
    return (long)total;
}

static long sys_close(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    if (thread_fd_close(self, frame->rdi) != 0) {
        return -EBADF;
    }
    return 0;
}

static long sys_lseek(struct syscall_frame *frame)
{
    struct file *file = thread_fd_get(thread_current(), frame->rdi);

    if (file == NULL) {
        return -EBADF;
    }
    return file_seek(file, (int64_t)frame->rsi, (unsigned)frame->rdx);
}

static long sys_ioctl(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct file *file = thread_fd_get(self, frame->rdi);
    uint64_t request = frame->rsi;
    uint64_t argument = frame->rdx;

    if (file == NULL) {
        return -EBADF;
    }

    struct termios term;

    memset(&term, 0, sizeof(term)); /* 3 padding bytes go to the user */
    switch (request) {
    case TTY_TCGETS: {
        int64_t result = file_ioctl(file, request, &term);

        if (result < 0) {
            return (long)result;
        }
        if (!space_copy_out(self->cr3, argument, &term, sizeof(term))) {
            return -EFAULT;
        }
        return 0;
    }
    case TTY_TCSETS:
    case TTY_TCSETSW:
    case TTY_TCSETSF:
        if (!space_copy_in(self->cr3, &term, argument, sizeof(term))) {
            return -EFAULT;
        }
        return (long)file_ioctl(file, request, &term);
    default:
        return (long)file_ioctl(file, request, NULL);
    }
}

/* Physical memory an unprivileged process may not take: the kernel and root
   keep 1/16 of RAM (at least 2 MiB). Without it, a user looping on mmap took
   every frame and the kernel could no longer allocate a page table, a socket
   buffer or a thread stack. 1 when `pages` more frames would cross it. */
static int user_memory_reserved(const struct thread *self, uint64_t pages)
{
    uint64_t reserve = pmm_frames_total() / 16u;
    uint64_t available = pmm_frames_free();

    if (self->euid == 0) {
        return 0;
    }
    if (reserve < 512u) {
        reserve = 512u;
    }
    return available < reserve || available - reserve < pages;
}

static long sys_brk(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t requested = frame->rdi;

    if (self->cr3 == 0 || self->brk_start == 0) {
        return -ENOMEM;
    }
    if (requested == 0) {
        return (long)self->brk_end;
    }
    if (requested < self->brk_start ||
        requested > self->brk_start + BRK_GROWTH_LIMIT) {
        return (long)self->brk_end;
    }

    uint64_t page = (self->brk_end + 0xFFFull) & ~0xFFFull;
    uint64_t end = (requested + 0xFFFull) & ~0xFFFull;

    if (end > page && user_memory_reserved(self, (end - page) >> 12)) {
        return (long)self->brk_end;
    }
    while (page < end) {
        /* A shrink does not unmap, so a later grow can find the page already
           there; that is not a failure. The reserve is checked again per
           page: brk runs without the kernel lock, so other processes may
           allocate meanwhile (ADR 069). */
        if (space_translate(self->cr3, page) == 0 &&
            (user_memory_reserved(self, 1) ||
             space_alloc_page(self->cr3, page,
                              PAGING_WRITE | PAGING_NX | PAGING_USER) == 0)) {
            return (long)self->brk_end;
        }
        page += 0x1000;
    }

    self->brk_end = requested;
    return (long)requested;
}

static void copy_bytes(uint8_t *destination, const uint8_t *source,
                       uint64_t length)
{
    for (uint64_t index = 0; index < length; index++) {
        destination[index] = source[index];
    }
}

/* First kernel code of a forked child. The frame the parent handed over lives
   in a kmalloc block; it is copied onto this thread's own kernel stack, which
   is abandoned by user_return_from_frame anyway, then freed. */
static void fork_child_entry(void *arg)
{
    struct syscall_frame *saved = arg;
    struct syscall_frame frame;

    copy_bytes((uint8_t *)&frame, (const uint8_t *)saved, sizeof(frame));
    kfree(saved);

    frame.rax = 0; /* a child sees fork() return 0 */
    bkl_release_all();
    user_return_from_frame(&frame);
}

static long sys_fork(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    if (self->cr3 == 0) {
        return -ENOSYS;
    }

    /* RLIMIT_NPROC-like cap: an unprivileged user cannot take every thread
       slot of the system with a fork bomb. Root is exempt. */
    if (self->uid != 0 && thread_count_for_uid(self->uid) >= USER_PROCESS_LIMIT) {
        return -EAGAIN;
    }

    uint64_t space = space_clone(self->cr3);

    if (space == 0) {
        return -ENOMEM;
    }
    /* The copy's size is only known once made. */
    if (user_memory_reserved(self, 0)) {
        space_destroy(space);
        return -ENOMEM;
    }

    struct syscall_frame *saved = kmalloc(sizeof(*saved));

    if (saved == NULL) {
        space_destroy(space);
        return -ENOMEM;
    }
    copy_bytes((uint8_t *)saved, (const uint8_t *)frame, sizeof(*saved));

    struct thread *child = thread_create_in("fork", fork_child_entry, saved,
                                           space);
    if (child == NULL) {
        kfree(saved);
        space_destroy(space);
        return -ENOMEM;
    }

    /* The syscall runs with IF clear, so the child cannot be scheduled before
       these fields are set. */
    child->parent = self;
    child->brk_start = self->brk_start;
    child->brk_end = self->brk_end;
    child->mmap_next = self->mmap_next;
    child->uid = self->uid;
    child->euid = self->euid;
    child->suid = self->suid;
    child->gid = self->gid;
    child->egid = self->egid;
    child->sgid = self->sgid;
    child->umask = self->umask;
    child->fs_base = self->fs_base;
    child->gs_base = self->gs_base;
    for (unsigned index = 0; index < sizeof(child->cwd); index++) {
        child->cwd[index] = self->cwd[index];
    }
    copy_bytes(child->fpu, self->fpu, sizeof(self->fpu));

    /* fork shares the open file descriptions, so the offset moves for both
       processes. IF is clear here, so the child cannot run before the table
       is complete. */
    for (unsigned index = 0; index < THREAD_MAX_FDS; index++) {
        child->files[index] = self->files[index];
        if (child->files[index] != NULL) {
            file_ref(child->files[index]);
        }
    }
    child->fd_cloexec = self->fd_cloexec;

    return (long)child->pid;
}

static long sys_wait4(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t wanted = frame->rdi;
    uint64_t status_user = frame->rsi;
    uint64_t options = frame->rdx;
    struct thread *child;

    if ((int64_t)wanted == 0 || (int64_t)wanted < -1) {
        return -ENOSYS; /* process groups arrive with M14 */
    }

    for (;;) {
        child = thread_find_child(self, wanted);
        if (child == NULL) {
            return -ECHILD;
        }
        if (child->state == THREAD_DEAD) {
            break;
        }
        if ((options & WNOHANG) != 0) {
            return 0;
        }
        /* IF is clear on this path, so the scan and the sleep cannot be split
           by the child exiting: no wake is lost. */
        waitqueue_wait(&self->child_exit);
    }

    /* Linux encoding: exit code in bits 8..15, or the killing signal in
       bits 0..6 (WIFSIGNALED). */
    int32_t status = child->exit_signal != 0
                         ? (int32_t)(child->exit_signal & 0x7F)
                         : (int32_t)((child->exit_code & 0xFF) << 8);
    uint64_t pid = child->pid;

    thread_reap(child);

    if (status_user != 0 &&
        !space_copy_out(self->cr3, status_user, &status, sizeof(status))) {
        return -EFAULT;
    }
    return (long)pid;
}

/* Reads a NUL-terminated user string into `out`. Returns 0 on a fault or a
   string that does not fit, so a missing terminator can never run away. */
static int read_user_string(uint64_t cr3, uint64_t address, char *out,
                            uint64_t capacity)
{
    for (uint64_t index = 0; index + 1 < capacity; index++) {
        char byte;

        if (!space_copy_in(cr3, &byte, address + index, 1)) {
            return 0;
        }
        out[index] = byte;
        if (byte == '\0') {
            return 1;
        }
    }
    return 0;
}

/* Reads a user path and turns it into an absolute, normalised path relative to
   the caller's cwd. A relative path no longer depends on the VFS knowing about
   dot-dot, and every syscall that takes a path goes through here. */
static int read_user_path(struct thread *self, uint64_t address, char *out,
                          uint64_t size)
{
    char raw[VFS_PATH_MAX];

    if (!read_user_string(self->cr3, address, raw, sizeof(raw))) {
        return -ENAMETOOLONG;
    }
    return vfs_resolve_path(self->cwd, raw, out, size);
}

/* Executable images are streamed out of the VFS straight into segment pages;
   1 MiB is far above anything the initramfs carries and keeps the walk
   bounded. */
/* Copies the argument and environment vectors of an execve into the kernel.
   The pool is static: a syscall runs with interrupts off, so no other thread
   can be inside an exec at the same time. */
static char g_exec_strings[EXEC_STRING_POOL];

/* A program starts with the console on the three standard descriptors, unless
   the caller already placed something there: a shell that redirected its
   output keeps its redirection across exec. */
static void install_standard_descriptors(struct thread *self)
{
    struct vfs_node *console = devfs_console();

    if (console == NULL) {
        return;
    }

    static const uint32_t flags[3] = {O_RDONLY, O_WRONLY, O_WRONLY};

    for (uint64_t descriptor = 0; descriptor < 3; descriptor++) {
        if (thread_fd_get(self, descriptor) != NULL) {
            continue;
        }
        struct file *file = file_open(console, flags[descriptor]);

        if (file == NULL) {
            continue;
        }
        thread_fd_set(self, descriptor, file);
    }
}

static long sys_execve(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    int path_error = read_user_path(self, frame->rdi, path, sizeof(path));

    if (path_error != 0) {
        return path_error;
    }

    struct exec_args args;
    uint64_t used = 0;

    memset(&args, 0, sizeof(args));
    args.path = path;
    args.uid = self->uid;
    args.gid = self->gid;
    args.euid = self->euid;
    args.egid = self->egid;

    int error = exec_read_user_strings(self->cr3, frame->rsi, g_exec_strings,
                                       sizeof(g_exec_strings), &used,
                                       args.argv, EXEC_MAX_ARGS);
    if (error != 0) {
        return error;
    }
    error = exec_read_user_strings(self->cr3, frame->rdx, g_exec_strings,
                                   sizeof(g_exec_strings), &used,
                                   args.envp, EXEC_MAX_ARGS);
    if (error != 0) {
        return error;
    }

    struct exec_result result;

    error = exec_prepare(&args, &result);
    if (error != 0) {
        return error;
    }

    /* The old tables are still loaded while they are freed, but nothing in
       this window touches user memory and IF is clear, so no interrupt can
       walk them. The switch to the new space happens before the return. */
    uint64_t old = self->cr3;
    thread_install_space(result.space);
    space_destroy(old);
    thread_set_brk(self, result.brk);
    self->mmap_next = result.mmap_base;
    thread_set_fs_base(0);
    thread_set_gs_base(0);
    /* Setuid/setgid: the saved id follows the new effective id (POSIX), so
       the program can drop and regain it with seteuid. */
    self->euid = result.euid;
    self->suid = result.euid;
    self->egid = result.egid;
    self->sgid = result.egid;
    /* Descriptors marked close-on-exec must not reach the new program. */
    thread_fd_close_on_exec(self);
    install_standard_descriptors(self);

    struct syscall_frame fresh;

    for (unsigned index = 0; index < sizeof(fresh); index++) {
        ((uint8_t *)&fresh)[index] = 0;
    }
    fresh.rip = result.entry;
    fresh.rflags = 0x202;
    fresh.rsp = result.rsp;

    user_return_from_frame(&fresh);
}

static long sys_mmap(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t hint = frame->rdi;
    uint64_t length = frame->rsi;
    uint64_t prot = frame->rdx;
    uint64_t flags = frame->r10;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    /* No file mappings before the VFS exists. */
    if ((flags & MAP_PRIVATE) == 0 || (flags & MAP_ANONYMOUS) == 0) {
        return -ENOSYS;
    }
    if (length == 0 || length > MMAP_MAX_LENGTH) {
        return -EINVAL;
    }

    length = (length + 0xFFFull) & ~0xFFFull;
    if (user_memory_reserved(self, length >> 12)) {
        return -ENOMEM;
    }

    uint64_t virt;

    if ((flags & MAP_FIXED) != 0) {
        if ((hint & 0xFFFull) != 0) {
            return -EINVAL;
        }
        virt = hint;
    } else {
        virt = self->mmap_next;
    }

    if (virt < 0x10000 || virt >= USER_MMAP_LIMIT ||
        length > USER_MMAP_LIMIT - virt) {
        return -ENOMEM;
    }
    /* W^X: a page is never writable and executable at once (ADR 024). */
    if ((prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0) {
        return -EACCES;
    }

    uint64_t map_flags = PAGING_NX;
    if ((prot & PROT_EXEC) != 0) {
        map_flags &= ~PAGING_NX;
    }
    if ((prot & PROT_WRITE) != 0) {
        map_flags |= PAGING_WRITE;
    }

    uint64_t mapped = 0;

    while (mapped < length) {
        /* Per page as well as up front: without the kernel lock, two
           processes could pass the first check together (ADR 069). */
        if (user_memory_reserved(self, 1) ||
            space_alloc_page(self->cr3, virt + mapped,
                             map_flags | PAGING_USER) == 0) {
            break;
        }
        mapped += 0x1000;
    }

    if (mapped < length) {
        /* Roll back: a half-mapped region must not stay attached to a process
           that believes mmap failed. */
        for (uint64_t offset = 0; offset < mapped; offset += 0x1000) {
            uint64_t physical =
                space_unmap_page(self->cr3, virt + offset);

            if (physical != 0) {
                pmm_free_frame(physical);
            }
        }
        paging_flush_tlb();
        return -ENOMEM;
    }

    self->mmap_next = virt + length;
    return (long)virt;
}

static long sys_munmap(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t addr = frame->rdi;
    uint64_t length = frame->rsi;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (length == 0 || (addr & 0xFFFull) != 0 || addr >= USER_SPACE_LIMIT ||
        length > USER_SPACE_LIMIT - addr) {
        return -EINVAL;
    }
    length = (length + 0xFFFull) & ~0xFFFull;
    if (length > USER_SPACE_LIMIT - addr) {
        return -EINVAL;
    }

    /* The range walk skips absent tables, so a huge length cannot keep the
       CPU in the kernel with interrupts off. */
    (void)space_unmap_range(self->cr3, addr, length);
    paging_flush_tlb();
    return 0;
}

static long sys_mprotect(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t addr = frame->rdi;
    uint64_t length = frame->rsi;
    uint64_t prot = frame->rdx;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if ((addr & 0xFFFull) != 0 || addr >= USER_SPACE_LIMIT ||
        length > USER_SPACE_LIMIT - addr) {
        return -EINVAL;
    }
    if (length == 0) {
        return 0;
    }
    length = (length + 0xFFFull) & ~0xFFFull;
    if (length > USER_SPACE_LIMIT - addr) {
        return -EINVAL;
    }
    if ((prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0) {
        return -EACCES; /* W^X, ADR 024 */
    }

    /* PROT_NONE keeps the frame but drops USER, so ring 3 faults and the
       kernel's user copies refuse the page. */
    uint64_t map_flags = PAGING_NX;

    if (prot != 0) {
        map_flags |= PAGING_USER;
    }
    if ((prot & PROT_EXEC) != 0) {
        map_flags &= ~PAGING_NX;
    }
    if ((prot & PROT_WRITE) != 0) {
        map_flags |= PAGING_WRITE;
    }

    /* Linux fails with ENOMEM on the first unmapped page; the loop is
       therefore bounded by the pages the process really has. The previous
       version passed (cr3, addr, flags) to the kernel's paging_protect(virt,
       length, flags): it walked the kernel tables at the address of the PML4
       and reported success without changing anything. */
    long result = 0;

    for (uint64_t offset = 0; offset < length; offset += 0x1000) {
        if (!space_protect(self->cr3, addr + offset, map_flags)) {
            result = -ENOMEM;
            break;
        }
    }
    paging_flush_tlb();
    return result;
}

static void sys_exit(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    self->exit_code = (int)frame->rdi;

    /* This path never reaches the sysretq in the exit stub. Nothing needs
       restoring here: the per-CPU block is reached by address, not via GS. */
    thread_exit();
}

/* ---------- calls musl and busybox need ---------- */

#define MSR_FS_BASE 0xC0000100u
#define MSR_GS_BASE 0xC0000101u

/* ARCH_SET_FS and ARCH_SET_GS, the only two codes musl uses (it points the
   thread pointer at the TLS block it built). */
#define ARCH_SET_GS 0x1001u
#define ARCH_SET_FS 0x1002u
#define ARCH_GET_FS 0x1003u
#define ARCH_GET_GS 0x1004u

/* User addresses live below this line; anything else would fault the MSR
   write with a general protection error. */
#define USER_ADDRESS_LIMIT 0x0000800000000000ull

static long sys_arch_prctl(struct syscall_frame *frame)
{
    uint64_t code = frame->rdi;
    uint64_t address = frame->rsi;

    switch (code) {
    case ARCH_SET_FS:
        if (address >= USER_ADDRESS_LIMIT) {
            return -EFAULT;
        }
        thread_set_fs_base(address);
        return 0;
    case ARCH_SET_GS:
        if (address >= USER_ADDRESS_LIMIT) {
            return -EFAULT;
        }
        thread_set_gs_base(address);
        return 0;
    case ARCH_GET_GS: {
        uint64_t value = thread_current()->gs_base;

        if (!space_copy_out(thread_current()->cr3, address, &value,
                            sizeof(value))) {
            return -EFAULT;
        }
        return 0;
    }
    case ARCH_GET_FS: {
        uint64_t value = thread_current()->fs_base;

        if (!space_copy_out(thread_current()->cr3, address, &value,
                            sizeof(value))) {
            return -EFAULT;
        }
        return 0;
    }
    default:
        return -EINVAL;
    }
}

/* The C library stores the address of its clear_child_tid slot here and
   expects the thread id back. */
static long sys_set_tid_address(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    self->clear_child_tid = frame->rdi;
    return (long)self->pid;
}

/* Linux utsname: six 65-byte fields, no NUL requirement. */
struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static void copy_ascii(char *destination, const char *source, uint64_t size)
{
    for (uint64_t index = 0; index + 1 < size; index++) {
        destination[index] = source[index];
        if (source[index] == '\0') {
            return;
        }
    }
    destination[size - 1] = '\0';
}

static long sys_uname(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct utsname names;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }

    for (unsigned index = 0; index < sizeof(names); index++) {
        ((uint8_t *)&names)[index] = 0;
    }

    copy_ascii(names.sysname, "Linux", sizeof(names.sysname));
    copy_ascii(names.nodename, "kestrel", sizeof(names.nodename));
    copy_ascii(names.release, "6.6.0-kestrel", sizeof(names.release));
    copy_ascii(names.version, "kestrel 0.1 x86_64", sizeof(names.version));
    copy_ascii(names.machine, "x86_64", sizeof(names.machine));
    copy_ascii(names.domainname, "(none)", sizeof(names.domainname));

    if (!space_copy_out(self->cr3, frame->rdi, &names, sizeof(names))) {
        return -EFAULT;
    }
    return 0;
}

/* CLOCK_REALTIME and CLOCK_MONOTONIC, in nanoseconds. */
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID 3

static uint64_t clock_now(int clock_id)
{
    if (clock_id == CLOCK_REALTIME) {
        uint64_t seconds = 0;

        if (rtc_read_time(&seconds) == 0) {
            return seconds * 1000000000ull;
        }
    }
    unsigned hz = timer_hz();

    if (hz == 0) {
        hz = 100;
    }
    return timer_ticks() * (1000000000ull / hz);
}

static long sys_clock_gettime(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    int clock_id = (int)frame->rdi;
    uint64_t nanoseconds;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (clock_id != CLOCK_REALTIME && clock_id != CLOCK_MONOTONIC &&
        clock_id != CLOCK_PROCESS_CPUTIME_ID &&
        clock_id != CLOCK_THREAD_CPUTIME_ID) {
        return -EINVAL;
    }

    nanoseconds = clock_now(clock_id);

    struct timespec value;
    value.tv_sec = (long)(nanoseconds / 1000000000ull);
    value.tv_nsec = (long)(nanoseconds % 1000000000ull);

    if (!space_copy_out(self->cr3, frame->rsi, &value, sizeof(value))) {
        return -EFAULT;
    }
    return 0;
}

static long sys_clock_getres(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct timespec value;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }

    value.tv_sec = 0;
    value.tv_nsec = 1000;

    if (!space_copy_out(self->cr3, frame->rsi, &value, sizeof(value))) {
        return -EFAULT;
    }
    return 0;
}

/* Linux struct timeval on x86-64. */
struct timeval {
    long tv_sec;
    long tv_usec;
};

static long sys_gettimeofday(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t seconds = 0;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (rtc_read_time(&seconds) != 0) {
        seconds = timer_ticks() / timer_hz();
    }

    struct timeval value;
    value.tv_sec = (long)seconds;
    value.tv_usec = 0;

    if (frame->rdi != 0 &&
        !space_copy_out(self->cr3, frame->rdi, &value, sizeof(value))) {
        return -EFAULT;
    }
    if (frame->rsi != 0 &&
        !space_copy_out(self->cr3, frame->rsi, &value, sizeof(value))) {
        return -EFAULT;
    }
    return 0;
}

/* Linux struct tms: four clock ticks. */
struct tms {
    long utime;
    long stime;
    long cutime;
    long cstime;
};

static long sys_times(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct tms value;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }

    value.utime = 0;
    value.stime = 0;
    value.cutime = 0;
    value.cstime = 0;

    if (frame->rdi != 0 &&
        !space_copy_out(self->cr3, frame->rdi, &value, sizeof(value))) {
        return -EFAULT;
    }
    return (long)timer_ticks();
}

/* Linux struct sysinfo. */
struct sysinfo {
    long uptime;
    unsigned long loads[3];
    unsigned long totalram;
    unsigned long freeram;
    unsigned long sharedram;
    unsigned long bufferram;
    unsigned long totalswap;
    unsigned long freeswap;
    unsigned short procs;
    unsigned short pad;
    unsigned long totalhigh;
    unsigned long freehigh;
    unsigned int mem_unit;
    char _f[20 - 2 * sizeof(long) - sizeof(int)];
};

static long sys_sysinfo(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct sysinfo value;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }

    for (unsigned index = 0; index < sizeof(value); index++) {
        ((uint8_t *)&value)[index] = 0;
    }

    value.uptime = (long)(timer_ticks() / timer_hz());
    value.procs = (unsigned short)thread_live();
    value.mem_unit = 1;

    if (!space_copy_out(self->cr3, frame->rdi, &value, sizeof(value))) {
        return -EFAULT;
    }
    return 0;
}

/* Linux struct rusage. */
struct rusage {
    struct timeval ru_utime;
    struct timeval ru_stime;
    long ru_maxrss;
    long ru_ixrss;
    long ru_idrss;
    long ru_isrss;
    long ru_minflt;
    long ru_majflt;
    long ru_nswap;
    long ru_inblock;
    long ru_oublock;
    long ru_msgsnd;
    long ru_msgrcv;
    long ru_nsignals;
    long ru_nvcsw;
    long ru_nivcsw;
};

static long sys_getrusage(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct rusage value;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }

    for (unsigned index = 0; index < sizeof(value); index++) {
        ((uint8_t *)&value)[index] = 0;
    }

    if (!space_copy_out(self->cr3, frame->rsi, &value, sizeof(value))) {
        return -EFAULT;
    }
    return 0;
}

/* Linux resource limits, x86-64 numbering. */
#define RLIMIT_STACK 3
#define RLIMIT_NOFILE 7
#define RLIMIT_NPROC 6
#define RLIM_INFINITY 0xFFFFFFFFFFFFFFFFull
#define RLIMIT_STACK_VALUE 0x800000ull
#define RLIMIT_NOFILE_VALUE 1024ull

static long sys_getrlimit(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t resource = frame->rdi;
    uint64_t soft;
    uint64_t hard;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }

    if (resource == RLIMIT_NPROC) {
        soft = USER_PROCESS_LIMIT;
        hard = USER_PROCESS_LIMIT;
    } else if (resource == RLIMIT_STACK) {
        soft = RLIMIT_STACK_VALUE;
        hard = RLIMIT_STACK_VALUE;
    } else if (resource == RLIMIT_NOFILE) {
        soft = RLIMIT_NOFILE_VALUE;
        hard = RLIMIT_NOFILE_VALUE;
    } else {
        soft = RLIM_INFINITY;
        hard = RLIM_INFINITY;
    }

    /* struct rlimit: two unsigned longs, soft then hard. */
    uint64_t limits[2];

    limits[0] = soft;
    limits[1] = hard;

    if (!space_copy_out(self->cr3, frame->rsi, limits, sizeof(limits))) {
        return -EFAULT;
    }
    return 0;
}

static long sys_setrlimit(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    (void)frame;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    /* The kernel has no per-process limit table yet; the values musl asks
       for are the ones the kernel already enforces. */
    return 0;
}

/* Signal handling arrives with M14. The calls are accepted so a program that
   installs a handler does not treat the kernel as broken, but no handler is
   ever run. */
static long sys_rt_sigaction(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    (void)frame;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    return 0;
}

static long sys_rt_sigprocmask(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    (void)frame;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    return 0;
}

static long sys_nanosleep(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct timespec request;
    struct timespec remaining;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (!space_copy_in(self->cr3, &request, frame->rdi, sizeof(request))) {
        return -EFAULT;
    }
    if (request.tv_sec < 0 || request.tv_nsec < 0 ||
        request.tv_nsec > 999999999L) {
        return -EINVAL;
    }

    uint64_t nanoseconds = (uint64_t)request.tv_sec * 1000000000ull +
                           (uint64_t)request.tv_nsec;
    unsigned hz = timer_hz();

    if (hz == 0) {
        hz = 100;
    }
    uint64_t ticks = (nanoseconds * hz) / 1000000000ull;

    if (ticks > 0) {
        thread_sleep_ticks(ticks);
    }

    remaining.tv_sec = 0;
    remaining.tv_nsec = 0;
    if (frame->rsi != 0 &&
        !space_copy_out(self->cr3, frame->rsi, &remaining,
                        sizeof(remaining))) {
        return -EFAULT;
    }
    return 0;
}

/* The VFS has no symbolic links, so lstat answers what stat answers and
   readlink refuses. */
static long sys_lstat(struct syscall_frame *frame)
{
    return sys_stat(frame);
}

static long sys_readlink(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    (void)frame;

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    return -EINVAL;
}

static long sys_getrandom(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint64_t buffer = frame->rdi;
    uint64_t length = frame->rsi;
    uint8_t chunk[64];

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (length > 0x100000ull) {
        length = 0x100000ull;
    }

    uint64_t done = 0;

    while (done < length) {
        uint64_t piece = length - done;

        if (piece > sizeof(chunk)) {
            piece = sizeof(chunk);
        }
        random_bytes(chunk, piece);
        if (!space_copy_out(self->cr3, buffer + done, chunk, piece)) {
            return done > 0 ? (long)done : -EFAULT;
        }
        done += piece;
    }
    return (long)done;
}

static long sys_ftruncate(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct file *file = thread_fd_get(self, frame->rdi);

    if (self->cr3 == 0) {
        return -ENOSYS;
    }
    if (file == NULL) {
        return -EBADF;
    }
    /* Truncation is a write: a read-only descriptor may not do it. */
    if ((file->flags & O_ACCMODE) == O_RDONLY ||
        file->node == NULL || file->node->type != VFS_FILE) {
        return -EINVAL;
    }
    if ((int64_t)frame->rsi < 0) {
        return -EINVAL;
    }
    return (long)vfs_truncate(file->node, (uint64_t)frame->rsi);
}

/* ---------- credentials (M10a) ---------- */

/* -1 in a set*id call leaves the id unchanged. */
#define ID_KEEP 0xFFFFFFFFu

static int id_is_one_of(uint32_t id, uint32_t a, uint32_t b, uint32_t c)
{
    return id == a || id == b || id == c;
}

/* setuid(2): root sets all three ids (that is how a daemon drops root for
   good); anyone else may only switch the effective id to its real or
   saved one. */
static long sys_setuid(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint32_t uid = (uint32_t)frame->rdi;

    if (uid == ID_KEEP) {
        return -EINVAL;
    }
    if (self->euid == 0) {
        self->uid = uid;
        self->euid = uid;
        self->suid = uid;
        return 0;
    }
    if (uid == self->uid || uid == self->suid) {
        self->euid = uid;
        return 0;
    }
    return -EPERM;
}

static long sys_setgid(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    uint32_t gid = (uint32_t)frame->rdi;

    if (gid == ID_KEEP) {
        return -EINVAL;
    }
    if (self->euid == 0) {
        self->gid = gid;
        self->egid = gid;
        self->sgid = gid;
        return 0;
    }
    if (gid == self->gid || gid == self->sgid) {
        self->egid = gid;
        return 0;
    }
    return -EPERM;
}

/* setresuid/setresgid: an unprivileged caller may only shuffle the three
   values it already holds. */
static long set_three(uint32_t *real, uint32_t *effective, uint32_t *saved,
                      uint32_t r, uint32_t e, uint32_t s, int privileged)
{
    if (!privileged) {
        if ((r != ID_KEEP && !id_is_one_of(r, *real, *effective, *saved)) ||
            (e != ID_KEEP && !id_is_one_of(e, *real, *effective, *saved)) ||
            (s != ID_KEEP && !id_is_one_of(s, *real, *effective, *saved))) {
            return -EPERM;
        }
    }
    if (r != ID_KEEP) {
        *real = r;
    }
    if (e != ID_KEEP) {
        *effective = e;
    }
    if (s != ID_KEEP) {
        *saved = s;
    }
    return 0;
}

static long sys_setresuid(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    return set_three(&self->uid, &self->euid, &self->suid,
                     (uint32_t)frame->rdi, (uint32_t)frame->rsi,
                     (uint32_t)frame->rdx, self->euid == 0);
}

static long sys_setresgid(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    return set_three(&self->gid, &self->egid, &self->sgid,
                     (uint32_t)frame->rdi, (uint32_t)frame->rsi,
                     (uint32_t)frame->rdx, self->euid == 0);
}

/* setreuid/setregid (Linux rules): the real id may become the real or
   effective one, the effective id any of the three; the saved id follows
   the new effective id when the real id is set or the effective id moves
   away from the old real id. */
static long set_two(uint32_t *real, uint32_t *effective, uint32_t *saved,
                    uint32_t r, uint32_t e, int privileged)
{
    uint32_t old_real = *real;

    if (!privileged) {
        if ((r != ID_KEEP && r != *real && r != *effective) ||
            (e != ID_KEEP && !id_is_one_of(e, *real, *effective, *saved))) {
            return -EPERM;
        }
    }
    if (r != ID_KEEP) {
        *real = r;
    }
    if (e != ID_KEEP) {
        *effective = e;
    }
    if (r != ID_KEEP || (e != ID_KEEP && e != old_real)) {
        *saved = *effective;
    }
    return 0;
}

static long sys_setreuid(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    return set_two(&self->uid, &self->euid, &self->suid,
                   (uint32_t)frame->rdi, (uint32_t)frame->rsi,
                   self->euid == 0);
}

static long sys_setregid(struct syscall_frame *frame)
{
    struct thread *self = thread_current();

    return set_two(&self->gid, &self->egid, &self->sgid,
                   (uint32_t)frame->rdi, (uint32_t)frame->rsi,
                   self->euid == 0);
}

static long get_three(uint64_t a, uint64_t b, uint64_t c, uint32_t x,
                      uint32_t y, uint32_t z)
{
    uint64_t cr3 = thread_current()->cr3;

    if (!space_copy_out(cr3, a, &x, sizeof(x)) ||
        !space_copy_out(cr3, b, &y, sizeof(y)) ||
        !space_copy_out(cr3, c, &z, sizeof(z))) {
        return -EFAULT;
    }
    return 0;
}

/* No supplementary groups yet: the list is always empty, and only root may
   (re)set it to empty -- the usual first step of a privilege drop. */
static long sys_getgroups(struct syscall_frame *frame)
{
    (void)frame;
    return 0;
}

static long sys_setgroups(struct syscall_frame *frame)
{
    if (thread_current()->euid != 0) {
        return -EPERM;
    }
    return frame->rdi == 0 ? 0 : -EINVAL;
}

/* chmod: only the owner or root. A non-root owner cannot hand a file to a
   group it is not in with the setgid bit set. */
static long change_mode(struct thread *self, struct vfs_node *node,
                        uint32_t mode)
{
    mode &= VFS_MODE_PERMS;
    if (self->euid != 0 && self->euid != node->uid) {
        return -EPERM;
    }
    if (self->euid != 0 && node->type != VFS_DIR &&
        (mode & VFS_MODE_SETGID) != 0 && node->gid != self->egid) {
        mode &= ~VFS_MODE_SETGID;
    }
    return vfs_setattr(node, mode, node->uid, node->gid);
}

/* chown: only root gives a file away; the owner may change the group to
   its own effective group. A change of ownership clears setuid/setgid on
   files, for root too (Linux since 2.2.13). */
static long change_owner(struct thread *self, struct vfs_node *node,
                         uint32_t uid, uint32_t gid)
{
    uint32_t new_uid = uid == ID_KEEP ? node->uid : uid;
    uint32_t new_gid = gid == ID_KEEP ? node->gid : gid;
    uint32_t mode = node->mode;

    if (self->euid != 0) {
        if (new_uid != node->uid || self->euid != node->uid ||
            (new_gid != node->gid && new_gid != self->egid)) {
            return -EPERM;
        }
    }
    if (node->type != VFS_DIR &&
        (new_uid != node->uid || new_gid != node->gid)) {
        mode &= ~(VFS_MODE_SETUID | VFS_MODE_SETGID);
    }
    return vfs_setattr(node, mode, new_uid, new_gid);
}

static long sys_chmod(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];
    struct vfs_node *node = NULL;
    int error = read_user_path(self, frame->rdi, path, sizeof(path));

    if (error == 0) {
        error = vfs_lookup_as(path, self->euid, self->egid, &node);
    }
    return error != 0 ? error : change_mode(self, node, (uint32_t)frame->rsi);
}

static long sys_fchmod(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct file *file = thread_fd_get(self, frame->rdi);

    if (file == NULL || file->node == NULL) {
        return -EBADF;
    }
    return change_mode(self, file->node, (uint32_t)frame->rsi);
}

static long sys_chown(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    char path[VFS_PATH_MAX];
    struct vfs_node *node = NULL;
    int error = read_user_path(self, frame->rdi, path, sizeof(path));

    if (error == 0) {
        error = vfs_lookup_as(path, self->euid, self->egid, &node);
    }
    return error != 0 ? error
                      : change_owner(self, node, (uint32_t)frame->rsi,
                                     (uint32_t)frame->rdx);
}

static long sys_fchown(struct syscall_frame *frame)
{
    struct thread *self = thread_current();
    struct file *file = thread_fd_get(self, frame->rdi);

    if (file == NULL || file->node == NULL) {
        return -EBADF;
    }
    return change_owner(self, file->node, (uint32_t)frame->rsi,
                        (uint32_t)frame->rdx);
}

void syscall_dispatch(struct syscall_frame *frame)
{
    switch (frame->rax) {
    case SYS_READ:
        frame->rax = (uint64_t)sys_read(frame);
        break;
    case SYS_OPEN:
        frame->rax = (uint64_t)sys_open(frame);
        break;
    case SYS_CLOSE:
        frame->rax = (uint64_t)sys_close(frame);
        break;
    case SYS_LSEEK:
        frame->rax = (uint64_t)sys_lseek(frame);
        break;
    case SYS_IOCTL:
        frame->rax = (uint64_t)sys_ioctl(frame);
        break;
    case SYS_UNLINK:
        frame->rax = (uint64_t)sys_unlink(frame);
        break;
    case SYS_WRITE:
        frame->rax = (uint64_t)sys_write(frame);
        break;
    case SYS_GETPID:
        frame->rax = thread_current()->pid;
        break;
    case SYS_BRK:
        frame->rax = (uint64_t)sys_brk(frame);
        break;
    case SYS_FORK:
        frame->rax = (uint64_t)sys_fork(frame);
        break;
    case SYS_WAIT4:
        frame->rax = (uint64_t)sys_wait4(frame);
        break;
    case SYS_EXECVE:
        frame->rax = (uint64_t)sys_execve(frame);
        break;
    case SYS_MMAP:
        frame->rax = (uint64_t)sys_mmap(frame);
        break;
    case SYS_YIELD:
        thread_yield();
        frame->rax = 0;
        break;
    case SYS_EXIT:
        sys_exit(frame);
        break;
    case SYS_CHDIR:
        frame->rax = (uint64_t)sys_chdir(frame);
        break;
    case SYS_GETCWD:
        frame->rax = (uint64_t)sys_getcwd(frame);
        break;
    case SYS_MKDIR:
        frame->rax = (uint64_t)sys_mkdir(frame);
        break;
    case SYS_RMDIR:
        frame->rax = (uint64_t)sys_rmdir(frame);
        break;
    case SYS_KILL:
        frame->rax = (uint64_t)sys_kill(frame);
        break;
    case SYS_GETPPID:
        frame->rax = (uint64_t)sys_getppid(frame);
        break;
    case SYS_UMASK:
        frame->rax = (uint64_t)sys_umask(frame);
        break;
    case SYS_TIME:
        frame->rax = (uint64_t)sys_time(frame);
        break;
    case SYS_RT_SIGACTION:
        frame->rax = (uint64_t)sys_rt_sigaction(frame);
        break;
    case SYS_RT_SIGPROCMASK:
        frame->rax = (uint64_t)sys_rt_sigprocmask(frame);
        break;
    case SYS_SET_TID_ADDRESS:
        frame->rax = (uint64_t)sys_set_tid_address(frame);
        break;
    case SYS_RT_SIGSUSPEND:
        frame->rax = (uint64_t)-ENOSYS;
        break;
    case SYS_PRCTL:
        frame->rax = (uint64_t)-ENOSYS;
        break;
    case SYS_ARCH_PRCTL:
        frame->rax = (uint64_t)sys_arch_prctl(frame);
        break;
    case SYS_GETRLIMIT:
        frame->rax = (uint64_t)sys_getrlimit(frame);
        break;
    case SYS_SETRLIMIT:
        frame->rax = (uint64_t)sys_setrlimit(frame);
        break;
    case SYS_NANOSLEEP:
        frame->rax = (uint64_t)sys_nanosleep(frame);
        break;
    case SYS_CLOCK_GETTIME:
        frame->rax = (uint64_t)sys_clock_gettime(frame);
        break;
    case SYS_CLOCK_GETRES:
        frame->rax = (uint64_t)sys_clock_getres(frame);
        break;
    case SYS_GETTIMEOFDAY:
        frame->rax = (uint64_t)sys_gettimeofday(frame);
        break;
    case SYS_TIMES:
        frame->rax = (uint64_t)sys_times(frame);
        break;
    case SYS_SYSINFO:
        frame->rax = (uint64_t)sys_sysinfo(frame);
        break;
    case SYS_GETRUSAGE:
        frame->rax = (uint64_t)sys_getrusage(frame);
        break;
    case SYS_UNAME:
        frame->rax = (uint64_t)sys_uname(frame);
        break;
    case SYS_LSTAT:
        frame->rax = (uint64_t)sys_lstat(frame);
        break;
    case SYS_READLINK:
        frame->rax = (uint64_t)sys_readlink(frame);
        break;
    case SYS_GETRANDOM:
        frame->rax = (uint64_t)sys_getrandom(frame);
        break;
    case SYS_FTRUNCATE:
        frame->rax = (uint64_t)sys_ftruncate(frame);
        break;
    case SYS_FSYNC:
    case SYS_FDATASYNC:
        /* The page cache is not tracked per file, so making one file durable
           means flushing every dirty sector -- exactly what sync() does.
           Returning 0 without flushing was a false promise of durability. */
        if (thread_fd_get(thread_current(), frame->rdi) == NULL) {
            frame->rax = (uint64_t)-EBADF;
        } else {
            frame->rax = (uint64_t)sys_sync(frame);
        }
        break;
    case SYS_GETUID:
        frame->rax = thread_current()->uid;
        break;
    case SYS_GETEUID:
        frame->rax = thread_current()->euid;
        break;
    case SYS_GETGID:
        frame->rax = thread_current()->gid;
        break;
    case SYS_GETEGID:
        frame->rax = thread_current()->egid;
        break;
    case SYS_SETUID:
        frame->rax = (uint64_t)sys_setuid(frame);
        break;
    case SYS_SETGID:
        frame->rax = (uint64_t)sys_setgid(frame);
        break;
    case SYS_SETREUID:
        frame->rax = (uint64_t)sys_setreuid(frame);
        break;
    case SYS_SETREGID:
        frame->rax = (uint64_t)sys_setregid(frame);
        break;
    case SYS_SETRESUID:
        frame->rax = (uint64_t)sys_setresuid(frame);
        break;
    case SYS_SETRESGID:
        frame->rax = (uint64_t)sys_setresgid(frame);
        break;
    case SYS_GETRESUID: {
        struct thread *self = thread_current();

        frame->rax = (uint64_t)get_three(frame->rdi, frame->rsi, frame->rdx,
                                         self->uid, self->euid, self->suid);
        break;
    }
    case SYS_GETRESGID: {
        struct thread *self = thread_current();

        frame->rax = (uint64_t)get_three(frame->rdi, frame->rsi, frame->rdx,
                                         self->gid, self->egid, self->sgid);
        break;
    }
    case SYS_GETGROUPS:
        frame->rax = (uint64_t)sys_getgroups(frame);
        break;
    case SYS_SETGROUPS:
        frame->rax = (uint64_t)sys_setgroups(frame);
        break;
    case SYS_CHMOD:
        frame->rax = (uint64_t)sys_chmod(frame);
        break;
    case SYS_FCHMOD:
        frame->rax = (uint64_t)sys_fchmod(frame);
        break;
    case SYS_CHOWN:
    case SYS_LCHOWN: /* no symbolic links: lchown is chown */
        frame->rax = (uint64_t)sys_chown(frame);
        break;
    case SYS_FCHOWN:
        frame->rax = (uint64_t)sys_fchown(frame);
        break;
    case SYS_GETTID:
        frame->rax = thread_current()->pid;
        break;
    case SYS_SETSID:
        frame->rax = (long)thread_current()->pid;
        break;
    case SYS_SETPGID:
    case SYS_GETPGRP:
        frame->rax = (long)thread_current()->pid;
        break;
    case SYS_EXIT_GROUP:
        sys_exit(frame);
        break;
    case SYS_POLL:
        frame->rax = (uint64_t)sys_poll(frame);
        break;
    case SYS_STAT:
        frame->rax = (uint64_t)sys_stat(frame);
        break;
    case SYS_FSTAT:
        frame->rax = (uint64_t)sys_fstat(frame);
        break;
    case SYS_GETDENTS64:
        frame->rax = (uint64_t)sys_getdents64(frame);
        break;
    case SYS_PIPE:
        frame->rax = (uint64_t)sys_pipe(frame);
        break;
    case SYS_FCNTL:
        frame->rax = (uint64_t)sys_fcntl(frame);
        break;
    case SYS_ACCESS:
        frame->rax = (uint64_t)sys_access(frame);
        break;
    case SYS_FCHDIR:
        frame->rax = (uint64_t)sys_fchdir(frame);
        break;
    case SYS_SYNC:
        frame->rax = (uint64_t)sys_sync(frame);
        break;
    case SYS_SOCKET:
        frame->rax = (uint64_t)sys_socket(frame);
        break;
    case SYS_BIND:
        frame->rax = (uint64_t)sys_bind(frame);
        break;
    case SYS_CONNECT:
        frame->rax = (uint64_t)sys_connect(frame);
        break;
    case SYS_LISTEN:
        frame->rax = (uint64_t)sys_listen(frame);
        break;
    case SYS_ACCEPT:
        frame->rax = (uint64_t)sys_accept(frame);
        break;
    case SYS_SENDTO:
        frame->rax = (uint64_t)sys_sendto(frame);
        break;
    case SYS_RECVFROM:
        frame->rax = (uint64_t)sys_recvfrom(frame);
        break;
    case SYS_SENDMSG:
    case SYS_RECVMSG:
        frame->rax = (uint64_t)-ENOSYS;
        break;
    case SYS_GETSOCKNAME:
        frame->rax = (uint64_t)sys_getsockname(frame);
        break;
    case SYS_GETPEERNAME:
        frame->rax = (uint64_t)sys_getpeername(frame);
        break;
    case SYS_SHUTDOWN:
        frame->rax = (uint64_t)sys_shutdown(frame);
        break;
    case SYS_SOCKETPAIR:
        frame->rax = (uint64_t)sys_socketpair(frame);
        break;
    case SYS_SETSOCKOPT:
        frame->rax = (uint64_t)sys_setsockopt(frame);
        break;
    case SYS_GETSOCKOPT:
        frame->rax = (uint64_t)sys_getsockopt(frame);
        break;
    case SYS_MPROTECT:
        frame->rax = (uint64_t)sys_mprotect(frame);
        break;
    case SYS_MUNMAP:
        frame->rax = (uint64_t)sys_munmap(frame);
        break;
    case SYS_DUP:
        frame->rax = (uint64_t)sys_dup(frame);
        break;
    case SYS_DUP2:
        frame->rax = (uint64_t)sys_dup2(frame);
        break;
    default:
        frame->rax = (uint64_t)-ENOSYS;
        break;
    }
    /* Non-blocking mode lasts one call, whatever path returned. */
    thread_current()->io_nonblock = 0;

    /* SYSRET loads RCX into RIP. No mapping reaches the last user page
       (USER_LIMIT), so a return address at or above it cannot come from a
       SYSCALL; if one ever did, Intel CPUs would fault in ring 0 on the user
       stack. The process dies of the SIGSEGV it would have had in ring 3. */
    if (frame->rip >= USER_LIMIT) {
        struct thread *self = thread_current();

        kprintf("kestrel: pid %u killed by signal 11 (return to %p)\n",
                (unsigned)self->pid, (void *)frame->rip);
        self->exit_signal = 11;
        self->exit_code = 128 + 11;
        thread_exit();
    }
}
