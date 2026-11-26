#include "file.h"
#include "pipe.h"
#include "thread.h"

#include <stddef.h>

#define FILE_POOL FILE_POOL_SIZE

#define EBADF 9
#define EINVAL 22
#define EISDIR 21

static struct file g_files[FILE_POOL];

struct file *file_open(struct vfs_node *node, uint32_t flags)
{
    struct file *slot = NULL;
    unsigned available = 0;
    struct thread *self = thread_current();

    if (node == NULL) {
        return NULL;
    }
    for (unsigned index = 0; index < FILE_POOL; index++) {
        if (g_files[index].node == NULL) {
            available++;
            if (slot == NULL) {
                slot = &g_files[index];
            }
        }
    }
    /* One user may hold 32 processes of 32 descriptors, twice the pool: the
       last FILE_ROOT_RESERVE descriptions stay for root and the kernel. */
    if (slot == NULL ||
        (available <= FILE_ROOT_RESERVE && self != NULL && self->euid != 0)) {
        return NULL;
    }
    vfs_node_ref(node);
    slot->node = node;
    slot->offset = 0;
    slot->flags = flags;
    slot->references = 1;
    return slot;
}

void file_ref(struct file *file)
{
    if (file != NULL && file->references != 0) {
        file->references++;
    }
}

void file_close(struct file *file)
{
    if (file == NULL || file->references == 0) {
        return;
    }
    file->references--;
    if (file->references == 0) {
        struct vfs_node *node = file->node;

        file->node = NULL;
        file->offset = 0;
        file->flags = 0;
        vfs_node_unref(node);
    }
}

int64_t file_read(struct file *file, void *buffer, uint64_t length)
{
    if (file == NULL || file->node == NULL) {
        return -EBADF;
    }
    if ((file->flags & O_ACCMODE) == O_WRONLY) {
        return -EBADF;
    }
    /* Directories are read through getdents64, never as a byte stream. */
    if (file->node->type == VFS_DIR) {
        return -EISDIR;
    }

    /* A pipe has no offset: the shared file->offset stays untouched, so
       pipe I/O can run without the kernel lock (ADR 071). */
    if (pipe_is(file->node)) {
        return vfs_read(file->node, 0, buffer, length);
    }

    int64_t got = vfs_read(file->node, file->offset, buffer, length);

    if (got > 0) {
        file->offset += (uint64_t)got;
    }
    return got;
}

int64_t file_write(struct file *file, const void *buffer, uint64_t length)
{
    if (file == NULL || file->node == NULL) {
        return -EBADF;
    }
    if ((file->flags & O_ACCMODE) == 0) {
        return -EBADF;
    }
    if (file->node->type == VFS_DIR) {
        return -EISDIR;
    }
    if (pipe_is(file->node)) {
        return vfs_write(file->node, 0, buffer, length);
    }
    if ((file->flags & O_APPEND) != 0) {
        int64_t size = vfs_size(file->node);

        if (size < 0) {
            return size;
        }
        file->offset = (uint64_t)size;
    }

    int64_t put = vfs_write(file->node, file->offset, buffer, length);

    if (put > 0) {
        file->offset += (uint64_t)put;
    }
    return put;
}

int64_t file_seek(struct file *file, int64_t offset, unsigned whence)
{    if (file == NULL || file->node == NULL) {
        return -EBADF;
    }

    int64_t base;

    switch (whence) {
    case 0: /* SEEK_SET */
        base = 0;
        break;
    case 1: /* SEEK_CUR */
        base = (int64_t)file->offset;
        break;
    case 2: { /* SEEK_END */
        int64_t size = vfs_size(file->node);

        if (size < 0) {
            return size;
        }
        base = size;
        break;
    }
    default:
        return -EINVAL;
    }

    int64_t next = base + offset;

    if (next < 0) {
        return -EINVAL;
    }
    file->offset = (uint64_t)next;
    return next;
}

int64_t file_ioctl(struct file *file, uint64_t request, void *arg)
{
    if (file == NULL || file->node == NULL) {
        return -EBADF;
    }
    return vfs_ioctl(file->node, request, arg);
}
