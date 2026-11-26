#include "devfs.h"

#include <stddef.h>

#include "syscall.h"
#include "tty.h"
#include "vfs.h"

#define ENOTTY 25

enum devfs_kind {
    DEVFS_NULL = 1,
    DEVFS_ZERO,
    DEVFS_CONSOLE,
};

struct devfs_entry {
    const char *name;
    enum devfs_kind kind;
    struct vfs_node node;
};

static struct devfs_entry g_entries[] = {
    {"null", DEVFS_NULL, {0}},
    {"zero", DEVFS_ZERO, {0}},
    {"console", DEVFS_CONSOLE, {0}},
};

#define DEVFS_COUNT (sizeof(g_entries) / sizeof(g_entries[0]))

static struct vfs_node g_root;
static int g_ready;

static int strings_equal(const char *left, const char *right)
{
    while (*left != '\0' && *left == *right) {
        left++;
        right++;
    }
    return *left == '\0' && *right == '\0';
}

static struct devfs_entry *find_entry(const char *name)
{
    for (unsigned index = 0; index < DEVFS_COUNT; index++) {
        if (strings_equal(g_entries[index].name, name)) {
            return &g_entries[index];
        }
    }
    return NULL;
}

static struct vfs_node *devfs_lookup(struct vfs_node *directory,
                                     const char *name)
{
    (void)directory;

    struct devfs_entry *entry = find_entry(name);

    return entry == NULL ? NULL : &entry->node;
}

static int64_t devfs_read(struct vfs_node *self, uint64_t offset, void *buffer,
                          uint64_t length)
{
    struct devfs_entry *entry = self->private;

    if (entry == NULL) {
        return -ENOTTY;
    }

    uint8_t *out = buffer;

    switch (entry->kind) {
    case DEVFS_NULL:
        return 0;
    case DEVFS_ZERO:
        for (uint64_t index = 0; index < length; index++) {
            out[index] = 0;
        }
        return (int64_t)length;
    case DEVFS_CONSOLE:
        return tty_read(offset, buffer, length);
    }
    return -ENOTTY;
}

static int64_t devfs_write(struct vfs_node *self, uint64_t offset,
                           const void *buffer, uint64_t length)
{
    struct devfs_entry *entry = self->private;

    if (entry == NULL) {
        return -ENOTTY;
    }

    if (entry->kind == DEVFS_CONSOLE) {
        return tty_write(offset, buffer, length);
    }
    /* null and zero discard the payload. */
    return (int64_t)length;
}

static int64_t devfs_ioctl(struct vfs_node *self, uint64_t request, void *arg)
{
    struct devfs_entry *entry = self->private;

    if (entry != NULL && entry->kind == DEVFS_CONSOLE) {
        return tty_ioctl(request, arg);
    }
    return -ENOTTY;
}

static int64_t devfs_size(struct vfs_node *self)
{
    (void)self;
    return 0;
}

static int64_t devfs_readdir(struct vfs_node *directory, uint64_t offset,
                             void *buffer, uint64_t length)
{
    (void)directory;

    struct linux_dirent64 *dirp = buffer;
    uint64_t written = 0;
    uint64_t pos = 0;

    for (unsigned index = 0; index < DEVFS_COUNT; index++) {
        const char *name = g_entries[index].name;
        uint32_t name_len = 0;
        while (name[name_len] != '\0') {
            name_len++;
        }

        uint16_t reclen = (uint16_t)(8 + 8 + 2 + 1 + name_len + 1);
        reclen = (uint16_t)((reclen + 7) & ~7); /* align to 8 */

        /* Skip entries entirely before the requested offset. */
        if (pos + reclen <= offset) {
            pos += reclen;
            continue;
        }

        if (written + reclen > length) {
            break;
        }

        dirp->d_ino = index + 1;
        dirp->d_off = (long long)(pos + reclen);
        dirp->d_reclen = reclen;
        dirp->d_type = DT_REG;
        for (uint32_t i = 0; i < name_len; i++) {
            dirp->d_name[i] = name[i];
        }
        dirp->d_name[name_len] = '\0';

        written += reclen;
        pos += reclen;
        dirp = (struct linux_dirent64 *)((uint8_t *)dirp + reclen);
    }

    return (int64_t)written;
}

static unsigned devfs_poll(struct vfs_node *self)
{
    struct devfs_entry *entry = self->private;

    if (entry != NULL && entry->kind == DEVFS_CONSOLE) {
        return tty_poll();
    }
    return VFS_POLL_IN | VFS_POLL_OUT; /* null and zero never block */
}

static const struct vfs_ops g_devfs_file_ops = {
    .poll = devfs_poll,
    .read = devfs_read,
    .write = devfs_write,
    .ioctl = devfs_ioctl,
    .size = devfs_size,
};

static const struct vfs_ops g_devfs_dir_ops = {
    .size = devfs_size,
    .lookup = devfs_lookup,
    .readdir = devfs_readdir,
};

struct vfs_node *devfs_create(void)
{
    if (g_ready) {
        return &g_root;
    }

    for (unsigned index = 0; index < DEVFS_COUNT; index++) {
        g_entries[index].node.ops = &g_devfs_file_ops;
        g_entries[index].node.private = &g_entries[index];
        g_entries[index].node.type = VFS_FILE;
        g_entries[index].node.mode = 0666;
        g_entries[index].node.references = 1;
    }

    g_root.ops = &g_devfs_dir_ops;
    g_root.private = NULL;
    g_root.type = VFS_DIR;
    g_root.mode = 0755;
    g_root.references = 1;
    g_ready = 1;
    return &g_root;
}

struct vfs_node *devfs_console(void)
{
    if (!g_ready) {
        return NULL;
    }
    return &g_entries[DEVFS_CONSOLE - 1].node;
}
