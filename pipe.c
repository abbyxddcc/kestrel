#include "pipe.h"

#include "file.h"
#include "kmalloc.h"
#include "lock.h"
#include "thread.h"
#include "vfs.h"

#include <stddef.h>

#define PIPE_BUFFER_SIZE 4096u
#define PIPE_EAGAIN 11

_Static_assert(PIPE_BUFFER_SIZE >= PIPE_BUF, "a PIPE_BUF write must fit");

struct pipe_buffer {
    uint8_t *data;          /* separately allocated PIPE_BUFFER_SIZE bytes */
    uint64_t read_pos;
    uint64_t write_pos;
    uint64_t count;
    int read_closed;
    int write_closed;
    unsigned references;    /* number of open vnodes (1 or 2) */
    struct waitqueue readers;
    struct waitqueue writers;
    /* Everything above (ADR 071): reads and writes run without the kernel
       lock. Outer to the scheduler lock (waking takes it). */
    spinlock_t lock;
};

static int64_t pipe_read(struct vfs_node *node, uint64_t offset,
                         void *buffer, uint64_t length)
{
    struct pipe_buffer *pipe = node->private;
    uint8_t *out = buffer;
    uint64_t done = 0;

    (void)offset;

    uint64_t flags = spin_lock_irqsave(&pipe->lock);

    for (;;) {
        if (pipe->count > 0) {
            uint64_t to_copy = length - done;
            if (to_copy > pipe->count) {
                to_copy = pipe->count;
            }
            for (uint64_t i = 0; i < to_copy; i++) {
                out[done + i] =
                    pipe->data[(pipe->read_pos + i) % PIPE_BUFFER_SIZE];
            }
            pipe->read_pos = (pipe->read_pos + to_copy) % PIPE_BUFFER_SIZE;
            pipe->count -= to_copy;
            done += to_copy;

            /* Every writer: one woken writer may leave room unused while
               the others sleep on. */
            waitqueue_wake_all(&pipe->writers);
            if (done == length || pipe->count == 0) {
                spin_unlock_irqrestore(&pipe->lock, flags);
                return (int64_t)done;
            }
            continue;
        }

        if (pipe->write_closed) {
            spin_unlock_irqrestore(&pipe->lock, flags);
            return (int64_t)done > 0 ? (int64_t)done : 0;
        }
        if (thread_current()->io_nonblock) {
            spin_unlock_irqrestore(&pipe->lock, flags);
            return done > 0 ? (int64_t)done : -PIPE_EAGAIN;
        }

        /* Checked empty under the lock; a writer needs it to fill the pipe,
           so it cannot slip in between the check and the sleep. */
        waitqueue_sleep_unlock(&pipe->readers, &pipe->lock);
        (void)spin_lock_irqsave(&pipe->lock); /* IF stays off: keep flags */
    }
}

static int64_t pipe_write(struct vfs_node *node, uint64_t offset,
                          const void *buffer, uint64_t length)
{
    struct pipe_buffer *pipe = node->private;
    const uint8_t *in = buffer;
    uint64_t done = 0;

    (void)offset;

    uint64_t flags = spin_lock_irqsave(&pipe->lock);

    for (;;) {
        if (pipe->read_closed) {
            spin_unlock_irqrestore(&pipe->lock, flags);
            /* Like Linux: what was written before the readers left counts. */
            return done > 0 ? (int64_t)done : -32; /* EPIPE */
        }

        uint64_t space = PIPE_BUFFER_SIZE - pipe->count;
        /* A write of at most PIPE_BUF bytes waits for room for all of it,
           so it goes in at once; a longer one takes what room there is. */
        uint64_t needed = length <= PIPE_BUF ? length : 1u;

        if (space >= needed) {
            uint64_t to_copy = length - done;
            if (to_copy > space) {
                to_copy = space;
            }
            for (uint64_t i = 0; i < to_copy; i++) {
                pipe->data[(pipe->write_pos + i) % PIPE_BUFFER_SIZE] =
                    in[done + i];
            }
            pipe->write_pos = (pipe->write_pos + to_copy) % PIPE_BUFFER_SIZE;
            pipe->count += to_copy;
            done += to_copy;

            /* Every reader: one woken reader may take less than was
               written and leave the rest to readers still asleep. */
            waitqueue_wake_all(&pipe->readers);
            if (done == length) {
                spin_unlock_irqrestore(&pipe->lock, flags);
                return (int64_t)done;
            }
            continue;
        }
        /* POSIX: a non-blocking write writes what it may (all of a short
           one, what fits of a long one), or fails with EAGAIN. */
        if (thread_current()->io_nonblock) {
            spin_unlock_irqrestore(&pipe->lock, flags);
            return done > 0 ? (int64_t)done : -PIPE_EAGAIN;
        }

        waitqueue_sleep_unlock(&pipe->writers, &pipe->lock);
        (void)spin_lock_irqsave(&pipe->lock); /* IF stays off: keep flags */
    }
}

static int64_t pipe_ioctl(struct vfs_node *node, uint64_t request,
                          void *arg)
{
    (void)node;
    (void)request;
    (void)arg;
    return -25; /* ENOTTY */
}

static int64_t pipe_size(struct vfs_node *node)
{
    struct pipe_buffer *pipe = node->private;
    uint64_t flags = spin_lock_irqsave(&pipe->lock);
    uint64_t count = pipe->count;

    spin_unlock_irqrestore(&pipe->lock, flags);
    return (int64_t)count;
}

static void pipe_release(struct vfs_node *node)
{
    struct pipe_buffer *pipe = node->private;
    if (pipe == NULL) {
        kfree(node);
        return;
    }

    uint64_t flags = spin_lock_irqsave(&pipe->lock);
    /* node->mode bit 0: 0 = read end, 1 = write end */
    if (node->mode & 1u) {
        pipe->write_closed = 1;
    } else {
        pipe->read_closed = 1;
    }
    /* A reader blocked on an empty pipe must see EOF, a writer blocked on a
       full one EPIPE: nothing woke them before, they slept for good. */
    waitqueue_wake_all(&pipe->readers);
    waitqueue_wake_all(&pipe->writers);

    /* Each vnode owns one reference to the shared pipe_buffer. */
    if (pipe->references > 0u) {
        pipe->references--;
    }
    int last = (pipe->references == 0u);
    spin_unlock_irqrestore(&pipe->lock, flags);

    if (last) {
        kfree(pipe->data);
        kfree(pipe);
    }

    kfree(node);
}

/* The read end (mode bit 0 clear) is readable when bytes are buffered or
   the writers are gone (read returns EOF); the write end is writable when
   there is room, and in error once the readers are gone (EPIPE). */
static unsigned pipe_poll(struct vfs_node *node)
{
    struct pipe_buffer *pipe = node->private;
    unsigned ready = 0;
    uint64_t flags = spin_lock_irqsave(&pipe->lock);

    if ((node->mode & 1u) == 0) {
        if (pipe->count > 0 || pipe->write_closed) {
            ready |= VFS_POLL_IN;
        }
        if (pipe->write_closed) {
            ready |= VFS_POLL_HUP;
        }
    } else {
        if (pipe->count < PIPE_BUFFER_SIZE || pipe->read_closed) {
            ready |= VFS_POLL_OUT;
        }
        if (pipe->read_closed) {
            ready |= VFS_POLL_ERR;
        }
    }
    spin_unlock_irqrestore(&pipe->lock, flags);
    return ready;
}

static const struct vfs_ops g_pipe_ops = {
    .read = pipe_read,
    .write = pipe_write,
    .truncate = NULL,
    .ioctl = pipe_ioctl,
    .size = pipe_size,
    .lookup = NULL,
    .create = NULL,
    .unlink = NULL,
    .release = pipe_release,
    .poll = pipe_poll,
};

int pipe_is(const struct vfs_node *node)
{
    return node != NULL && node->ops == &g_pipe_ops;
}

int pipe_create(struct vfs_node **read_end, struct vfs_node **write_end)
{
    uint8_t *data = kmalloc(PIPE_BUFFER_SIZE);
    if (data == NULL) {
        return -12; /* ENOMEM */
    }

    struct pipe_buffer *pipe = kmalloc(sizeof(*pipe));
    if (pipe == NULL) {
        kfree(data);
        return -12; /* ENOMEM */
    }

    pipe->data = data;
    pipe->read_pos = 0;
    pipe->write_pos = 0;
    pipe->count = 0;
    pipe->read_closed = 0;
    pipe->write_closed = 0;
    pipe->references = 2u; /* one per vnode endpoint */
    pipe->readers = (struct waitqueue)WAITQUEUE_INIT;
    pipe->writers = (struct waitqueue)WAITQUEUE_INIT;
    pipe->lock = (spinlock_t)SPINLOCK_INIT;

    struct vfs_node *rnode = kmalloc(sizeof(*rnode));
    struct vfs_node *wnode = kmalloc(sizeof(*wnode));
    if (rnode == NULL || wnode == NULL) {
        kfree(pipe->data);
        kfree(pipe);
        kfree(rnode);
        kfree(wnode);
        return -12; /* ENOMEM */
    }

    rnode->ops = &g_pipe_ops;
    rnode->private = pipe;
    rnode->type = VFS_FILE;
    rnode->mode = 0; /* bit 0 clear = read end */
    rnode->references = 0;

    wnode->ops = &g_pipe_ops;
    wnode->private = pipe;
    wnode->type = VFS_FILE;
    wnode->mode = 1; /* bit 0 set = write end */
    wnode->references = 0;

    *read_end = rnode;
    *write_end = wnode;
    return 0;
}
