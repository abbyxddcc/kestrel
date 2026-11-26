#ifndef KESTREL_DEVFS_H
#define KESTREL_DEVFS_H

#include <stdint.h>

struct vfs_node;

/* Builds the static /dev tree: null, zero, console. Idempotent. */
struct vfs_node *devfs_create(void);

/* Returns the /dev/console vnode, or NULL if devfs has not been created yet.
   Used to route the standard streams through the console description. */
struct vfs_node *devfs_console(void);

#endif
