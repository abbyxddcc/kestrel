#ifndef KESTREL_BLOCK_H
#define KESTREL_BLOCK_H

#include <stddef.h>
#include <stdint.h>

struct bio;

/* Completion callback: called when the bio is done. `error` is 0 on success
   or a negative errno otherwise. */
typedef void (*bio_end_io_t)(struct bio *bio, int error);

/* A block I/O request: read or write `size` bytes at `sector` (512-byte
   units) to/from `buffer`, on device `bdev`. */
struct bio {
    struct bdev *bdev;
    uint64_t sector;
    uint8_t *buffer;
    uint64_t size;       /* bytes, must be a multiple of 512 */
    int read;            /* 1 = read, 0 = write */
    bio_end_io_t end_io;
    void *private;
    int error;
};

/* A block device: a named source/sink of 512-byte sectors. */
struct bdev {
    const char *name;
    uint64_t sectors;    /* device size in 512-byte sectors */
    /* Read/write `size` bytes at `sector`. Returns 0 on success, negative
       errno on failure. Synchronous for now. */
    int (*read)(struct bdev *bdev, uint64_t sector, uint8_t *buffer,
                uint64_t size);
    int (*write)(struct bdev *bdev, uint64_t sector, const uint8_t *buffer,
                 uint64_t size);
    void *private;
    struct bdev *next;
};

/* Head of the registered block device list. */
extern struct bdev *bdevs;

/* Registers a block device. Returns 0 on success, -EEXIST if a device with
   the same name already exists. */
int bdev_register(struct bdev *bdev);

/* Looks up a block device by name. Returns NULL if not found. */
struct bdev *bdev_lookup(const char *name);

/* Submits a bio synchronously: performs the read/write and invokes
   bio->end_io(bio, error) before returning. Returns 0 on success, negative
   errno on failure. */
int submit_bio(struct bio *bio);

#endif
