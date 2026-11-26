#include "block.h"

#include <stddef.h>

static int bdev_str_equal(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

struct bdev *bdevs;

int bdev_register(struct bdev *bdev)
{
    for (struct bdev *existing = bdevs; existing != NULL;
         existing = existing->next) {
        if (bdev_str_equal(existing->name, bdev->name)) {
            return -17; /* EEXIST */
        }
    }
    bdev->next = bdevs;
    bdevs = bdev;
    return 0;
}

struct bdev *bdev_lookup(const char *name)
{
    for (struct bdev *existing = bdevs; existing != NULL;
         existing = existing->next) {
        if (bdev_str_equal(existing->name, name)) {
            return existing;
        }
    }
    return NULL;
}

int submit_bio(struct bio *bio)
{
    if (bio == NULL || bio->bdev == NULL || bio->buffer == NULL) {
        return -14; /* EFAULT */
    }
    if (bio->size == 0 || (bio->size % 512u) != 0) {
        return -22; /* EINVAL */
    }
    if (bio->sector + (bio->size / 512u) > bio->bdev->sectors) {
        return -75; /* EOVERFLOW */
    }

    int error;
    if (bio->read) {
        error = bio->bdev->read(bio->bdev, bio->sector, bio->buffer,
                                bio->size);
    } else {
        error = bio->bdev->write(bio->bdev, bio->sector, bio->buffer,
                                 bio->size);
    }
    bio->error = error;

    if (bio->end_io != NULL) {
        bio->end_io(bio, error);
    }
    return error;
}
