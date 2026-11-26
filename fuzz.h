#ifndef KESTREL_FUZZ_H
#define KESTREL_FUZZ_H

#include <stdint.h>

/* Runs the system call fuzzer: `iterations` random calls as uid 1000, then
   half as many as root, from a thread with its own user space. Returns 1
   when both phases complete and no frame or kmalloc object leaked. With
   `log_every_call`, every call is printed (to replay a hang). */
int fuzz_run(uint64_t seed, uint64_t iterations, int log_every_call,
             int root_only);

/* Parser fuzzer: mutated network frames, DNS names, USB descriptors, cpio
   archives, ELF images and ext2 images (200/200/20/5/5 x scale inputs).
   1 when nothing panicked and nothing leaked. */
int fuzz_parsers_run(uint64_t seed, uint64_t scale);

#endif
