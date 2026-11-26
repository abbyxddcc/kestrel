#ifndef KESTREL_SMP_H
#define KESTREL_SMP_H

#include "limine.h"

/* Starts the application processors Limine reported (at most
   KESTREL_MAX_CPUS in all) and returns how many CPUs are online. Called by
   the bootstrap CPU with interrupts enabled, holding the kernel lock. */
unsigned smp_init(struct limine_mp_response *mp);

#endif
