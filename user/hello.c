/* Second user program, reached only through execve("/hello").
   It writes one line and exits 5, so the parent can tell it apart from the
   program that exec'd it. */

#include <stdint.h>

#define SYS_WRITE 1
#define SYS_EXIT 60

static long syscall3(long number, long first, long second, long third)
{
    register long rax __asm__("rax") = number;
    register long rdi __asm__("rdi") = first;
    register long rsi __asm__("rsi") = second;
    register long rdx __asm__("rdx") = third;

    __asm__ volatile("syscall"
                     : "+r"(rax)
                     : "r"(rdi), "r"(rsi), "r"(rdx)
                     : "rcx", "r11", "memory");
    return rax;
}

static const char message[] = "hello: exec worked\n";

void _start(void)
{
    long written = syscall3(SYS_WRITE, 1, (long)message,
                            (long)(sizeof(message) - 1));

    syscall3(SYS_EXIT, written == (long)(sizeof(message) - 1) ? 5 : 6, 0, 0);
    for (;;) {
        __asm__ volatile("hlt");
    }
}
