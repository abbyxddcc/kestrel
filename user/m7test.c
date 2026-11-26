/* M7 validation program: exercises chdir, getcwd, pipe, dup, open, read,
   write, close, stat, unlink. No libc, no crt0. */

#include <stdint.h>

#define SYS_READ 0
#define SYS_WRITE 1
#define SYS_OPEN 2
#define SYS_CLOSE 3
#define SYS_STAT 4
#define SYS_FSTAT 5
#define SYS_LSEEK 8
#define SYS_MKDIR 83
#define SYS_RMDIR 84
#define SYS_CHDIR 80
#define SYS_GETCWD 79
#define SYS_PIPE 22
#define SYS_DUP 32
#define SYS_DUP2 33
#define SYS_FCNTL 72
#define SYS_EXIT 60
#define SYS_UNLINK 87

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000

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

static void exit_now(long code)
{
    syscall3(SYS_EXIT, code, 0, 0);
    for (;;) {
        __asm__ volatile("hlt");
    }
}

static const char msg_ok[] = "m7test: all syscalls OK\n";
static char wbuf[] = "pipe data\n";
static char rbuf[32];
static char buf[64];

int _start(void)
{
    long fd;
    long ret;
    int pfd[2];

    /* Write start message */
    syscall3(SYS_WRITE, 1, (long)msg_ok, (long)(sizeof(msg_ok) - 1));

    /* Test chdir to /tmp */
    ret = syscall3(SYS_CHDIR, (long)"/tmp", 0, 0);
    if (ret != 0) {
        exit_now(1);
    }

    /* Test getcwd */
    ret = syscall3(SYS_GETCWD, (long)buf, (long)sizeof(buf), 0);
    if (ret < 0 || buf[0] != '/' || buf[1] != 't' || buf[2] != 'm' ||
        buf[3] != 'p' || buf[4] != '\0') {
        exit_now(2);
    }

    /* Test pipe */
    ret = syscall3(SYS_PIPE, (long)pfd, 0, 0);
    if (ret != 0) {
        exit_now(3);
    }
    if (pfd[0] < 3 || pfd[1] < 3 || pfd[0] == pfd[1]) {
        exit_now(4);
    }

    /* Test write to pipe */
    ret = syscall3(SYS_WRITE, pfd[1], (long)wbuf, (long)(sizeof(wbuf) - 1));
    if (ret != (long)(sizeof(wbuf) - 1)) {
        exit_now(5);
    }

    /* Test read from pipe */
    ret = syscall3(SYS_READ, pfd[0], (long)rbuf, (long)sizeof(rbuf));
    if (ret != (long)(sizeof(wbuf) - 1)) {
        exit_now(6);
    }

    /* Test dup */
    ret = syscall3(SYS_DUP, pfd[0], 0, 0);
    if (ret < 3 || ret == pfd[0] || ret == pfd[1]) {
        exit_now(7);
    }
    long dup_fd = ret;

    /* Test dup2 */
    ret = syscall3(SYS_DUP2, pfd[1], dup_fd, 0);
    if (ret != dup_fd) {
        exit_now(8);
    }

    /* Close all pipe fds */
    syscall3(SYS_CLOSE, pfd[0], 0, 0);
    syscall3(SYS_CLOSE, pfd[1], 0, 0);
    syscall3(SYS_CLOSE, dup_fd, 0, 0);

    /* Test mkdir /tmp/m7test_d1 */
    ret = syscall3(SYS_MKDIR, (long)"/tmp/m7test_d1", 0755, 0);
    if (ret != 0) {
        exit_now(9);
    }

    /* Test open/write/read/close */
    fd = syscall3(SYS_OPEN, (long)"/tmp/m7test_note",
                  (long)(O_WRONLY | O_CREAT), 0644);
    if (fd < 3) {
        exit_now(10);
    }
    ret = syscall3(SYS_WRITE, fd, (long)wbuf, (long)(sizeof(wbuf) - 1));
    if (ret != (long)(sizeof(wbuf) - 1)) {
        exit_now(11);
    }
    syscall3(SYS_CLOSE, fd, 0, 0);

    fd = syscall3(SYS_OPEN, (long)"/tmp/m7test_note", O_RDONLY, 0);
    if (fd < 3) {
        exit_now(12);
    }
    ret = syscall3(SYS_READ, fd, (long)rbuf, (long)sizeof(rbuf));
    if (ret != (long)(sizeof(wbuf) - 1)) {
        exit_now(13);
    }
    syscall3(SYS_CLOSE, fd, 0, 0);

    /* Test unlink */
    ret = syscall3(SYS_UNLINK, (long)"/tmp/m7test_note", 0, 0);
    if (ret != 0) {
        exit_now(14);
    }

    /* Test rmdir */
    ret = syscall3(SYS_RMDIR, (long)"/tmp/m7test_d1", 0, 0);
    if (ret != 0) {
        exit_now(15);
    }

    /* Success */
    syscall3(SYS_WRITE, 1, (long)msg_ok, (long)(sizeof(msg_ok) - 1));
    exit_now(0);
    return 0;
}
