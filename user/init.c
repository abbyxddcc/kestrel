/* First real user program: statically linked, no libc, no crt0.
   It proves the ELF loader brought in all three segment kinds: .data keeps
   its initialiser, .rodata keeps its string, .bss reads back as zero. */

#include <stdint.h>

#define SYS_READ 0
#define SYS_WRITE 1
#define SYS_OPEN 2
#define SYS_CLOSE 3
#define SYS_LSEEK 8
#define SYS_MMAP 9
#define SYS_BRK 12
#define SYS_FORK 57
#define SYS_EXECVE 59
#define SYS_EXIT 60
#define SYS_WAIT4 61
#define SYS_UNLINK 87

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

static long syscall6(long number, long first, long second, long third,
                     long fourth, long fifth, long sixth)
{
    register long rax __asm__("rax") = number;
    register long rdi __asm__("rdi") = first;
    register long rsi __asm__("rsi") = second;
    register long rdx __asm__("rdx") = third;
    register long r10 __asm__("r10") = fourth;
    register long r8 __asm__("r8") = fifth;
    register long r9 __asm__("r9") = sixth;

    __asm__ volatile("syscall"
                     : "+r"(rax)
                     : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10), "r"(r8),
                       "r"(r9)
                     : "rcx", "r11", "memory");
    return rax;
}

static long syscall1(long number, long first)
{
    return syscall3(number, first, 0, 0);
}

static void exit_now(long code)
{
    syscall3(SYS_EXIT, code, 0, 0);
    for (;;) {
        __asm__ volatile("hlt");
    }
}

/* .data: a wrong value means the loader copied memory from the wrong place. */
static volatile uint64_t cookie = 0xC0FFEE1234567890ull;

/* .bss: must be zero, which only holds if the loader zeroed p_memsz-p_filesz. */
static volatile uint64_t bss_probe;

static const char message[] = "init: hello from elf\n";
static const char child_message[] = "init: child here\n";
static const char hello_path[] = "/hello";
static const char missing_path[] = "/nope";
static const char tmp_path[] = "/tmp/note";
static const char tmp_text[] = "m5 tmpfs\n";
static const char tmp_second[] = "x";
static const char dev_null[] = "/dev/null";
static const char dev_zero[] = "/dev/zero";
static const char dev_console[] = "/dev/console";
static const char console_text[] = "init: console write\n";
static const char console_expect[] = "ok\n";

void _start(void)
{
    if (cookie != 0xC0FFEE1234567890ull) {
        exit_now(7);
    }
    if (bss_probe != 0) {
        exit_now(8);
    }

    long written = syscall3(SYS_WRITE, 1, (long)message,
                            (long)(sizeof(message) - 1));
    if (written != (long)(sizeof(message) - 1)) {
        exit_now(9);
    }

    long brk_now = syscall1(SYS_BRK, 0);
    if (brk_now <= 0) {
        exit_now(10);
    }

    long grown = brk_now + 0x3000;
    if (syscall1(SYS_BRK, grown) != grown) {
        exit_now(11);
    }

    /* Both ends of the new range must be writable, or brk mapped the wrong
       pages. */
    volatile unsigned char *heap = (volatile unsigned char *)brk_now;
    heap[0] = 0x5A;
    heap[0x2FFF] = 0xA5;
    if (heap[0] != 0x5A || heap[0x2FFF] != 0xA5) {
        exit_now(12);
    }

    /* Beyond the growth ceiling: refused, current break unchanged. */
    if (syscall1(SYS_BRK, 0x0000600000000000ll) != grown) {
        exit_now(13);
    }

    if (syscall1(SYS_BRK, brk_now) != brk_now) {
        exit_now(14);
    }

    /* mmap: two anonymous regions, both writable, non-overlapping, and a pair
       of refusals. */
    long region = syscall6(SYS_MMAP, 0, 0x2000, 3 /* READ|WRITE */,
                           0x22 /* PRIVATE|ANONYMOUS */, -1, 0);
    if (region < 0x10000) {
        exit_now(24);
    }
    volatile unsigned char *heap2 = (volatile unsigned char *)region;
    heap2[0] = 0x11;
    heap2[0x1FFF] = 0x22;
    if (heap2[0] != 0x11 || heap2[0x1FFF] != 0x22) {
        exit_now(25);
    }

    long region2 = syscall6(SYS_MMAP, 0, 0x1000, 3, 0x22, -1, 0);
    if (region2 <= region) {
        exit_now(26);
    }
    if (syscall6(SYS_MMAP, 0, 0, 3, 0x22, -1, 0) != -22) {
        exit_now(27);
    }
    if (syscall6(SYS_MMAP, 0, 0x1000, 3, 0x02 /* no ANONYMOUS */, -1, 0) !=
        -38) {
        exit_now(28);
    }

    /* Descriptor table: open /hello read-only, read the ELF magic, seek to
       the end, seek back, close, and expect EBADF afterwards. */
    long fd = syscall3(SYS_OPEN, (long)hello_path, 0, 0);

    if (fd < 3) {
        exit_now(29);
    }

    unsigned char head[4];

    if (syscall3(SYS_READ, fd, (long)head, 4) != 4) {
        exit_now(30);
    }
    if (head[0] != 0x7F || head[1] != 'E' || head[2] != 'L' ||
        head[3] != 'F') {
        exit_now(31);
    }

    long file_size = syscall3(SYS_LSEEK, fd, 0, 2);

    if (file_size < 64) {
        exit_now(32);
    }
    /* At EOF a read returns 0, not garbage and not an error. */
    if (syscall3(SYS_READ, fd, (long)head, 4) != 0) {
        exit_now(33);
    }
    if (syscall3(SYS_LSEEK, fd, 0, 0) != 0) {
        exit_now(34);
    }
    if (syscall3(SYS_LSEEK, fd, 1, 0) != 1) {
        exit_now(35);
    }
    if (syscall3(SYS_READ, fd, (long)head, 3) != 3) {
        exit_now(36);
    }
    if (head[0] != 'E' || head[1] != 'L' || head[2] != 'F') {
        exit_now(37);
    }
    if (syscall3(SYS_CLOSE, fd, 0, 0) != 0) {
        exit_now(38);
    }
    if (syscall3(SYS_READ, fd, (long)head, 1) != -9) {
        exit_now(39);
    }
    if (syscall3(SYS_CLOSE, fd, 0, 0) != -9) {
        exit_now(40);
    }
    if (syscall3(SYS_OPEN, (long)missing_path, 0, 0) != -2) {
        exit_now(41);
    }

    /* The initramfs is read-only: a write is refused, a write-only
       description refuses reads, and O_CREAT has nowhere to create. */
    long write_only = syscall3(SYS_OPEN, (long)hello_path, 1, 0);

    if (write_only < 3) {
        exit_now(42);
    }
    if (syscall3(SYS_WRITE, write_only, (long)"x", 1) != -30) {
        exit_now(43);
    }
    if (syscall3(SYS_READ, write_only, (long)head, 1) != -9) {
        exit_now(44);
    }
    if (syscall3(SYS_CLOSE, write_only, 0, 0) != 0) {
        exit_now(45);
    }
    if (syscall3(SYS_OPEN, (long)missing_path, 0101, 0) != -30) {
        exit_now(46);
    }
    if (syscall3(SYS_OPEN, (long)hello_path, 01001, 0) != -30) {
        exit_now(52);
    }

    /* Two opens are two descriptions: advancing one must not move the
       other's offset. */
    long first = syscall3(SYS_OPEN, (long)hello_path, 0, 0);
    long second = syscall3(SYS_OPEN, (long)hello_path, 0, 0);

    if (first < 3 || second < 3 || first == second) {
        exit_now(47);
    }
    if (syscall3(SYS_READ, first, (long)head, 1) != 1) {
        exit_now(48);
    }
    if (syscall3(SYS_READ, second, (long)head, 4) != 4) {
        exit_now(49);
    }
    if (head[0] != 0x7F || head[1] != 'E' || head[2] != 'L' ||
        head[3] != 'F') {
        exit_now(50);
    }
    if (syscall3(SYS_CLOSE, first, 0, 0) != 0 ||
        syscall3(SYS_CLOSE, second, 0, 0) != 0) {
        exit_now(51);
    }

    /* tmpfs on /tmp: create, write, read back, truncate, then unlink. */
    long note = syscall3(SYS_OPEN, (long)tmp_path, 0101 /* WRONLY|CREAT */,
                         0644);

    if (note < 3) {
        exit_now(53);
    }
    if (syscall3(SYS_WRITE, note, (long)tmp_text,
                 (long)(sizeof(tmp_text) - 1)) !=
        (long)(sizeof(tmp_text) - 1)) {
        exit_now(54);
    }
    if (syscall3(SYS_LSEEK, note, 0, 2) != (long)(sizeof(tmp_text) - 1)) {
        exit_now(55);
    }
    if (syscall3(SYS_CLOSE, note, 0, 0) != 0) {
        exit_now(56);
    }

    note = syscall3(SYS_OPEN, (long)tmp_path, 0, 0);
    if (note < 3) {
        exit_now(57);
    }

    unsigned char note_buf[16];

    if (syscall3(SYS_READ, note, (long)note_buf,
                 (long)(sizeof(tmp_text) - 1)) !=
        (long)(sizeof(tmp_text) - 1)) {
        exit_now(58);
    }
    for (unsigned index = 0; index < sizeof(tmp_text) - 1; index++) {
        if (note_buf[index] != (unsigned char)tmp_text[index]) {
            exit_now(59);
        }
    }
    if (syscall3(SYS_READ, note, (long)note_buf, 1) != 0) {
        exit_now(60);
    }
    if (syscall3(SYS_CLOSE, note, 0, 0) != 0) {
        exit_now(61);
    }

    /* O_TRUNC empties the file before the new write. */
    note = syscall3(SYS_OPEN, (long)tmp_path, 01001 /* WRONLY|TRUNC */, 0);
    if (note < 3) {
        exit_now(62);
    }
    if (syscall3(SYS_LSEEK, note, 0, 2) != 0) {
        exit_now(63);
    }
    if (syscall3(SYS_WRITE, note, (long)tmp_second, 1) != 1) {
        exit_now(64);
    }
    if (syscall3(SYS_CLOSE, note, 0, 0) != 0) {
        exit_now(65);
    }

    note = syscall3(SYS_OPEN, (long)tmp_path, 0, 0);
    if (note < 3) {
        exit_now(66);
    }
    if (syscall3(SYS_READ, note, (long)note_buf, 1) != 1 ||
        note_buf[0] != 'x') {
        exit_now(67);
    }
    if (syscall3(SYS_READ, note, (long)note_buf, 1) != 0) {
        exit_now(68);
    }
    if (syscall3(SYS_CLOSE, note, 0, 0) != 0) {
        exit_now(69);
    }

    if (syscall3(SYS_UNLINK, (long)tmp_path, 0, 0) != 0) {
        exit_now(70);
    }
    if (syscall3(SYS_OPEN, (long)tmp_path, 0, 0) != -2) {
        exit_now(71);
    }
    if (syscall3(SYS_UNLINK, (long)tmp_path, 0, 0) != -2) {
        exit_now(72);
    }

    /* devfs: null discards, zero fills, console writes to the serial line. */
    long null_fd = syscall3(SYS_OPEN, (long)dev_null, 1 /* WRONLY */, 0);

    if (null_fd < 3) {
        exit_now(73);
    }
    if (syscall3(SYS_WRITE, null_fd, (long)"abc", 3) != 3) {
        exit_now(74);
    }
    if (syscall3(SYS_CLOSE, null_fd, 0, 0) != 0) {
        exit_now(75);
    }

    null_fd = syscall3(SYS_OPEN, (long)dev_null, 0, 0);
    if (null_fd < 3) {
        exit_now(76);
    }
    if (syscall3(SYS_READ, null_fd, (long)note_buf, 4) != 0) {
        exit_now(77);
    }
    if (syscall3(SYS_CLOSE, null_fd, 0, 0) != 0) {
        exit_now(78);
    }

    long zero_fd = syscall3(SYS_OPEN, (long)dev_zero, 0, 0);

    if (zero_fd < 3) {
        exit_now(79);
    }
    for (unsigned index = 0; index < 4; index++) {
        note_buf[index] = 0xAA;
    }
    if (syscall3(SYS_READ, zero_fd, (long)note_buf, 4) != 4) {
        exit_now(80);
    }
    for (unsigned index = 0; index < 4; index++) {
        if (note_buf[index] != 0) {
            exit_now(81);
        }
    }
    if (syscall3(SYS_CLOSE, zero_fd, 0, 0) != 0) {
        exit_now(82);
    }

    long console_fd = syscall3(SYS_OPEN, (long)dev_console, 1, 0);

    if (console_fd < 3) {
        exit_now(83);
    }
    if (syscall3(SYS_WRITE, console_fd, (long)console_text,
                 (long)(sizeof(console_text) - 1)) !=
        (long)(sizeof(console_text) - 1)) {
        exit_now(84);
    }
    if (syscall3(SYS_CLOSE, console_fd, 0, 0) != 0) {
        exit_now(85);
    }
    if (syscall3(SYS_OPEN, (long)"/dev/nope", 0, 0) != -2) {
        exit_now(86);
    }

    /* Standard input is /dev/console: read one canonical line typed on the
       PS/2 keyboard, then write it back to standard output. */
    char console_line[8];

    long line_length = syscall3(SYS_READ, 0, (long)console_line,
                                (long)(sizeof(console_line) - 1));

    if (line_length != (long)(sizeof(console_expect) - 1)) {
        exit_now(87);
    }
    for (unsigned index = 0; index < sizeof(console_expect) - 1; index++) {
        if (console_line[index] != console_expect[index]) {
            exit_now(88);
        }
    }
    if (syscall3(SYS_WRITE, 1, (long)console_line, line_length) !=
        line_length) {
        exit_now(89);
    }

    long child = syscall3(SYS_FORK, 0, 0, 0);
    if (child < 0) {
        exit_now(15);
    }
    if (child == 0) {
        /* Child: scribble on the copy of .data and leave. The parent must not
           see this, which is what address-space separation means. */
        cookie = 0xDEADBEEFull;
        syscall3(SYS_WRITE, 1, (long)child_message,
                 (long)(sizeof(child_message) - 1));
        exit_now(7);
    }

    int status = -1;
    long reaped = syscall3(SYS_WAIT4, child, (long)&status, 0);
    if (reaped != child) {
        exit_now(16);
    }
    if (status != (7 << 8)) {
        exit_now(17);
    }
    if (cookie != 0xC0FFEE1234567890ull) {
        exit_now(18);
    }
    if (syscall3(SYS_WAIT4, -1, 0, 0) != -10) {
        exit_now(19);
    }

    /* execve replaces the image: the child that enters /hello must leave with
       code 5 and its own message, not with 7. */
    long exec_child = syscall3(SYS_FORK, 0, 0, 0);
    if (exec_child < 0) {
        exit_now(20);
    }
    if (exec_child == 0) {
        syscall3(SYS_EXECVE, (long)hello_path, 0, 0);
        exit_now(21);
    }

    int exec_status = -1;
    if (syscall3(SYS_WAIT4, exec_child, (long)&exec_status, 0) != exec_child) {
        exit_now(22);
    }
    if (exec_status != (5 << 8)) {
        exit_now(23);
    }

    exit_now(0);
}
