; Ring 3 test payload, assembled as a flat binary at 0x400000.
; write(1, message, len) then three negative paths; exit(42) only when every
; check passed, exit(1) otherwise.

BITS 64
org 0x400000

%define SYS_WRITE 1
%define SYS_GETPID 39
%define SYS_EXIT 60

%define EBADF 9
%define EFAULT 14

start:
    mov rax, SYS_WRITE
    mov rdi, 1
    mov rsi, message
    mov rdx, message_end - message
    syscall
    cmp rax, message_end - message
    jne .fail

    ; A descriptor other than 1/2 must be rejected with -EBADF.
    mov rax, SYS_WRITE
    mov rdi, 9
    mov rsi, message
    mov rdx, 1
    syscall
    cmp rax, -EBADF
    jne .fail

    ; An unmapped user pointer must be rejected with -EFAULT, not fault.
    mov rax, SYS_WRITE
    mov rdi, 1
    mov rsi, 0x1000
    mov rdx, 1
    syscall
    cmp rax, -EFAULT
    jne .fail

    ; getpid must return a live pid, and the same one twice.
    mov rax, SYS_GETPID
    syscall
    test rax, rax
    jz .fail
    mov r12, rax
    mov rax, SYS_GETPID
    syscall
    cmp rax, r12
    jne .fail

    mov rax, SYS_EXIT
    mov rdi, 42
    syscall

.fail:
    mov rax, SYS_EXIT
    mov rdi, 1
    syscall

.hang:
    jmp .hang

message: db "ring3: hello from user mode", 10
message_end:
