; Kestrel - 64-bit entry point.
; Called by the Limine bootloader with a flat address space, paging on,
; interrupts off, and the kernel image mapped at its link addresses.

BITS 64
default rel

section .text
global _start
extern kmain
extern __bss_start
extern __bss_end

_start:
    cli
    cld

    ; zero .bss before anything that lives in it is touched
    lea rdi, [rel __bss_start]
    lea rcx, [rel __bss_end]
    sub rcx, rdi
    jbe .bss_done
    xor eax, eax
    shr rcx, 3
    rep stosq
.bss_done:

    lea rsp, [rel stack_top]   ; RIP-relative: the image is slid (KASLR)
    xor rbp, rbp

    call kmain

.halt:
    cli
    hlt
    jmp .halt

section .bss
align 16
global stack_bottom
stack_bottom:
    resb 65536
global stack_top
stack_top:
