; Kestrel - GDT/TSS assembly helpers.

BITS 64
default rel

section .text

; void gdt_load(struct gdt_pointer *pointer)
; Loads the GDT then reloads CS with a far return, which is the only way to
; change CS in long mode. Data segments follow.
global gdt_load
gdt_load:
    lgdt [rdi]

    push qword 0x08               ; selector of the new kernel code segment
    lea rax, [rel .reload_cs]
    push rax
    retfq

.reload_cs:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax
    ret
