# Kestrel - build system.
# Targets: all, iso, test, test-virtio, test-https, test-display, panic-test,
# soak, run, debug, clean

CC      := clang
LD      := ld.lld
# Homebrew keeps llvm-nm in an unlinked keg; CI has it on PATH.
NM      ?= $(shell command -v llvm-nm 2>/dev/null || \
              echo /opt/homebrew/opt/llvm/bin/llvm-nm)
TARGET  := x86_64-none-elf

KERNEL  := kestrel.elf
BUILD   := build

LIMINE_BIN_LOCAL := $(CURDIR)/.limine/bin
LIMINE_BIN ?= $(if $(wildcard $(LIMINE_BIN_LOCAL)),$(LIMINE_BIN_LOCAL),$(HOME)/kernel/limine-build/bin)
OVMF_CODE  := $(firstword $(wildcard /opt/homebrew/share/qemu/edk2-x86_64-code.fd) \
                           $(wildcard /usr/share/OVMF/OVMF_CODE.fd))
OVMF_VARS_SRC := $(firstword $(wildcard /opt/homebrew/share/qemu/edk2-i386-vars.fd) \
                             $(wildcard /usr/share/OVMF/OVMF_VARS.fd))

# -mgeneral-regs-only keeps SSE out of the kernel: no XMM state to save yet.
# Stack canaries with a global guard (src/stack_guard.c): the default %fs
# guard would need a kernel TLS block.
CFLAGS := --target=$(TARGET) -std=gnu17 -O2 -g \
          -ffreestanding -fstack-protector-strong -mstack-protector-guard=global \
          -fpie -fno-omit-frame-pointer \
          -mno-red-zone -mcmodel=kernel -mgeneral-regs-only \
          -Wall -Wextra -Werror -Iinclude -Ithird_party/mbedtls/include \
          -Ithird_party/mbedtls/library \
          -Ithird_party/mbedtls/tf-psa-crypto/include \
          -Ithird_party/mbedtls/tf-psa-crypto/extras \
          -Ithird_party/mbedtls/tf-psa-crypto/utilities \
          -Ithird_party/mbedtls/tf-psa-crypto/drivers/builtin/include \
          -Ithird_party/mbedtls/tf-psa-crypto/drivers/builtin/src \
          -Ithird_party/mbedtls/tf-psa-crypto/drivers/pqcp/include \
          -Ithird_party/mbedtls/tf-psa-crypto/drivers/pqcp/src \
          -Ithird_party/mbedtls/tf-psa-crypto/drivers/everest/include \
          -Ithird_party/mbedtls/tf-psa-crypto/drivers/everest/include/tf-psa-crypto/private/everest \
          -Ithird_party/mbedtls/tf-psa-crypto/drivers/everest/include/tf-psa-crypto/private/everest/kremlib \
          -Ithird_party/mbedtls/tf-psa-crypto/core \
          -Ithird_party/mbedtls/tf-psa-crypto/dispatch \
          -Ithird_party/mbedtls/tf-psa-crypto/platform \
          -DMBEDTLS_CONFIG_FILE=\"$(CURDIR)/config/mbedtls/mbedtls_config.h\" \
          -DTF_PSA_CRYPTO_CONFIG_FILE=\"$(CURDIR)/config/mbedtls/crypto_config.h\" \
          -ffunction-sections -fdata-sections -MMD -MP

ASFLAGS := -f elf64 -g -F dwarf

# max-page-size=4096 keeps ELF segments page sized rather than 2 MiB (it is
# also the KASLR slide granularity). The kernel is a static PIE that Limine
# relocates and slides (ADR 046): no text relocation is tolerated, and the
# relative relocations are packed (DT_RELR) to keep the image small.
# One section per function and object, and --gc-sections drops whatever no
# root reaches (Mbed TLS API never called, dead helpers): -92 KiB of code
# (ADR 053). Roots: _start, and the KEEP()s of linker.ld (.tests, Limine
# requests, .kallsyms).
LDFLAGS := -nostdlib -static -pie --no-dynamic-linker -z text \
           -z pack-relative-relocs --gc-sections -T linker.ld \
           -z max-page-size=0x1000

C_SRCS   := $(wildcard src/*.c)
ASM_SRCS := $(wildcard src/*.asm)

# Mbed TLS 4.1.1 (sous-module épinglé, compile libre-standing avec les
# en-têtes du noyau pour les fonctions libc manquantes).
MBEDTLS_DIR := third_party/mbedtls
MBEDTLS_SRCS := $(shell find $(MBEDTLS_DIR)/library -name '*.c' | sort)
# Exclure everest (Kremlib/libc), pqcp (post-quantum), framework, programs
# et tests (tous utilisent libc).
TFPSA_SRCS   := $(filter-out $(MBEDTLS_DIR)/tf-psa-crypto/drivers/everest/%, \
                 $(filter-out $(MBEDTLS_DIR)/tf-psa-crypto/drivers/pqcp/%, \
                 $(filter-out $(MBEDTLS_DIR)/tf-psa-crypto/framework/%, \
                 $(filter-out $(MBEDTLS_DIR)/tf-psa-crypto/programs/%, \
                 $(filter-out $(MBEDTLS_DIR)/tf-psa-crypto/tests/%, \
                 $(shell find $(MBEDTLS_DIR)/tf-psa-crypto -name '*.c' | sort))))))

ALL_C_SRCS   := $(C_SRCS) $(MBEDTLS_SRCS) $(TFPSA_SRCS)
OBJS         := $(patsubst src/%.c,$(BUILD)/%.o,$(C_SRCS)) \
                $(patsubst third_party/mbedtls/%.c,$(BUILD)/third_party/mbedtls/%.o,$(MBEDTLS_SRCS) $(TFPSA_SRCS)) \
                $(patsubst src/%.asm,$(BUILD)/%.o,$(ASM_SRCS))
DEPS         := $(OBJS:.o=.d)

# Two-pass link: the symbol table is generated from a link without it, then
# appended in .kallsyms after .bss so no address taken from pass 1 moves.
STAGE1_ELF := $(BUILD)/kestrel-stage1.elf
KALLSYMS_C := $(BUILD)/kallsyms_table.c
KALLSYMS_O := $(BUILD)/kallsyms_table.o
EMPTY_TABLE_O := $(BUILD)/kallsyms_empty.o
STAGE1_OBJS := $(OBJS) $(EMPTY_TABLE_O)
FINAL_OBJS  := $(OBJS)

.PHONY: all iso test test-virtio test-https test-display test-usb test-kaslr test-fuzz test-fuzz-parsers panic-test soak run debug clean

all: $(KERNEL)

$(BUILD)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/third_party/mbedtls/%.o: third_party/mbedtls/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

# memcpy, memset et memmove sont ecrits a la main : sans -fno-builtin, le
# compilateur transformerait la boucle en appel a la fonction qu'elle
# definit.
$(BUILD)/string.o: src/string.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -fno-builtin -c $< -o $@

$(BUILD)/%.o: src/%.asm
	@mkdir -p $(dir $@)
	nasm $(ASFLAGS) $< -o $@

# Flat ring 3 payload, embedded by src/user_stub_blob.asm with incbin.
$(BUILD)/user_stub.bin: user/stub.asm
	@mkdir -p $(BUILD)
	nasm -f bin $< -o $@

$(BUILD)/user_stub_blob.o: $(BUILD)/user_stub.bin

# Static user program: freestanding C, no crt0, no libc, own linker script.
USER_CFLAGS := --target=$(TARGET) -std=gnu17 -O2 -g -ffreestanding \
               -fno-stack-protector -fno-pic -fno-pie -mno-red-zone \
               -Wall -Wextra -Werror

$(BUILD)/user_init.o: user/init.c
	@mkdir -p $(BUILD)
	$(CC) $(USER_CFLAGS) -c $< -o $@

$(BUILD)/init.elf: $(BUILD)/user_init.o user/user.ld
	$(LD) -nostdlib -static -T user/user.ld -z max-page-size=0x1000 $< -o $@

$(BUILD)/hello.elf: $(BUILD)/user_hello.o user/user.ld
	$(LD) -nostdlib -static -T user/user.ld -z max-page-size=0x1000 \
	    $(BUILD)/user_hello.o -o $@

$(BUILD)/user_hello.o: user/hello.c
	@mkdir -p $(BUILD)
	$(CC) $(USER_CFLAGS) -c $< -o $@

$(BUILD)/user_m7test.o: user/m7test.c
	@mkdir -p $(BUILD)
	$(CC) $(USER_CFLAGS) -c $< -o $@

$(BUILD)/m7test.elf: $(BUILD)/user_m7test.o user/user.ld
	$(LD) -nostdlib -static -T user/user.ld -z max-page-size=0x1000 $< -o $@

$(BUILD)/user_init_blob.o: $(BUILD)/init.elf

$(BUILD)/user_hello_blob.o: $(BUILD)/hello.elf

# Initial ramdisk: the user programs as a cpio "newc" archive, handed to the
# kernel as a Limine module and mounted as the VFS root.
$(BUILD)/initrd.cpio: $(BUILD)/init.elf $(BUILD)/hello.elf $(BUILD)/m7test.elf \
                      scripts/mkinitrd.py \
                      etc/ssl/certs/aaa-certificate-services.pem
	python3 scripts/mkinitrd.py $@ \
	    init=$(BUILD)/init.elf \
	    hello=$(BUILD)/hello.elf \
	    m7test=$(BUILD)/m7test.elf \
	    etc/ssl/certs/aaa-certificate-services.pem=etc/ssl/certs/aaa-certificate-services.pem

$(EMPTY_TABLE_O): stage1/kallsyms_empty.c linker.ld
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Isrc -c $< -o $@

$(STAGE1_ELF): $(STAGE1_OBJS) linker.ld
	$(LD) $(LDFLAGS) $(STAGE1_OBJS) -o $@

$(KALLSYMS_C): $(STAGE1_ELF) scripts/gen-symbols.py
	$(NM) -n --defined-only $(STAGE1_ELF) > $(BUILD)/symbols.txt
	python3 scripts/gen-symbols.py $(BUILD)/symbols.txt > $@

$(KALLSYMS_O): $(KALLSYMS_C)
	$(CC) $(CFLAGS) -Isrc -c $< -o $@

$(KERNEL): $(FINAL_OBJS) $(KALLSYMS_O) linker.ld
	$(LD) $(LDFLAGS) $(FINAL_OBJS) $(KALLSYMS_O) -o $@

iso: $(KERNEL) $(BUILD)/initrd.cpio
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/iso-root $(BUILD)/kestrel.iso 1
	@echo "iso: $(BUILD)/kestrel.iso"

$(BUILD)/OVMF_VARS.fd:
	@mkdir -p $(BUILD)
	cp $(OVMF_VARS_SRC) $@

test: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/test-root $(BUILD)/kestrel-test.iso 2
	OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-test.sh $(BUILD)/kestrel-test.iso $(BUILD)/test-serial.log

# M6 acceptance: the same suite runs with a virtio-blk disk attached, so that
# the block driver and the ext2 filesystem are validated on the real device.
# The disk holds a freshly generated ext2 image (64 MiB).
test-virtio: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/test-root $(BUILD)/kestrel-test.iso 2
	python3 scripts/mkext2img.py $(BUILD)/test-disk.img 64
	OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-test.sh $(BUILD)/kestrel-test.iso \
	    $(BUILD)/test-virtio-serial.log $(BUILD)/test-disk.img

# Boots entry 3 (cmdline: panictest). QEMU is killed once the log proves the
# panic printed a symbolised backtrace, since the kernel halts by design.
panic-test: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/panic-root $(BUILD)/kestrel-panic.iso 3
	OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-panic-test.sh $(BUILD)/kestrel-panic.iso $(BUILD)/panic-serial.log

# M8 acceptance: boots entry 5 (cmdline: wget) with a virtio-net NIC and a
# virtio-rng device attached, then performs a real HTTPS GET (DNS, TCP, TLS
# 1.2/1.3, X.509 validation against the Mozilla root bundle).
test-https: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/https-root $(BUILD)/kestrel-https.iso 5
	OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-https.sh $(BUILD)/kestrel-https.iso $(BUILD)/https-serial.log 180

# M9 acceptance: boots entry 6 (cmdline: display), which paints the banner on
# the framebuffer and prints a CRC32 of the pixels it drew. The runner then
# photographs the screen through QMP and compares both checksums.
test-display: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/display-root $(BUILD)/kestrel-display.iso 6
	OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-display.sh $(BUILD)/kestrel-display.iso \
	    $(BUILD)/display-serial.log $(BUILD)/display-screendump.ppm

# M9b/M9c acceptance: boots entry 7 (cmdline: usb) with qemu-xhci + usb-kbd + usb-mouse.
test-usb: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/usb-root $(BUILD)/kestrel-usb.iso 7
	OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-usb.sh $(BUILD)/kestrel-usb.iso $(BUILD)/usb-serial.log

# M12: system call fuzzer (entry 9, cmdline: fuzz), fixed seed, leak check.
# FUZZ_ENTRY=10 replays the same run printing every call, FUZZ_ENTRY=11
# only its root phase.
FUZZ_ENTRY ?= 9
test-fuzz: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) KESTREL_CMDLINE_EXTRA="$(if $(FUZZ_SEED),fuzzseed=$(FUZZ_SEED))" \
	    scripts/mkiso.sh $(BUILD)/fuzz-root $(BUILD)/kestrel-fuzz.iso $(FUZZ_ENTRY)
	TEST_TIMEOUT=600 OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-test.sh $(BUILD)/kestrel-fuzz.iso $(BUILD)/fuzz-serial.log

# M12/M17: parser fuzzer (entry 12): mutated frames, DNS, USB, cpio, ELF,
# ext2; fails on a panic, a hang or a leak.
test-fuzz-parsers: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) KESTREL_CMDLINE_EXTRA="$(if $(FUZZ_SEED),fuzzseed=$(FUZZ_SEED))" \
	    scripts/mkiso.sh $(BUILD)/fuzzp-root $(BUILD)/kestrel-fuzzp.iso 12
	TEST_TIMEOUT=900 OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-test.sh $(BUILD)/kestrel-fuzzp.iso $(BUILD)/fuzzp-serial.log

# KASLR acceptance: two boots of the test entry must report two different
# slides and arena bases.
test-kaslr: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/test-root $(BUILD)/kestrel-test.iso 2
	OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-kaslr.sh $(BUILD)/kestrel-test.iso $(BUILD)/kaslr

# M3 acceptance: entry 4 boots with `soak=600` -- 100 kernel threads, ten
# minutes, shared counter under a spinlock. QEMU is left running until the
# kernel reports its verdict and exits through isa-debug-exit.
soak: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	@mkdir -p $(BUILD)
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/soak-root $(BUILD)/kestrel-soak.iso 4
	OVMF_CODE=$(OVMF_CODE) OVMF_VARS_SRC=$(OVMF_VARS_SRC) \
	    scripts/run-soak.sh $(BUILD)/kestrel-soak.iso $(BUILD)/soak-serial.log 600

run: iso | $(BUILD)/OVMF_VARS.fd
	qemu-system-x86_64 -machine q35 -smp $${KESTREL_SMP:-4} -m 512M -cpu qemu64,+smep,+smap,+umip \
	    -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	    -drive if=pflash,format=raw,file=$(BUILD)/OVMF_VARS.fd \
	    -boot d -cdrom $(BUILD)/kestrel.iso -no-reboot -serial stdio

# Boots the last Limine entry, without KASLR, so lldb's addresses match.
debug: $(KERNEL) $(BUILD)/initrd.cpio | $(BUILD)/OVMF_VARS.fd
	LIMINE_BIN=$(LIMINE_BIN) scripts/mkiso.sh $(BUILD)/debug-root $(BUILD)/kestrel-debug.iso 8
	qemu-system-x86_64 -machine q35 -smp $${KESTREL_SMP:-4} -m 512M -cpu qemu64,+smep,+smap,+umip \
	    -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	    -drive if=pflash,format=raw,file=$(BUILD)/OVMF_VARS.fd \
	    -boot d -cdrom $(BUILD)/kestrel-debug.iso -no-reboot -display none \
	    -serial stdio -s -S

clean:
	rm -rf $(BUILD) $(KERNEL)

-include $(DEPS)
