#ifndef KESTREL_ACPI_H
#define KESTREL_ACPI_H

#include <stdint.h>

/* ACPI 6.5, section 5.2.5.3. Root System Description Pointer. The extended
   fields only exist when revision >= 2. */
struct acpi_rsdp {
    char signature[8];
    uint8_t checksum;
    char oem_id[6];
    uint8_t revision;
    uint32_t rsdt_address;
    uint32_t length;
    uint64_t xsdt_address;
    uint8_t extended_checksum;
    uint8_t reserved[3];
} __attribute__((packed));

/* ACPI 6.5, section 5.2.6. System Description Table header, 36 bytes. */
struct acpi_sdt_header {
    char signature[4];
    uint32_t length;
    uint8_t revision;
    uint8_t checksum;
    char oem_id[6];
    char oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
} __attribute__((packed));

/* Interrupt Source Override, MADT entry type 2. */
struct acpi_irq_override {
    uint8_t bus;
    uint8_t source;
    uint32_t gsi;
    uint16_t flags;
};

/* rsdp_virtual is the pointer Limine already translated; table addresses
   inside the XSDT are physical and need hhdm_offset to be readable. */
int acpi_init(const void *rsdp_virtual, uint64_t hhdm_offset);

const struct acpi_rsdp *acpi_rsdp(void);
const struct acpi_sdt_header *acpi_find_table(const char signature[4]);
unsigned acpi_table_count(void);

/* Sum of bytes == 0, ACPI 6.5 section 5.2.6. */
int acpi_checksum_ok(const void *table, uint32_t length);
int acpi_signature_equals(const char *a, const char *b, unsigned length);

#endif
