#include "acpi.h"

#include <stddef.h>

#include "kprintf.h"

#define MAX_TABLES 32
#define MAX_TABLE_LENGTH (1024u * 1024u)
#define SDT_HEADER_SIZE 36u

static const struct acpi_rsdp *g_rsdp;
static const struct acpi_sdt_header *g_tables[MAX_TABLES];
static unsigned g_table_count;
static uint64_t g_hhdm_offset;

static uint32_t read_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64(const uint8_t *p)
{
    return (uint64_t)read_u32(p) | ((uint64_t)read_u32(p + 4) << 32);
}

int acpi_signature_equals(const char *a, const char *b, unsigned length)
{
    for (unsigned i = 0; i < length; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

int acpi_checksum_ok(const void *table, uint32_t length)
{
    const uint8_t *bytes = table;
    uint8_t sum = 0;

    for (uint32_t i = 0; i < length; i++) {
        sum = (uint8_t)(sum + bytes[i]);
    }
    return sum == 0;
}

static const struct acpi_sdt_header *table_from_physical(uint64_t physical)
{
    /* Tables live below 4 GiB on every machine this kernel targets; the check
       keeps a corrupt XSDT entry from becoming a page fault. */
    if (physical == 0 || (physical & 0x7) != 0 ||
        physical > 0xFFFFFFFFull - MAX_TABLE_LENGTH) {
        return NULL;
    }

    const struct acpi_sdt_header *header =
        (const struct acpi_sdt_header *)(uintptr_t)(g_hhdm_offset + physical);

    if (header->length < SDT_HEADER_SIZE || header->length > MAX_TABLE_LENGTH) {
        return NULL;
    }
    if (!acpi_checksum_ok(header, header->length)) {
        return NULL;
    }
    return header;
}

static void add_table(const struct acpi_sdt_header *header)
{
    for (unsigned i = 0; i < g_table_count; i++) {
        if (g_tables[i] == header) {
            return;
        }
    }
    if (g_table_count < MAX_TABLES) {
        g_tables[g_table_count++] = header;
    }
}

int acpi_init(const void *rsdp_virtual, uint64_t hhdm_offset)
{
    const struct acpi_rsdp *rsdp = rsdp_virtual;

    if (rsdp == NULL) {
        return 0;
    }
    if (!acpi_signature_equals(rsdp->signature, "RSD PTR ", 8)) {
        return 0;
    }
    /* The first 20 bytes are covered by the ACPI 1.0 checksum, the whole
       structure by the extended one. Both must hold. */
    if (!acpi_checksum_ok(rsdp, 20)) {
        return 0;
    }

    g_hhdm_offset = hhdm_offset;
    if (rsdp->revision >= 2) {
        if (rsdp->length < 36 || rsdp->length > MAX_TABLE_LENGTH) {
            return 0;
        }
        if (!acpi_checksum_ok(rsdp, rsdp->length)) {
            return 0;
        }
    }

    uint64_t root_physical = 0;
    unsigned entry_size = 0;
    if (rsdp->revision >= 2 && rsdp->xsdt_address != 0) {
        root_physical = rsdp->xsdt_address;
        entry_size = 8;
    } else {
        root_physical = rsdp->rsdt_address;
        entry_size = 4;
    }

    const struct acpi_sdt_header *root = table_from_physical(root_physical);
    if (root == NULL) {
        return 0;
    }
    if (!acpi_signature_equals(root->signature, entry_size == 8 ? "XSDT" : "RSDT",
                               4)) {
        return 0;
    }
    if (root->length < SDT_HEADER_SIZE) {
        return 0;
    }

    g_rsdp = rsdp;
    add_table(root);

    unsigned count = (root->length - SDT_HEADER_SIZE) / entry_size;
    const uint8_t *entries = (const uint8_t *)root + SDT_HEADER_SIZE;

    for (unsigned i = 0; i < count && g_table_count < MAX_TABLES; i++) {
        uint64_t physical = (entry_size == 8) ? read_u64(entries + i * 8)
                                              : read_u32(entries + i * 4);
        const struct acpi_sdt_header *header = table_from_physical(physical);
        if (header != NULL) {
            add_table(header);
        }
    }

    return 1;
}

const struct acpi_rsdp *acpi_rsdp(void)
{
    return g_rsdp;
}

const struct acpi_sdt_header *acpi_find_table(const char signature[4])
{
    for (unsigned i = 0; i < g_table_count; i++) {
        if (acpi_signature_equals(g_tables[i]->signature, signature, 4)) {
            return g_tables[i];
        }
    }
    return NULL;
}

unsigned acpi_table_count(void)
{
    return g_table_count;
}
