/* Parser fuzzer (M12, M17): every parser that reads data from outside the
 * kernel is fed mutated input -- network frames (the remote attack
 * surface), ELF images, ext2 images, cpio archives, DNS names and USB
 * configuration descriptors.
 *
 * Mutations start from a valid template, so the input reaches the deep
 * layers; for frames, the IPv4 header and the UDP/TCP checksums are
 * recomputed three times out of four, otherwise the first checksum test
 * would reject almost every mutant. The run fails on a panic, a hang (the
 * runner's timeout) or a leak of frames or kmalloc objects. */

#include "fuzz.h"

#include <stddef.h>
#include <stdint.h>

#include "block.h"
#include "elf.h"
#include "ext2.h"
#include "ext2_vnode.h"
#include "initrd.h"
#include "kmalloc.h"
#include "kprintf.h"
#include "lock.h"
#include "net.h"
#include "page_cache.h"
#include "paging.h"
#include "panic.h"
#include "pmm.h"
#include "space.h"
#include "string.h"
#include "syscall.h"
#include "vfs.h"
#include "xhci.h"

#define OUR_IP 0x0A00020Fu      /* 10.0.2.15 */
#define PEER_IP 0x0A000202u     /* 10.0.2.2 */
#define FRAME_MAX 1514u
#define ETH_HEADER 14u
#define IP_HEADER 20u
#define TCP_PORT_LISTEN 8080u
#define TCP_PORT_LOCAL 5555u
#define TCP_PORT_PEER 4444u

static uint64_t g_rng;
static const char *g_stage = "start";
static uint64_t g_stage_iteration;

static uint64_t next(void)
{
    uint64_t x = g_rng;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1Dull;
}

static void report(void)
{
    kprintf("fuzz-parsers: died in stage %s at iteration %llu\n", g_stage,
            (unsigned long long)g_stage_iteration);
}

/* Flips, overwrites, inserts or truncates a few bytes of `data`. */
static uint32_t mutate(uint8_t *data, uint32_t length, uint32_t capacity,
                       uint32_t protect_prefix)
{
    unsigned edits = 1 + (unsigned)(next() % 6);

    for (unsigned edit = 0; edit < edits && length > protect_prefix; edit++) {
        uint64_t r = next();
        uint32_t at = protect_prefix +
                      (uint32_t)(r % (length - protect_prefix));

        switch ((r >> 32) % 6) {
        case 0:
            data[at] ^= (uint8_t)(1u << ((r >> 40) % 8));
            break;
        case 1:
            data[at] = (uint8_t)(r >> 48);
            break;
        case 2:
            data[at] = (r & 0x100) ? 0xFF : 0x00;
            break;
        case 3: /* an interesting 16-bit value */
            if (at + 1 < length) {
                static const uint16_t values[] = {0, 1, 0x7FFF, 0x8000,
                                                  0xFFFF, 0xFFFE, 20, 1500};
                uint16_t value = values[(r >> 50) % 8];

                data[at] = (uint8_t)(value >> 8);
                data[at + 1] = (uint8_t)value;
            }
            break;
        case 4: /* truncate */
            length = at + 1;
            break;
        default: /* grow with noise */
            if (length < capacity) {
                data[length] = (uint8_t)(r >> 24);
                length++;
            }
            break;
        }
    }
    return length;
}

/* ---------- network frames ---------- */

static uint16_t sum16(const uint8_t *data, uint32_t length, uint32_t sum)
{
    for (uint32_t index = 0; index + 1 < length; index += 2) {
        sum += (uint32_t)(data[index] << 8 | data[index + 1]);
    }
    if (length & 1u) {
        sum += (uint32_t)data[length - 1] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

static void put16(uint8_t *at, uint16_t value)
{
    at[0] = (uint8_t)(value >> 8);
    at[1] = (uint8_t)value;
}

static void put32(uint8_t *at, uint32_t value)
{
    put16(at, (uint16_t)(value >> 16));
    put16(at + 2, (uint16_t)value);
}

/* Recomputes the IPv4 header checksum and, for UDP/TCP/ICMP, the payload
   checksum, so a mutant passes the first validation layers. */
static void fix_checksums(uint8_t *frame, uint32_t length)
{
    if (length < ETH_HEADER + IP_HEADER || frame[12] != 0x08 ||
        frame[13] != 0x00) {
        return;
    }
    uint8_t *ip = frame + ETH_HEADER;
    uint32_t ihl = (uint32_t)(ip[0] & 0x0F) * 4u;
    uint32_t total = (uint32_t)(ip[2] << 8 | ip[3]);

    if (ihl < IP_HEADER || ETH_HEADER + ihl > length) {
        return;
    }
    put16(ip + 10, 0);
    put16(ip + 10, sum16(ip, ihl, 0));
    if (total < ihl || ETH_HEADER + total > length) {
        return;
    }

    uint8_t *payload = ip + ihl;
    uint32_t payload_length = total - ihl;
    uint32_t pseudo = 0;

    pseudo += (uint32_t)(ip[12] << 8 | ip[13]) + (uint32_t)(ip[14] << 8 | ip[15]);
    pseudo += (uint32_t)(ip[16] << 8 | ip[17]) + (uint32_t)(ip[18] << 8 | ip[19]);
    pseudo += ip[9] + payload_length;

    if (ip[9] == 17 && payload_length >= 8) {        /* UDP */
        put16(payload + 6, 0);
        put16(payload + 6, sum16(payload, payload_length, pseudo));
    } else if (ip[9] == 6 && payload_length >= 20) { /* TCP */
        put16(payload + 16, 0);
        put16(payload + 16, sum16(payload, payload_length, pseudo));
    } else if (ip[9] == 1 && payload_length >= 8) {  /* ICMP */
        put16(payload + 2, 0);
        put16(payload + 2, sum16(payload, payload_length, 0));
    }
}

static uint32_t build_ip(uint8_t *frame, uint8_t protocol,
                         uint32_t payload_length, uint16_t flags_fragment)
{
    for (unsigned index = 0; index < 6; index++) {
        frame[index] = g_net_iface.mac[index];
        frame[6 + index] = (uint8_t)(0x52 + index);
    }
    frame[12] = 0x08;
    frame[13] = 0x00;

    uint8_t *ip = frame + ETH_HEADER;

    ip[0] = 0x45;
    ip[1] = 0;
    put16(ip + 2, (uint16_t)(IP_HEADER + payload_length));
    put16(ip + 4, (uint16_t)next());
    put16(ip + 6, flags_fragment);
    ip[8] = 64;
    ip[9] = protocol;
    put32(ip + 12, PEER_IP);
    put32(ip + 16, OUR_IP);
    return ETH_HEADER + IP_HEADER + payload_length;
}

static uint32_t template_frame(uint8_t *frame, struct tcp_cb *established)
{
    uint8_t *payload = frame + ETH_HEADER + IP_HEADER;

    memset(frame, 0, FRAME_MAX);
    switch (next() % 7) {
    case 0: { /* ARP request for our address */
        for (unsigned index = 0; index < 6; index++) {
            frame[index] = 0xFF;
            frame[6 + index] = (uint8_t)(0x52 + index);
        }
        frame[12] = 0x08;
        frame[13] = 0x06;
        uint8_t *arp = frame + ETH_HEADER;

        put16(arp, 1);
        put16(arp + 2, 0x0800);
        arp[4] = 6;
        arp[5] = 4;
        put16(arp + 6, (uint16_t)(1 + next() % 2));
        memcpy(arp + 8, frame + 6, 6);
        put32(arp + 14, PEER_IP);
        put32(arp + 24, OUR_IP);
        return ETH_HEADER + 28;
    }
    case 1: { /* ICMP echo request */
        uint32_t length = 8 + (uint32_t)(next() % 64);

        payload[0] = 8;
        put16(payload + 4, (uint16_t)next());
        put16(payload + 6, (uint16_t)next());
        return build_ip(frame, 1, length, 0x4000);
    }
    case 2: { /* UDP to the DHCP client port, with options */
        uint32_t length = 8 + 240 + 16;

        put16(payload, 67);
        put16(payload + 2, 68);
        put16(payload + 4, (uint16_t)length);
        payload[8] = 2;                         /* BOOTREPLY */
        put32(payload + 8 + 236, 0x63825363);   /* magic cookie */
        payload[8 + 240] = 53;                  /* message type */
        payload[8 + 241] = 1;
        payload[8 + 242] = (uint8_t)(2 + next() % 4);
        payload[8 + 243] = 255;
        return build_ip(frame, 17, length, 0);
    }
    case 3: { /* UDP to a random port */
        uint32_t length = 8 + (uint32_t)(next() % 128);

        put16(payload, (uint16_t)next());
        put16(payload + 2, (uint16_t)next());
        put16(payload + 4, (uint16_t)length);
        return build_ip(frame, 17, length, 0);
    }
    case 4: { /* TCP SYN to a listening port */
        put16(payload, TCP_PORT_PEER);
        put16(payload + 2, TCP_PORT_LISTEN);
        put32(payload + 4, (uint32_t)next());
        payload[12] = 0x50;
        payload[13] = 0x02;
        put16(payload + 14, 4096);
        return build_ip(frame, 6, 20, 0x4000);
    }
    case 5: { /* TCP segment to an established connection */
        uint32_t data = (uint32_t)(next() % 64);
        uint32_t options = (next() & 1) ? 12u : 0u;

        put16(payload, TCP_PORT_PEER);
        put16(payload + 2, TCP_PORT_LOCAL);
        put32(payload + 4, established->rcv_nxt + (uint32_t)(next() % 128));
        put32(payload + 8, established->snd_una);
        payload[12] = (uint8_t)(((20 + options) / 4) << 4);
        payload[13] = (uint8_t)next() & 0x3F;
        put16(payload + 14, (uint16_t)next());
        if (options != 0) {
            payload[20] = 2;  /* MSS */
            payload[21] = 4;
            put16(payload + 22, 1460);
            payload[24] = 1;  /* NOP */
            payload[25] = 3;  /* window scale */
            payload[26] = 3;
            payload[27] = (uint8_t)next();
            payload[28] = 0;  /* end of options */
        }
        return build_ip(frame, 6, 20 + options + data, 0x4000);
    }
    default: { /* IPv4 fragment of a UDP datagram */
        uint16_t offset = (uint16_t)(next() % 4);
        uint16_t more = (next() & 1) ? 0x2000 : 0;
        uint32_t length = 8u * (1 + (uint32_t)(next() % 8));

        return build_ip(frame, 17, length, (uint16_t)(more | offset));
    }
    }
}

static void fuzz_frames(uint64_t count)
{
    static uint8_t frame[FRAME_MAX + 64];
    struct tcp_cb *listener = tcp_listen(TCP_PORT_LISTEN);
    struct tcp_cb *cb = tcp_alloc();

    if (listener == NULL || cb == NULL) {
        kprintf("fuzz-parsers: no TCP control block\n");
        return;
    }
    cb->local_ip = OUR_IP;
    cb->local_port = TCP_PORT_LOCAL;
    cb->remote_ip = PEER_IP;
    cb->remote_port = TCP_PORT_PEER;
    cb->rcv_nxt = 1000;
    cb->rcv_wnd = 65535;
    cb->snd_una = cb->snd_nxt = 7000;
    cb->state = TCP_ESTABLISHED;

    g_stage = "frames";
    for (g_stage_iteration = 0; g_stage_iteration < count;
         g_stage_iteration++) {
        uint32_t length = template_frame(frame, cb);

        length = mutate(frame, length, FRAME_MAX, 0);
        if (next() % 4 != 0) {
            fix_checksums(frame, length);
        }
        /* Frames arrive from the NIC interrupt: interrupts off. */
        uint64_t flags = irq_save();

        net_process_packet(frame, (uint16_t)length);
        irq_restore(flags);

        /* A RST or a FIN may legitimately end the connection: revive it so
           the established-state parser keeps being exercised. */
        if (cb->state != TCP_ESTABLISHED) {
            cb->state = TCP_ESTABLISHED;
            cb->recv_error = 0;
            cb->recv_closed = 0;
        }
    }
    tcp_free(cb);
    tcp_free(listener);
}

/* ---------- small pure parsers ---------- */

static void fuzz_small_parsers(uint64_t count)
{
    static uint8_t buffer[600];
    static const uint8_t keyboard_config[] = {
        9, 2, 34, 0, 1, 1, 0, 0xA0, 50, 9, 4, 0, 0, 1, 3, 1, 1, 0,
        9, 0x21, 0x11, 0x01, 0, 1, 0x22, 63, 0, 7, 5, 0x81, 3, 8, 0, 7,
    };
    char name[256];

    g_stage = "dns+usb";
    for (g_stage_iteration = 0; g_stage_iteration < count;
         g_stage_iteration++) {
        uint32_t length = (uint32_t)(next() % sizeof(buffer));

        for (uint32_t index = 0; index < length; index++) {
            uint64_t r = next();

            /* Bias towards label lengths and compression pointers. */
            buffer[index] = (r & 3) == 0 ? (uint8_t)(0xC0 | (r >> 8 & 1))
                                         : (uint8_t)(r >> 16);
        }
        (void)dns_decode_name(buffer, (uint16_t)length,
                              (uint16_t)(next() % (length + 1)), name,
                              (uint16_t)(1 + next() % sizeof(name)));

        struct usb_hid_endpoint endpoints[2];
        uint8_t value;

        memcpy(buffer, keyboard_config, sizeof(keyboard_config));
        length = mutate(buffer, sizeof(keyboard_config), sizeof(buffer), 0);
        (void)usb_parse_hid_config(buffer, length, &value, endpoints, 2);
    }
}

/* ---------- cpio archives ---------- */

static void fuzz_initrd(uint64_t count)
{
    const uint8_t *archive = initrd_archive();
    uint64_t size = initrd_size();
    uint64_t pages = (size + 4095) / 4096 + 1;
    uint64_t physical = pages <= 64 ? pmm_alloc_contiguous_frames(
                                          (unsigned)pages)
                                    : 0;

    if (archive == NULL || physical == 0) {
        kprintf("fuzz-parsers: initrd stage skipped\n");
        return;
    }
    uint8_t *copy = (uint8_t *)(uintptr_t)(paging_hhdm_offset() + physical);

    g_stage = "cpio";
    for (g_stage_iteration = 0; g_stage_iteration < count;
         g_stage_iteration++) {
        memcpy(copy, archive, size);

        uint32_t length = mutate(copy, (uint32_t)size,
                                 (uint32_t)(pages * 4096), 0);

        /* Headers sit at the start of each entry: also hit the first one. */
        if (next() & 1) {
            copy[6 + next() % 104] = (uint8_t)next();
        }
        (void)initrd_validate(copy, length);
    }
    for (uint64_t page = 0; page < pages; page++) {
        pmm_free_frame(physical + page * 4096);
    }
}

/* ---------- ELF images ---------- */

#define ELF_IMAGE_BYTES 65536u
#define ELF_MUTANT_BYTES (ELF_IMAGE_BYTES + 64u)
#define ELF_PAGES ((ELF_IMAGE_BYTES + ELF_MUTANT_BYTES + 4095u) / 4096u)

static void fuzz_elf(uint64_t count)
{
    /* Frames taken for the stage rather than 128 KiB of .bss that every boot
       would carry for a test mode. */
    uint64_t physical = pmm_alloc_contiguous_frames(ELF_PAGES);
    uint8_t *image = (uint8_t *)(uintptr_t)(paging_hhdm_offset() + physical);
    uint8_t *mutant = image + ELF_IMAGE_BYTES;
    struct vfs_node *node = vfs_lookup("/hello");
    int64_t size = physical != 0 && node != NULL
                       ? vfs_read(node, 0, image, ELF_IMAGE_BYTES)
                       : 0;

    if (size <= 64) {
        kprintf("fuzz-parsers: ELF stage skipped\n");
        for (unsigned page = 0; physical != 0 && page < ELF_PAGES; page++) {
            pmm_free_frame(physical + page * 4096ull);
        }
        return;
    }

    g_stage = "elf";
    for (g_stage_iteration = 0; g_stage_iteration < count;
         g_stage_iteration++) {
        memcpy(mutant, image, (uint64_t)size);

        /* Most edits in the ELF and program headers (first 512 bytes). */
        uint32_t length = (uint32_t)size;

        if (next() & 1) {
            length = mutate(mutant, length < 512 ? length : 512,
                            ELF_MUTANT_BYTES, 0);
            if (length < (uint32_t)size) {
                length = (uint32_t)size;
            }
        } else {
            length = mutate(mutant, length, ELF_MUTANT_BYTES, 0);
        }

        uint64_t space = space_create();
        struct elf_image loaded;

        if (space == 0) {
            break;
        }
        (void)elf_load(space, mutant, length, &loaded);
        space_destroy(space);
    }
    for (unsigned page = 0; page < ELF_PAGES; page++) {
        pmm_free_frame(physical + page * 4096ull);
    }
}

/* ---------- ext2 images ---------- */

#define EXT2_PAGES 64u /* 256 KiB image */
#define EXT2_BYTES (EXT2_PAGES * 4096u)
#define EXT2_META 80u  /* blocks holding metadata and the root directory */

static uint8_t *g_disk;
static uint8_t *g_pristine;

static int disk_read(struct bdev *bdev, uint64_t sector, uint8_t *buffer,
                     uint64_t size)
{
    (void)bdev;
    if (sector * 512u + size > EXT2_BYTES) {
        return -5;
    }
    memcpy(buffer, g_disk + sector * 512u, size);
    return 0;
}

static int disk_write(struct bdev *bdev, uint64_t sector,
                      const uint8_t *buffer, uint64_t size)
{
    (void)bdev;
    if (sector * 512u + size > EXT2_BYTES) {
        return -5;
    }
    memcpy(g_disk + sector * 512u, buffer, size);
    return 0;
}

static struct bdev g_fuzz_disk = {
    .name = "fuzz-ext2",
    .sectors = EXT2_BYTES / 512u,
    .read = disk_read,
    .write = disk_write,
};

static void fuzz_ext2(uint64_t count)
{
    static struct ext2_fs fs;
    uint64_t disk = pmm_alloc_contiguous_frames(EXT2_PAGES);
    uint64_t pristine = pmm_alloc_contiguous_frames(EXT2_PAGES);

    if (disk == 0 || pristine == 0) {
        kprintf("fuzz-parsers: ext2 stage skipped\n");
        return;
    }
    g_disk = (uint8_t *)(uintptr_t)(paging_hhdm_offset() + disk);
    g_pristine = (uint8_t *)(uintptr_t)(paging_hhdm_offset() + pristine);
    memset(g_disk, 0, EXT2_BYTES);

    /* A valid filesystem with a few files, as the template. */
    page_cache_invalidate(&g_fuzz_disk);
    if (ext2_format(&g_fuzz_disk) != 0 || ext2_init(&fs, &g_fuzz_disk) != 1) {
        kprintf("fuzz-parsers: cannot build the ext2 template\n");
        return;
    }
    for (char digit = '0'; digit <= '3'; digit++) {
        char name[3] = {'f', digit, '\0'};
        uint32_t ino = 0;

        if (ext2_create_file(&fs, 2, name, &ino) == 1) {
            (void)ext2_write_inode(&fs, ino, 0, (const uint8_t *)"kestrel", 7);
        }
    }
    (void)flush_page_cache(&g_fuzz_disk);
    memcpy(g_pristine, g_disk, EXT2_BYTES);

    g_stage = "ext2";
    for (g_stage_iteration = 0; g_stage_iteration < count;
         g_stage_iteration++) {
        memcpy(g_disk, g_pristine, EXT2_BYTES);
        unsigned edits = 1 + (unsigned)(next() % 8);

        for (unsigned edit = 0; edit < edits; edit++) {
            uint64_t r = next();
            uint32_t at = 1024u + (uint32_t)(r % (EXT2_META * 1024u - 1024u));

            g_disk[at] = (r & 0x10000) ? (uint8_t)(r >> 24)
                                       : (uint8_t)(g_disk[at] ^ (1u << (r % 8)));
        }
        /* The cache must not serve the previous image. */
        ext2_vnode_forget(&fs);
        page_cache_invalidate(&g_fuzz_disk);
        if (ext2_init(&fs, &g_fuzz_disk) != 1) {
            continue;
        }

        struct vfs_node *root = ext2_vnode_root(&fs);
        static uint8_t entries[512];
        uint8_t data[64];
        uint32_t ino = 0;

        if (root == NULL) {
            continue;
        }
        if (root->ops != NULL && root->ops->readdir != NULL) {
            (void)root->ops->readdir(root, 0, entries, sizeof(entries));
        }
        for (char digit = '0'; digit <= '4'; digit++) {
            char name[3] = {'f', digit, '\0'};

            if (ext2_lookup_in_dir(&fs, 2, name, &ino) > 0 ||
                ino != 0) {
                (void)ext2_read_inode(&fs, ino, 0, data, sizeof(data));
            }
            ino = 0;
        }
        if (ext2_create_file(&fs, 2, "new", &ino) == 1) {
            (void)ext2_write_inode(&fs, ino, 0, data, sizeof(data));
        }
    }
    ext2_vnode_forget(&fs);
    page_cache_invalidate(&g_fuzz_disk);
    for (unsigned page = 0; page < EXT2_PAGES; page++) {
        pmm_free_frame(disk + page * 4096u);
        pmm_free_frame(pristine + page * 4096u);
    }
}

int fuzz_parsers_run(uint64_t seed, uint64_t scale)
{
    uint64_t frames_before = pmm_frames_free();
    uint64_t objects_before = kmalloc_live_objects();
    struct net_iface saved = g_net_iface;

    g_rng = seed | 1u;
    panic_set_context_hook(report);
    kprintf("fuzz-parsers: seed 0x%llx, scale %llu\n",
            (unsigned long long)seed, (unsigned long long)scale);

    g_net_iface.ip = OUR_IP;
    g_net_iface.netmask = 0xFFFFFF00u;
    g_net_iface.gateway = PEER_IP;
    g_net_iface.dns = 0x0A000203u;

    fuzz_frames(200 * scale);
    kprintf("fuzz-parsers: frames done\n");
    fuzz_small_parsers(200 * scale);
    kprintf("fuzz-parsers: dns and usb done\n");
    fuzz_initrd(20 * scale);
    kprintf("fuzz-parsers: cpio done\n");
    fuzz_elf(5 * scale);
    kprintf("fuzz-parsers: elf done\n");
    fuzz_ext2(5 * scale);
    kprintf("fuzz-parsers: ext2 done\n");

    g_net_iface = saved;
    panic_set_context_hook(NULL);

    int64_t frames_lost = (int64_t)frames_before - (int64_t)pmm_frames_free();
    int64_t objects_kept =
        (int64_t)kmalloc_live_objects() - (int64_t)objects_before;
    int ok = frames_lost <= 64 && objects_kept <= 64;

    kprintf("fuzz-parsers: frames lost %lld, kmalloc objects kept %lld\n",
            (long long)frames_lost, (long long)objects_kept);
    kprintf("fuzz-parsers: %s\n", ok ? "pass" : "fail");
    return ok;
}
