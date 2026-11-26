#ifndef KESTREL_CRYPTO_H
#define KESTREL_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

/* SHA-256 and HMAC-SHA256 for the kernel's own DRBG (src/random.c). TLS and
   X.509 go through Mbed TLS; the homegrown TLS 1.2 stack that also needed
   SHA-1, AES-GCM and the TLS PRF was removed (ADR 041). */
#define SHA256_DIGEST_SIZE 32

struct sha256_ctx {
    uint32_t state[8];
    uint64_t count;
    uint8_t  buffer[64];
    size_t   buffer_len;
};

void sha256_init(struct sha256_ctx *ctx);
void sha256_update(struct sha256_ctx *ctx, const uint8_t *data, size_t len);
void sha256_final(struct sha256_ctx *ctx, uint8_t *digest);
void sha256(const uint8_t *data, size_t len, uint8_t *digest);

/* HMAC-SHA256 over one buffer. */
void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                 size_t data_len, uint8_t *digest);

#endif /* KESTREL_CRYPTO_H */
