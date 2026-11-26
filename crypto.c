#include "crypto.h"

#include <stdint.h>
#include <stddef.h>

/* ---------- Chargement big-endian ---------- */

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static void store_be64(uint8_t *p, uint64_t value)
{
    store_be32(p, (uint32_t)(value >> 32));
    store_be32(p + 4, (uint32_t)value);
}

/* ---------- SHA-256 ---------- */

static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void sha256_transform(struct sha256_ctx *ctx, const uint8_t *block)
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t t1, t2;

    for (unsigned i = 0; i < 16; i++) {
        w[i] = load_be32(block + 4 * i);
    }
    for (unsigned i = 16; i < 64; i++) {
        /* sigma0 sur w[i-15], sigma1 sur w[i-2]. */
        uint32_t s0 = (w[i - 15] >> 7 | w[i - 15] << 25) ^
                      (w[i - 15] >> 18 | w[i - 15] << 14) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = (w[i - 2] >> 17 | w[i - 2] << 15) ^
                      (w[i - 2] >> 19 | w[i - 2] << 13) ^
                      (w[i - 2] >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (unsigned i = 0; i < 64; i++) {
        uint32_t s1 = (e >> 6 | e << 26) ^ (e >> 11 | e << 21) ^
                      (e >> 25 | e << 7);
        uint32_t ch = (g ^ (e & (f ^ g)));
        uint32_t s0 = (a >> 2 | a << 30) ^ (a >> 13 | a << 19) ^
                      (a >> 22 | a << 10);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);

        t1 = h + s1 + ch + sha256_k[i] + w[i];
        t2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void sha256_init(struct sha256_ctx *ctx)
{
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->count = 0;
    ctx->buffer_len = 0;
}

void sha256_update(struct sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    ctx->count += len;

    while (len > 0) {
        size_t room = 64 - ctx->buffer_len;
        size_t take = len < room ? len : room;

        for (size_t i = 0; i < take; i++) {
            ctx->buffer[ctx->buffer_len + i] = data[i];
        }
        ctx->buffer_len += take;
        data += take;
        len -= take;

        if (ctx->buffer_len == 64) {
            sha256_transform(ctx, ctx->buffer);
            ctx->buffer_len = 0;
        }
    }
}

void sha256_final(struct sha256_ctx *ctx, uint8_t *digest)
{
    uint64_t bits = ctx->count * 8;
    uint8_t pad = 0x80;
    uint8_t zero = 0;
    uint8_t tail[8];

    sha256_update(ctx, &pad, 1);
    while (ctx->buffer_len != 56) {
        sha256_update(ctx, &zero, 1);
    }
    store_be64(tail, bits);
    sha256_update(ctx, tail, sizeof(tail));

    for (unsigned i = 0; i < 8; i++) {
        store_be32(digest + 4 * i, ctx->state[i]);
    }
}

void sha256(const uint8_t *data, size_t len, uint8_t *digest)
{
    struct sha256_ctx ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
}

/* ---------- HMAC-SHA256 ---------- */

struct hmac_sha256_ctx {
    struct sha256_ctx inner;
    uint8_t opad[64];
};

static void hmac_sha256_init(struct hmac_sha256_ctx *ctx, const uint8_t *key,
                             size_t key_len)
{
    uint8_t ipad[64];
    uint8_t key_hash[SHA256_DIGEST_SIZE];

    if (key_len > 64) {
        sha256(key, key_len, key_hash);
        key = key_hash;
        key_len = SHA256_DIGEST_SIZE;
    }

    for (size_t i = 0; i < 64; i++) {
        uint8_t byte = i < key_len ? key[i] : 0;

        ipad[i] = byte ^ 0x36;
        ctx->opad[i] = byte ^ 0x5c;
    }

    sha256_init(&ctx->inner);
    sha256_update(&ctx->inner, ipad, sizeof(ipad));
}

static void hmac_sha256_update(struct hmac_sha256_ctx *ctx, const uint8_t *data,
                               size_t len)
{
    sha256_update(&ctx->inner, data, len);
}

static void hmac_sha256_final(struct hmac_sha256_ctx *ctx, uint8_t *digest)
{
    uint8_t inner_digest[SHA256_DIGEST_SIZE];
    struct sha256_ctx outer;

    sha256_final(&ctx->inner, inner_digest);
    sha256_init(&outer);
    sha256_update(&outer, ctx->opad, sizeof(ctx->opad));
    sha256_update(&outer, inner_digest, sizeof(inner_digest));
    sha256_final(&outer, digest);
}

void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                 size_t data_len, uint8_t *digest)
{
    struct hmac_sha256_ctx ctx;

    hmac_sha256_init(&ctx, key, key_len);
    hmac_sha256_update(&ctx, data, data_len);
    hmac_sha256_final(&ctx, digest);
}
