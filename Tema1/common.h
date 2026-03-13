#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>

#define TCP_PORT      5001
#define UDP_PORT      5002
#define QUIC_PORT     5003
#define QUIC_PORT_STR "5003"
#define SERVER_IP     "127.0.0.1"

#define UDP_MAX_BLOCK 65498

#define FLAG_LAST  0x01
#define FLAG_SNW   0x02

typedef struct {
    uint32_t seq;
    uint32_t size;
    uint8_t  flags;
} __attribute__((packed)) BlockHeader;

#define HEADER_SIZE ((int)sizeof(BlockHeader))

// ---------------------------------------------------------------------------
// standalone SHA-256
// ---------------------------------------------------------------------------

#define ROR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define CH(x,y,z)  (((x)&(y))^(~(x)&(z)))
#define MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#define EP0(x)     (ROR32(x,2)^ROR32(x,13)^ROR32(x,22))
#define EP1(x)     (ROR32(x,6)^ROR32(x,11)^ROR32(x,25))
#define SIG0(x)    (ROR32(x,7)^ROR32(x,18)^((x)>>3))
#define SIG1(x)    (ROR32(x,17)^ROR32(x,19)^((x)>>10))

#define SHA256_DIGEST_LEN 32

typedef struct { uint32_t state[8]; uint64_t count; uint8_t buf[64]; } SHA256_CTX;

static const uint32_t SHA256_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_transform(uint32_t s[8], const uint8_t blk[64]) {
    uint32_t w[64], a, b, c, d, e, f, g, h;
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)blk[i*4]<<24) | ((uint32_t)blk[i*4+1]<<16) |
               ((uint32_t)blk[i*4+2]<<8) | (uint32_t)blk[i*4+3];
    for (int i = 16; i < 64; i++)
        w[i] = SIG1(w[i-2]) + w[i-7] + SIG0(w[i-15]) + w[i-16];
    a=s[0]; b=s[1]; c=s[2]; d=s[3];
    e=s[4]; f=s[5]; g=s[6]; h=s[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + EP1(e) + CH(e,f,g) + SHA256_K[i] + w[i];
        uint32_t t2 = EP0(a) + MAJ(a,b,c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s[0]+=a; s[1]+=b; s[2]+=c; s[3]+=d;
    s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;
}

static void sha256_init(SHA256_CTX *ctx) {
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85;
    ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c;
    ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
    ctx->count=0;
}

static void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len) {
    size_t i = 0, partial = ctx->count % 64;
    ctx->count += len;
    if (partial + len >= 64) {
        memcpy(ctx->buf + partial, data, 64 - partial);
        sha256_transform(ctx->state, ctx->buf);
        i = 64 - partial;
        for (; i + 63 < len; i += 64)
            sha256_transform(ctx->state, data + i);
        partial = 0;
    }
    memcpy(ctx->buf + partial, data + i, len - i);
}

static void sha256_final(SHA256_CTX *ctx, uint8_t *hash) {
    uint8_t pad[64]; memset(pad, 0, sizeof(pad)); pad[0] = 0x80;
    uint64_t bits = ctx->count * 8;
    size_t partial = ctx->count % 64;
    size_t padlen = (partial < 56) ? 56 - partial : 120 - partial;
    sha256_update(ctx, pad, padlen);
    uint8_t len_be[8];
    for (int i = 7; i >= 0; i--) { len_be[i] = (uint8_t)(bits & 0xff); bits >>= 8; }
    sha256_update(ctx, len_be, 8);
    for (int i = 0; i < 8; i++) {
        hash[i*4]   = (uint8_t)(ctx->state[i] >> 24);
        hash[i*4+1] = (uint8_t)((ctx->state[i] >> 16) & 0xff);
        hash[i*4+2] = (uint8_t)((ctx->state[i] >> 8) & 0xff);
        hash[i*4+3] = (uint8_t)(ctx->state[i] & 0xff);
    }
}

static void sha256_to_hex(const uint8_t *hash, char *out) {
    for (int i = 0; i < SHA256_DIGEST_LEN; i++) sprintf(out + i*2, "%02x", hash[i]);
    out[SHA256_DIGEST_LEN * 2] = 0;
}

// ---------------------------------------------------------------------------

static void fill_block(uint8_t *buf, uint32_t size, long off) {
    for (uint32_t i = 0; i < size; i++) buf[i] = (uint8_t)((off + i) % 251);
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

#endif
