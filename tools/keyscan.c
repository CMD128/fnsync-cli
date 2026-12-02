// keyscan.c —— 在 /proc/<pid>/mem 里滑窗搜索能通过 ChaCha20-Poly1305 tag 校验的 32 字节密钥
// 用法: keyscan <pid> <hexblob> <stride> [更多 hexblob...]
// 编译: gcc -O2 -static -o keyscan keyscan.c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static void chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t ctr, uint8_t out[64]) {
    uint32_t st[16], x[16];
    st[0] = 0x61707865u; st[1] = 0x3320646eu; st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) {
        memcpy(&st[4 + i], key + 4 * i, 4);
    }
    st[12] = ctr;
    for (int i = 0; i < 3; i++) memcpy(&st[13 + i], nonce + 4 * i, 4);
    memcpy(x, st, sizeof x);
#define QR(a, b, c, d) \
    x[a] += x[b]; x[d] ^= x[a]; x[d] = ROTL32(x[d], 16); \
    x[c] += x[d]; x[b] ^= x[c]; x[b] = ROTL32(x[b], 12); \
    x[a] += x[b]; x[d] ^= x[a]; x[d] = ROTL32(x[d], 8);  \
    x[c] += x[d]; x[b] ^= x[c]; x[b] = ROTL32(x[b], 7);
    for (int i = 0; i < 10; i++) {
        QR(0, 4, 8, 12) QR(1, 5, 9, 13) QR(2, 6, 10, 14) QR(3, 7, 11, 15)
        QR(0, 5, 10, 15) QR(1, 6, 11, 12) QR(2, 7, 8, 13) QR(3, 4, 9, 14)
    }
#undef QR
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + st[i];
        memcpy(out + 4 * i, &v, 4);
    }
}

// Poly1305 (26-bit limbs)
typedef struct { uint32_t r[5], h[5], pad[4]; } poly1305_ctx;

static void poly1305_init(poly1305_ctx *ctx, const uint8_t key[32]) {
    ctx->r[0] = (key[0] | ((uint32_t)key[1] << 8) | ((uint32_t)key[2] << 16) | ((uint32_t)key[3] << 24)) & 0x3ffffff;
    ctx->r[1] = ((key[3] >> 2) | ((uint32_t)key[4] << 6) | ((uint32_t)key[5] << 14) | ((uint32_t)key[6] << 22)) & 0x3ffff03;
    ctx->r[2] = ((key[6] >> 4) | ((uint32_t)key[7] << 4) | ((uint32_t)key[8] << 12) | ((uint32_t)key[9] << 20)) & 0x3ffc0ff;
    ctx->r[3] = ((key[9] >> 6) | ((uint32_t)key[10] << 2) | ((uint32_t)key[11] << 10) | ((uint32_t)key[12] << 18)) & 0x3f03fff;
    ctx->r[4] = ((key[12] >> 8) | ((uint32_t)key[13] << 0) | ((uint32_t)key[14] << 8) | ((uint32_t)key[15] << 16)) & 0x00fffff;
    for (int i = 0; i < 5; i++) ctx->h[i] = 0;
    memcpy(ctx->pad, key + 16, 16);
}

static void poly1305_blocks(poly1305_ctx *ctx, const uint8_t *m, size_t bytes, uint32_t hibit) {
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    while (bytes >= 16) {
        h0 += (m[0] | ((uint32_t)m[1] << 8) | ((uint32_t)m[2] << 16) | ((uint32_t)m[3] << 24)) & 0x3ffffff;
        h1 += ((m[3] >> 2) | ((uint32_t)m[4] << 6) | ((uint32_t)m[5] << 14) | ((uint32_t)m[6] << 22)) & 0x3ffffff;
        h2 += ((m[6] >> 4) | ((uint32_t)m[7] << 4) | ((uint32_t)m[8] << 12) | ((uint32_t)m[9] << 20)) & 0x3ffffff;
        h3 += ((m[9] >> 6) | ((uint32_t)m[10] << 2) | ((uint32_t)m[11] << 10) | ((uint32_t)m[12] << 18)) & 0x3ffffff;
        h4 += ((m[12] >> 8) | ((uint32_t)m[13] << 0) | ((uint32_t)m[14] << 8) | ((uint32_t)m[15] << 16)) | hibit;

        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = (h0 >> 26); h0 &= 0x3ffffff; h1 += c;

        m += 16; bytes -= 16;
    }
    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2; ctx->h[3] = h3; ctx->h[4] = h4;
}

static void poly1305_finish(poly1305_ctx *ctx, uint8_t mac[16]) {
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1u << 26);
    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    uint32_t w0 = h0 | (h1 << 26);
    uint32_t w1 = (h1 >> 6) | (h2 << 20);
    uint32_t w2 = (h2 >> 12) | (h3 << 14);
    uint32_t w3 = (h3 >> 18) | (h4 << 8);
    uint64_t f = (uint64_t)w0 + ctx->pad[0];        w0 = (uint32_t)f;
    f = (uint64_t)w1 + ctx->pad[1] + (f >> 32);     w1 = (uint32_t)f;
    f = (uint64_t)w2 + ctx->pad[2] + (f >> 32);     w2 = (uint32_t)f;
    f = (uint64_t)w3 + ctx->pad[3] + (f >> 32);     w3 = (uint32_t)f;
    h0 = w0; h1 = w1; h2 = w2; h3 = w3;

    memcpy(mac, &h0, 4); memcpy(mac + 4, &h1, 4);
    memcpy(mac + 8, &h2, 4); memcpy(mac + 12, &h3, 4);
}

// 用给定 key 计算 blob 的 tag 并比对
static int verify(const uint8_t key[32], const uint8_t *nonce, const uint8_t *ct, size_t ctlen, const uint8_t *tag) {
    uint8_t b0[64], polykey[32], mac[16];
    chacha_block(key, nonce, 0, b0);
    memcpy(polykey, b0, 32);
    poly1305_ctx ctx;
    poly1305_init(&ctx, polykey);
    if (ctlen >= 16) poly1305_blocks(&ctx, ct, ctlen & ~(size_t)15, 1u << 24);
    size_t rem = ctlen & 15;
    if (rem) {
        uint8_t last[16];
        memset(last, 0, 16);
        memcpy(last, ct + (ctlen & ~(size_t)15), rem);
        // AEAD 的 mac_data 是零补齐到 16 的整数倍，所以这里仍按整块加 2^128
        poly1305_blocks(&ctx, last, 16, 1u << 24);
    }
    // AEAD 长度块: aad_len=0, ct_len
    uint8_t lens[16];
    memset(lens, 0, 16);
    uint64_t l = (uint64_t)ctlen;
    memcpy(lens + 8, &l, 8);
    poly1305_blocks(&ctx, lens, 16, 1u << 24);
    poly1305_finish(&ctx, mac);
    return memcmp(mac, tag, 16) == 0;
}


static int hex2bin(const char *hx, uint8_t *out, size_t maxn) {
    size_t n = strlen(hx) / 2;
    if (n > maxn) n = maxn;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(hx + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
    return (int)n;
}

static int selftest(void) {
    // ChaCha20 RFC 8439 A.1 block test
    uint8_t key[32], nonce[12], out[64], exp[64];
    hex2bin("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
    hex2bin("000000090000004a00000000", nonce, 12);
    chacha_block(key, nonce, 1, out);
    hex2bin("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", exp, 64);
    printf("chacha: %s\n", memcmp(out, exp, 64) == 0 ? "PASS" : "FAIL");
    for (int i = 0; i < 16; i++) printf("%02x", out[i]);
    printf("\n");

    // Poly1305 RFC 7539 2.5.2
    uint8_t pk[32], msg[64], mac[16], pexp[16];
    hex2bin("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", pk, 32);
    const char *m = "Cryptographic Forum Research Group";
    memcpy(msg, m, strlen(m));
    hex2bin("a8061dc1305136c6c22b8baf0c0127a9", pexp, 16);
    poly1305_ctx ctx;
    poly1305_init(&ctx, pk);
    size_t len = strlen(m);
    size_t full = len & ~(size_t)15;
    if (full) poly1305_blocks(&ctx, msg, full, 1u << 24);
    size_t rem = len - full;
    if (rem) {
        uint8_t last[16]; memset(last, 0, 16);
        memcpy(last, msg + full, rem); last[rem] = 1;
        poly1305_blocks(&ctx, last, 16, 0);
    }
    poly1305_finish(&ctx, mac);
    printf("poly1305: %s\n", memcmp(mac, pexp, 16) == 0 ? "PASS" : "FAIL");
    for (int i = 0; i < 16; i++) printf("%02x", mac[i]);
    printf("\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--selftest") == 0) return selftest();
    if (argc == 5 && strcmp(argv[1], "--test") == 0) {
        // --test <keyhex> <noncehex> <blobhex>
        uint8_t key[32], nonce[12];
        for (int i = 0; i < 32; i++) { unsigned v; sscanf(argv[2] + 2 * i, "%2x", &v); key[i] = (uint8_t)v; }
        for (int i = 0; i < 12; i++) { unsigned v; sscanf(argv[3] + 2 * i, "%2x", &v); nonce[i] = (uint8_t)v; }
        size_t n = strlen(argv[4]) / 2;
        uint8_t *blob = malloc(n);
        for (size_t i = 0; i < n; i++) { unsigned v; sscanf(argv[4] + 2 * i, "%2x", &v); blob[i] = (uint8_t)v; }
        printf("%d\n", n >= 28 && verify(key, nonce, blob + 12, n - 28, blob + n - 16));
        return 0;
    }
    if (argc < 4) { fprintf(stderr, "usage: %s pid stride hexblob [hexblob...]\n", argv[0]); return 2; }
    int pid = atoi(argv[1]);
    long stride = atol(argv[2]);
    if (stride < 1) stride = 1;
    int nt = argc - 3;
    if (nt > 16) nt = 16;
    uint8_t *blobs[16]; size_t blens[16];
    for (int i = 0; i < nt; i++) {
        const char *hx = argv[3 + i];
        size_t n = strlen(hx) / 2;
        blobs[i] = malloc(n);
        blens[i] = n;
        for (size_t j = 0; j < n; j++) { unsigned v; sscanf(hx + 2 * j, "%2x", &v); blobs[i][j] = (uint8_t)v; }
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    FILE *maps = fopen(path, "r");
    if (!maps) { perror("maps"); return 1; }
    snprintf(path, sizeof path, "/proc/%d/mem", pid);
    FILE *mem = fopen(path, "rb");
    if (!mem) { perror("mem"); return 1; }

    unsigned long long a, b;
    char perms[16], rest[512];
    unsigned long long total = 0, tried = 0, hits = 0;
    while (fgets(rest, sizeof rest, maps)) {
        if (sscanf(rest, "%llx-%llx %15s", &a, &b, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        unsigned long long size = b - a;
        if (size == 0 || size > (1ull << 30)) continue;
        const unsigned long long CH = 32ull << 20;
        unsigned long long done = 0;
        while (done < size) {
            size_t want = CH < (size - done) ? (size_t)CH : (size_t)(size - done);
            uint8_t *buf = malloc(want);
            if (!buf) break;
            if (fseek(mem, (long)(a + done), SEEK_SET) != 0) { free(buf); break; }
            size_t got = fread(buf, 1, want, mem);
            if (!got) { free(buf); break; }
            for (size_t i = 0; i + 32 <= got; i += stride) {
                tried++;
                for (int t = 0; t < nt; t++) {
                    size_t bl = blens[t];
                    if (bl < 28) continue;
                    if (verify(buf + i, blobs[t], blobs[t] + 12, bl - 28, blobs[t] + bl - 16)) {
                        printf("*** HIT target#%d addr=0x%llx key=", t, a + done + i);
                        for (int k = 0; k < 32; k++) printf("%02x", buf[i + k]);
                        printf("\n");
                        fflush(stdout);
                        hits++;
                    }
                }
            }
            total += got;
            done += got;
            if (got < want) break;
        }
    }
    fprintf(stderr, "scanned %.1f MB, tried %llu, hits %llu\n", total / 1048576.0, tried, hits);
    return 0;
}
