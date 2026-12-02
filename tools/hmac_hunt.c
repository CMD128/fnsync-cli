// hmac_hunt.c —— 在进程内存里滑窗搜索「能让 HMAC-SHA256(msg) == target」的密钥
// 用法: hmac_hunt <pid> <msghex> <targethhex> <stride> [keylen[,keylen...]]
// 编译: gcc -O2 -static -o hmac_hunt hmac_hunt.c
// 自检: hmac_hunt --selftest
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

// ---------------- SHA-256 ----------------
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t st[8], const uint8_t *p) {
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = st[0]; b = st[1]; c = st[2]; d = st[3]; e = st[4]; f = st[5]; g = st[6]; h = st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static void sha256_init(uint32_t st[8]) {
    st[0] = 0x6a09e667; st[1] = 0xbb67ae85; st[2] = 0x3c6ef372; st[3] = 0xa54ff53a;
    st[4] = 0x510e527f; st[5] = 0x9b05688c; st[6] = 0x1f83d9ab; st[7] = 0x5be0cd19;
}

static void sha256(const uint8_t *m, size_t len, uint8_t out[32]) {
    uint32_t st[8];
    sha256_init(st);
    size_t i = 0;
    for (; i + 64 <= len; i += 64) sha256_block(st, m + i);
    uint8_t tail[128];
    size_t rem = len - i;
    memset(tail, 0, sizeof tail);
    memcpy(tail, m + i, rem);
    tail[rem] = 0x80;
    size_t tl = (rem + 1 + 8 <= 64) ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;
    for (int k = 0; k < 8; k++) tail[tl - 1 - k] = (uint8_t)(bits >> (8 * k));
    sha256_block(st, tail);
    if (tl == 128) sha256_block(st, tail + 64);
    for (int k = 0; k < 8; k++) {
        out[4 * k] = (uint8_t)(st[k] >> 24); out[4 * k + 1] = (uint8_t)(st[k] >> 16);
        out[4 * k + 2] = (uint8_t)(st[k] >> 8); out[4 * k + 3] = (uint8_t)st[k];
    }
}

// ---------------- HMAC-SHA256 ----------------
static void hmac_sha256_n(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t k[64], ipad[64], opad[64], inner[32], buf[64 + 32];
    memset(k, 0, 64);
    if (klen > 64) sha256(key, klen, k);
    else memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    // inner = sha256(ipad || msg)
    uint32_t st[8];
    sha256_init(st);
    sha256_block(st, ipad);
    size_t i = 0;
    for (; i + 64 <= mlen; i += 64) sha256_block(st, msg + i);
    uint8_t tail[128];
    size_t rem = mlen - i;
    memset(tail, 0, sizeof tail);
    memcpy(tail, msg + i, rem);
    tail[rem] = 0x80;
    size_t tl = (rem + 1 + 8 <= 64) ? 64 : 128;
    uint64_t bits = (uint64_t)(64 + mlen) * 8;
    for (int kk = 0; kk < 8; kk++) tail[tl - 1 - kk] = (uint8_t)(bits >> (8 * kk));
    sha256_block(st, tail);
    if (tl == 128) sha256_block(st, tail + 64);
    for (int kk = 0; kk < 8; kk++) {
        inner[4 * kk] = (uint8_t)(st[kk] >> 24); inner[4 * kk + 1] = (uint8_t)(st[kk] >> 16);
        inner[4 * kk + 2] = (uint8_t)(st[kk] >> 8); inner[4 * kk + 3] = (uint8_t)st[kk];
    }
    (void)buf;
    // outer = sha256(opad || inner)
    sha256_init(st);
    sha256_block(st, opad);
    memcpy(tail, inner, 32);
    tail[32] = 0x80;
    memset(tail + 33, 0, 128 - 33);
    uint64_t bits2 = (uint64_t)(64 + 32) * 8;
    for (int kk = 0; kk < 8; kk++) tail[63 - kk] = (uint8_t)(bits2 >> (8 * kk));
    sha256_block(st, tail);
    for (int kk = 0; kk < 8; kk++) {
        out[4 * kk] = (uint8_t)(st[kk] >> 24); out[4 * kk + 1] = (uint8_t)(st[kk] >> 16);
        out[4 * kk + 2] = (uint8_t)(st[kk] >> 8); out[4 * kk + 3] = (uint8_t)st[kk];
    }
}

static int hex2bin(const char *hx, uint8_t *out, size_t maxn) {
    size_t n = strlen(hx) / 2;
    if (n > maxn) n = maxn;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(hx + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
    return (int)n;
}

static int selftest(void) {
    // RFC 4231 Test Case 2
    uint8_t key[64], msg[64], out[32], exp[32];
    hex2bin("4a656665", key, 4);                 // "Jefe"
    int mlen = hex2bin("7768617420646f2079612077616e7420666f72206e6f7468696e673f", msg, 64);
    hex2bin("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp, 32);
    hmac_sha256_n(key, 4, msg, mlen, out);
    printf("hmac-sha256: %s\n", memcmp(out, exp, 32) == 0 ? "PASS" : "FAIL");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--selftest") == 0) return selftest();
    if (argc >= 3 && strcmp(argv[1], "--hmac") == 0) {
        // --hmac <keyhex> <msghex>
        uint8_t key[256], msg[1024], out[32];
        int kl = hex2bin(argv[2], key, 256);
        int ml = hex2bin(argv[3], msg, 1024);
        hmac_sha256_n(key, kl, msg, ml, out);
        for (int i = 0; i < 32; i++) printf("%02x", out[i]);
        printf("\n");
        return 0;
    }
    if (argc >= 6 && strcmp(argv[1], "--file") == 0) {
        // --file <path> <msghex> <targethhex> <stride> [lens]
        FILE *fp = fopen(argv[2], "rb");
        if (!fp) { perror("open"); return 1; }
        uint8_t m2[4096], tg2[32];
        int ml2 = hex2bin(argv[3], m2, 4096); hex2bin(argv[4], tg2, 32);
        long st2 = atol(argv[5]); if (st2 < 1) st2 = 1;
        int l2[8] = {16, 32, 0}, nl2 = 2;
        if (argc >= 7) { nl2 = 0; char *q = argv[6];
            while (*q && nl2 < 8) { l2[nl2++] = atoi(q); while (*q && *q != ',') q++; if (*q == ',') q++; } }
        const size_t CH2 = 32u << 20;
        uint8_t *buf2 = malloc(CH2 + 64);
        unsigned long long off = 0, tried2 = 0, hits2 = 0;
        size_t got2;
        while ((got2 = fread(buf2, 1, CH2, fp)) > 0) {
            for (size_t i = 0; i + 32 <= got2; i += st2) {
                for (int li = 0; li < nl2; li++) {
                    int kl = l2[li];
                    if (kl <= 0 || i + (size_t)kl > got2) continue;
                    tried2++;
                    uint8_t mac2[32];
                    hmac_sha256_n(buf2 + i, kl, m2, ml2, mac2);
                    if (memcmp(mac2, tg2, 32) == 0) {
                        printf("*** HIT keylen=%d off=0x%llx key=", kl, off + i);
                        for (int k = 0; k < kl; k++) printf("%02x", buf2[i + k]);
                        printf("\n"); fflush(stdout); hits2++;
                    }
                }
            }
            off += got2;
            fprintf(stderr, "  %.0f MB, tried %llu, hits %llu\n", off / 1048576.0, tried2, hits2);
        }
        fclose(fp);
        fprintf(stderr, "done: tried %llu hits %llu\n", tried2, hits2);
        return 0;
    }
    if (argc < 5) { fprintf(stderr, "usage: %s <pid> <msghex> <targethhex> <stride> [lens] | --file <path> <msghex> <targethhex> <stride> [lens]\n", argv[0]); return 2; }
    int pid = atoi(argv[1]);
    uint8_t msg[4096], target[32];
    int mlen = hex2bin(argv[2], msg, 4096);
    hex2bin(argv[3], target, 32);
    long stride = atol(argv[4]);
    if (stride < 1) stride = 1;
    int lens[8] = {16, 32, 0}, nl = 2;
    if (argc >= 6) {
        nl = 0;
        char *p = argv[5];
        while (*p && nl < 8) { lens[nl++] = atoi(p); while (*p && *p != ',') p++; if (*p == ',') p++; }
    }
    unsigned long long rlo = 0, rhi = 0;
    if (argc >= 7) { sscanf(argv[6], "%llx:%llx", &rlo, &rhi); }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    FILE *maps = fopen(path, "r");
    if (!maps) { perror("maps"); return 1; }
    snprintf(path, sizeof path, "/proc/%d/mem", pid);
    FILE *mem = fopen(path, "rb");
    if (!mem) { perror("mem"); return 1; }
    unsigned long long a, b, total = 0, tried = 0, hits = 0;
    char perms[16], line[512];
    uint8_t mac[32];
    while (fgets(line, sizeof line, maps)) {
        if (sscanf(line, "%llx-%llx %15s", &a, &b, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        unsigned long long size = b - a;
        if (size == 0 || size > (1ull << 30)) continue;
        if (rhi && (b <= rlo || a >= rhi)) continue;
        const unsigned long long CH = 32ull << 20;
        unsigned long long done = 0;
        while (done < size) {
            size_t want = CH < (size - done) ? (size_t)CH : (size_t)(size - done);
            uint8_t *buf = malloc(want);
            if (!buf) break;
            if (fseek(mem, (long)(a + done), SEEK_SET) != 0) { free(buf); break; }
            size_t got = fread(buf, 1, want, mem);
            if (!got) { free(buf); break; }
            for (size_t i = 0; i + 16 <= got; i += stride) {
                for (int li = 0; li < nl; li++) {
                    int kl = lens[li];
                    if (kl <= 0 || i + (size_t)kl > got) continue;
                    tried++;
                    hmac_sha256_n(buf + i, kl, msg, mlen, mac);
                    if (memcmp(mac, target, 32) == 0) {
                        printf("*** HIT keylen=%d addr=0x%llx key=", kl, a + done + i);
                        for (int k = 0; k < kl; k++) printf("%02x", buf[i + k]);
                        printf("\n");
                        fflush(stdout);
                        hits++;
                    }
                }
            }
            total += got; done += got;
            if (got < want) break;
        }
    }
    fprintf(stderr, "scanned %.1f MB, tried %llu, hits %llu\n", total / 1048576.0, tried, hits);
    return 0;
}
