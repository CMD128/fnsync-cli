// strscan.c —— 在一次遍历里导出内存转储中「像密钥的字符串」：
//   1) 24 字符 base64（*==）—— 16 字节 secret 的形态
//   2) 32 字符 [A-Za-z0-9^#$@!] —— 32 字节 ASCII key 的形态（含我们已知那把的风格）
// 用法: strscan <file> > out.txt
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MAXS 8192
static char cur[MAXS];
static size_t curlen;
static unsigned long long pos;

static int is_b64(int c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '+' || c == '/' || c == '=';
}
static int is_keyish(int c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '^' || c == '#' || c == '$' || c == '@' || c == '!' || c == '%' || c == '&' ||
           c == '*' || c == '-' || c == '_' || c == '+' || c == '=' || c == '.' || c == '~';
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <file>\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 1; }
    static unsigned char buf[1 << 22];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
        for (size_t i = 0; i < n; i++) {
            int c = buf[i];
            if (is_keyish(c)) {
                if (curlen < MAXS - 1) cur[curlen++] = (char)c;
                else curlen = 0;
            } else {
                if (curlen >= 16) {
                    cur[curlen] = 0;
                    int all_b64 = 1;
                    for (size_t k = 0; k < curlen; k++) if (!is_b64((unsigned char)cur[k])) { all_b64 = 0; break; }
                    if (curlen == 24 && all_b64 && cur[22] == '=' && cur[23] == '=')
                        printf("B64 %s\n", cur);
                    else if (curlen == 32)
                        printf("K32 %s\n", cur);
                    else if (curlen == 16 && all_b64 && cur[14] == '=' && cur[15] == '=')
                        printf("B64S %s\n", cur);
                }
                curlen = 0;
            }
            pos++;
        }
    }
    fclose(f);
    return 0;
}
