/* Host-side driver for auth_preimage.c: reads one hex preimage per line on
 * stdin and prints the decoded summary as one JSON object per line. The
 * hash is OpenSSL's here and PSA's on the device. With SHOW set, it prints
 * the screen lines instead; with LINES set, the screen as a JSON array. */
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "auth_preimage.h"

static void sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    SHA256(data, len, out);
}

int main(void)
{
    auth_networks_t nets;
    auth_networks_init(&nets, sha256);
    bool show = getenv("SHOW") != NULL;
    bool lines_json = getenv("LINES") != NULL;

    static char line[1 << 16];
    static uint8_t buf[1 << 15];
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = strcspn(line, "\r\n");
        line[n] = '\0';
        if (n % 2 != 0 || strspn(line, "0123456789abcdefABCDEF") != n) {
            fprintf(stderr, "not hex: %.40s\n", line);
            return 1;
        }
        size_t len = n / 2;
        for (size_t i = 0; i < len; i++) {
            unsigned v;
            sscanf(line + 2 * i, "%2x", &v);
            buf[i] = (uint8_t)v;
        }
        auth_summary_t s;
        int rc = auth_decode(buf, len, &nets, &s);
        if (lines_json) { /* the screen as a JSON array, to compare with the wasm build */
            uint8_t payload[32];
            char lines[12][AUTH_COLS + 2];
            sha256(buf, len, payload);
            int n = auth_format(&s, payload, lines, 12);
            printf("[");
            for (int i = 0; i < n; i++) {
                printf("%s\"%s\"", i ? "," : "", lines[i]);
            }
            printf("]\n");
            continue;
        }
        if (show) {
            uint8_t payload[32];
            char lines[12][AUTH_COLS + 2];
            sha256(buf, len, payload);
            int n = auth_format(&s, payload, lines, 12);
            printf("+---------------------+\n");
            for (int i = 0; i < n; i++) {
                printf("|%-21s| %s\n", lines[i][0] == '!' ? lines[i] + 1 : lines[i], lines[i][0] == '!' ? "(red)" : "");
            }
            continue;
        }
        printf("{\"rc\":%d,\"kind\":%d,\"network\":%d,\"expiration\":%u,\"contract\":\"%s\",\"native_xlm\":%s,"
               "\"function\":\"%s\",\"n_args\":%u,\"from\":\"%s\",\"to\":\"%s\",\"amount\":\"%s\",\"n_nested\":%u}\n",
            rc, s.kind, s.network, s.expiration_ledger, s.contract, s.native_xlm ? "true" : "false", s.function,
            s.n_args, s.from, s.to, s.amount, s.n_nested);
    }
    return 0;
}
