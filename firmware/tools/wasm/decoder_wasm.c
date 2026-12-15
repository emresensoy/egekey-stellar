/* WebAssembly wrapper around firmware/src/auth_preimage.c, so the web page
 * shows exactly the screen the device would show, from the same code.
 * Built by build.sh without a libc: the few functions the decoder needs are
 * below (snprintf supports only the conversions auth_preimage.c uses). */
#include <stdarg.h>
#include <stdint.h>

#include "auth_preimage.h"

#define MAX_PREIMAGE 4096
#define MAX_LINES 12

/* Shared with JavaScript through the exported addresses below. */
static uint8_t g_preimage[MAX_PREIMAGE];
static uint8_t g_payload[32];
static auth_networks_t g_networks;
static auth_summary_t g_summary;
static char g_lines[MAX_LINES][AUTH_COLS + 2];
static int g_kind;

__attribute__((export_name("preimage_buf"))) uint8_t *preimage_buf(void) { return g_preimage; }
__attribute__((export_name("payload_buf"))) uint8_t *payload_buf(void) { return g_payload; }
__attribute__((export_name("networks_buf"))) uint8_t *networks_buf(void) { return (uint8_t *)&g_networks; }
__attribute__((export_name("lines_buf"))) char *lines_buf(void) { return &g_lines[0][0]; }
__attribute__((export_name("line_stride"))) int line_stride(void) { return AUTH_COLS + 2; }
__attribute__((export_name("max_preimage"))) int max_preimage(void) { return MAX_PREIMAGE; }
__attribute__((export_name("kind"))) int kind(void) { return g_kind; }

/* Decode g_preimage[0..len) and format the screen into g_lines; returns the
 * line count, and kind() the auth_kind_t. The caller fills g_networks and
 * g_payload (SHA-256 of the preimage) first. */
__attribute__((export_name("screen"))) int screen(int len)
{
    if (len < 0 || len > MAX_PREIMAGE) {
        return -1;
    }
    auth_decode(g_preimage, (size_t)len, &g_networks, &g_summary);
    g_kind = (int)g_summary.kind;
    return auth_format(&g_summary, g_payload, g_lines, MAX_LINES);
}

/* ---- the libc subset ---- */

void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = dst;
    while (n--) {
        *d++ = (uint8_t)c;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = a, *y = b;
    for (; n; n--, x++, y++) {
        if (*x != *y) {
            return *x - *y;
        }
    }
    return 0;
}

size_t strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (uint8_t)*a - (uint8_t)*b;
}

char *strcpy(char *dst, const char *src)
{
    char *d = dst;
    while ((*d++ = *src++)) {
    }
    return dst;
}

typedef struct {
    char *out;
    size_t cap, len;
} sink_t;

static void put(sink_t *s, char c)
{
    if (s->len + 1 < s->cap) {
        s->out[s->len] = c;
    }
    s->len++;
}

/* %s, %.*s, %u, %d and %0Nx / %x: what auth_preimage.c uses. */
int snprintf(char *out, size_t cap, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    sink_t s = {out, cap, 0};
    for (; *fmt; fmt++) {
        if (*fmt != '%') {
            put(&s, *fmt);
            continue;
        }
        fmt++;
        int precision = -1, width = 0;
        char pad = ' ';
        if (*fmt == '0') {
            pad = '0';
            fmt++;
        }
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10 + (*fmt++ - '0');
        }
        if (*fmt == '.' && fmt[1] == '*') {
            precision = va_arg(ap, int);
            fmt += 2;
        }
        if (*fmt == 's') {
            const char *str = va_arg(ap, const char *);
            for (int i = 0; str[i] && (precision < 0 || i < precision); i++) {
                put(&s, str[i]);
            }
        } else if (*fmt == 'u' || *fmt == 'd' || *fmt == 'x') {
            unsigned base = *fmt == 'x' ? 16 : 10;
            long long v = *fmt == 'd' ? va_arg(ap, int) : (long long)va_arg(ap, unsigned);
            char digits[24];
            int n = 0;
            int neg = v < 0;
            unsigned long long u = neg ? (unsigned long long)(-v) : (unsigned long long)v;
            do {
                digits[n++] = "0123456789abcdef"[u % base];
                u /= base;
            } while (u);
            if (neg) {
                put(&s, '-');
            }
            for (int i = n; i < width; i++) {
                put(&s, pad);
            }
            while (n) {
                put(&s, digits[--n]);
            }
        } else if (*fmt == '%') {
            put(&s, '%');
        }
    }
    if (cap) {
        out[s.len < cap ? s.len : cap - 1] = '\0';
    }
    va_end(ap);
    return (int)s.len;
}
