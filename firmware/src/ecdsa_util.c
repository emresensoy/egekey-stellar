#include "ecdsa_util.h"

#include <string.h>

/* Group order n and floor(n / 2), big-endian. */
static const uint8_t P256_N[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51};
static const uint8_t P256_HALF_N[32] = {
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8};
static const uint8_t K256_N[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
static const uint8_t K256_HALF_N[32] = {
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0};

static int cmp256(const uint8_t a[32], const uint8_t b[32])
{
    return memcmp(a, b, 32);
}

/* out = a - b, assuming a >= b. */
static void sub256(const uint8_t a[32], const uint8_t b[32], uint8_t out[32])
{
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int d = (int)a[i] - (int)b[i] - borrow;
        borrow = d < 0;
        out[i] = (uint8_t)(d + (borrow ? 256 : 0));
    }
}

/* Read one DER INTEGER at *p into a left-padded 32-byte buffer. */
static int read_int(const uint8_t **p, const uint8_t *end, uint8_t out[32])
{
    if (end - *p < 2 || (*p)[0] != 0x02) {
        return -1;
    }
    size_t len = (*p)[1];
    const uint8_t *v = *p + 2;
    if (len == 0 || len > 33 || (size_t)(end - v) < len) {
        return -1;
    }
    /* Strip the sign padding byte of a positive integer. */
    while (len > 1 && v[0] == 0x00) {
        v++;
        len--;
    }
    if (len > 32) {
        return -1;
    }
    memset(out, 0, 32);
    memcpy(out + 32 - len, v, len);
    *p = v + len;
    return 0;
}

int ecdsa_der_to_raw_low_s(ecdsa_curve_t curve, const uint8_t *der, size_t der_len, uint8_t raw[64])
{
    const uint8_t *n = curve == ECDSA_SECP256K1 ? K256_N : P256_N;
    const uint8_t *half_n = curve == ECDSA_SECP256K1 ? K256_HALF_N : P256_HALF_N;
    if (der_len < 8 || der[0] != 0x30 || der[1] != der_len - 2) {
        return -1;
    }
    const uint8_t *p = der + 2;
    const uint8_t *end = der + der_len;
    if (read_int(&p, end, raw) != 0 || read_int(&p, end, raw + 32) != 0 || p != end) {
        return -1;
    }
    static const uint8_t zero[32] = {0};
    uint8_t *s = raw + 32;
    if (cmp256(raw, zero) == 0 || cmp256(s, zero) == 0 || cmp256(raw, n) >= 0 || cmp256(s, n) >= 0) {
        return -1;
    }
    if (cmp256(s, half_n) > 0) {
        sub256(n, s, s);
    }
    return 0;
}
